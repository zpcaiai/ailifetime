import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { runRelease, validateReleaseEnvironment } from "./upload.mjs";
import { configureApi } from "../tools/configure-api.mjs";

function fixture(context) {
  const base = mkdtempSync(join(tmpdir(), "ltm-wechat-release-")); context.after(() => rmSync(base, { recursive: true, force: true }));
  const root = join(base, "project"); mkdirSync(root);
  const appid = "wx0123456789abcdef";
  const project = { appid, compileType: "miniprogram", miniprogramRoot: "miniprogram/",
    setting: { urlCheck: true }, __usePrivacyCheck__: true };
  mkdirSync(join(root, "miniprogram"));
  writeFileSync(join(root, "project.config.json"), JSON.stringify(project));
  const key = join(base, "private.key"); writeFileSync(key, "k".repeat(256)); chmodSync(key, 0o600);
  return { base, root, key, env: { LTM_WECHAT_APP_ID: appid, LTM_WECHAT_PRIVATE_KEY_PATH: key, LTM_WECHAT_VERSION: "2.0.0", LTM_WECHAT_RELEASE_DESCRIPTION: "verified release candidate" } };
}

test("release passes a locally validated project to the upload boundary", async (context) => {
  const value = fixture(context); let upload;
  configureApi({ project: value.root, apiBaseUrl: "https://api.product.cn" });
  const ci = { Project: class { constructor(config) { this.config = config; } }, upload: async (input) => { upload = input; }, preview: async () => {} };
  const result = await runRelease("upload", value.env, { projectRoot: value.root, ci, git: (args) => args[0] === "rev-parse" ? "a".repeat(40) : "", fetch: () => assert.fail("package upload does not issue an experience code") });
  assert.equal(upload.project.config.appid, value.env.LTM_WECHAT_APP_ID); assert.equal(result.providerOperation, "upload_completed"); assert.equal(result.externalCertification, "NOT_CERTIFIED");
  assert.match(result.apiConfigurationSha256, /^[0-9a-f]{64}$/);
});

test("WeChat experience codes require live readiness from the exact configured API", async context => {
  const value = fixture(context);
  configureApi({ project: value.root, apiBaseUrl: "https://api.product.cn" });
  const requests = [];
  const freshReplies = [];
  let reply = { status: 503, body: '{"ready":false,"reason":"private diagnostic"}' };
  const server = createServer((request, response) => {
    requests.push({ path: request.url, method: request.method, auth: request.headers.authorization });
    const requestId = request.headers["x-request-id"] ?? "fixture-ready";
    response.writeHead(reply.status, {
      "content-type": reply.type ?? "application/json",
      "cache-control": "no-store",
      "x-request-id": requestId,
      ...(reply.headers ?? {}),
    });
    if (reply.fresh) {
      const bytes = Buffer.from(JSON.stringify({ ready: true, requestId }, null, 2) + "\n");
      freshReplies.push({ requestId, bytes });
      response.end(bytes);
    } else {
      response.end(reply.body);
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  context.after(() => new Promise(resolve => server.close(resolve)));
  let previews = 0;
  let projects = 0;
  const dependencies = {
    projectRoot: value.root,
    git: args => args[0] === "rev-parse" ? "b".repeat(40) : "",
    ci: { Project: class { constructor() { projects++; } }, preview: async () => { previews++; } },
    fetch: (url, options) => {
      assert.equal(url.href, "https://api.product.cn/health/ready");
      assert.equal(options.redirect, "error");
      assert.equal(options.cache, "no-store");
      return fetch(`http://127.0.0.1:${server.address().port}${url.pathname}`, options);
    },
  };
  for (const outcome of [
    reply,
    { status: 200, body: '{"ready":false}' },
    { status: 200, body: '{"ready":"true"}' },
    { status: 200, type: "text/html", body: '<html>Protection page</html>' },
    { status: 200, body: '{"ready":true,"extra":"' + "a".repeat(16_384) + '"}' },
    { status: 302, headers: { location: "/different-api" } },
  ]) {
    reply = outcome;
    await assert.rejects(runRelease("preview", value.env, dependencies), { message: "EXPERIENCE_API_NOT_READY" });
    assert.equal(previews, 0);
    assert.equal(projects, 0);
  }
  reply = { status: 200, fresh: true };
  const extPath = join(value.root, "miniprogram", "ext.json");
  const changeDuringProbe = async (...args) => {
    const response = await dependencies.fetch(...args);
    rmSync(extPath);
    configureApi({ project: value.root, apiBaseUrl: "https://other.product.cn" });
    return response;
  };
  await assert.rejects(runRelease("preview", value.env, { ...dependencies, fetch: changeDuringProbe }),
    { message: "RELEASE_API_CONFIGURATION_CHANGED" });
  assert.equal(projects, 0);
  rmSync(extPath);
  configureApi({ project: value.root, apiBaseUrl: "https://api.product.cn" });
  const result = await runRelease("preview", value.env, dependencies);
  assert.equal(result.providerOperation, "preview_completed");
  assert.equal(result.apiReadiness.apiOrigin, "https://api.product.cn");
  assert.equal(result.apiReadiness.httpStatus, 200);
  assert.equal(result.apiReadiness.requestId, freshReplies[1].requestId);
  assert.equal(result.apiReadiness.responseSha256, createHash("sha256").update(freshReplies[1].bytes).digest("hex"));
  assert.equal(Object.hasOwn(result.apiReadiness, "body"), false);
  assert.equal(previews, 1);
  assert.equal(projects, 1);
  assert.equal(requests.length, 8);
  assert.ok(requests.every(({ path, method, auth }) => path === "/health/ready" && method === "GET" && auth === undefined));
});

test("release refuses missing, mismatched, or unsafe API configuration before touching the provider", async context => {
  const value = fixture(context);
  const dependencies = {
    projectRoot: value.root,
    ci: { Project: class { constructor() { assert.fail("provider project must not be constructed"); } } },
    git: args => args[0] === "rev-parse" ? "a".repeat(40) : "",
  };
  await assert.rejects(runRelease("upload", value.env, dependencies), /RELEASE_API_CONFIGURATION_REQUIRED/);
  await assert.rejects(runRelease("preview", { ...value.env, LTM_WECHAT_APP_ID: "wx1123456789abcdef" }, dependencies),
    /RELEASE_PROJECT_APP_ID_MISMATCH/);
  const path = join(value.root, "miniprogram", "ext.json");
  symlinkSync(value.key, path);
  await assert.rejects(runRelease("upload", value.env, dependencies), /EXT_CONFIGURATION_UNSAFE/);
  rmSync(path);
  writeFileSync(path, JSON.stringify({ extEnable: true, extAppid: value.env.LTM_WECHAT_APP_ID,
    ext: { apiBaseUrl: "https://api.product.cn", apiAllowedOrigins: ["https://api.product.cn"], token: "test" } }));
  await assert.rejects(runRelease("upload", value.env, dependencies), /RELEASE_API_CONFIGURATION_UNEXPECTED_FIELDS/);
});

test("WeChat experience gate never dispatches on a cached or uncorrelated readiness response", async context => {
  const value = fixture(context);
  configureApi({ project: value.root, apiBaseUrl: "https://api.product.cn" });
  const seen = [];
  let scenario = "cacheable", previews = 0;
  const server = createServer((request, response) => {
    const requestId = request.headers["x-request-id"] ?? "fixture-ready";
    seen.push(requestId);
    const policies = {
      cacheable: "public, max-age=300",
      "quoted-no-store": 'private, extension="before,no-store,after"',
      "malformed-policy": 'no-store, extension="unclosed',
      "public-conflict": "public, no-store",
      fresh: 'private, extension="before,public,after", No-Store',
    };
    response.writeHead(200, {
      "content-type": "application/json",
      "cache-control": policies[scenario] ?? "private, no-store",
      "x-request-id": scenario === "wrong-header" ? "previous-probe-id" : requestId,
    });
    const bodyId = scenario === "wrong-body" ? "previous-probe-id" : requestId;
    if (scenario === "invalid-utf8") {
      response.end(Buffer.from(JSON.stringify({ ready: true, requestId: bodyId, note: "\xc3(" }), "latin1"));
    } else {
      response.end(JSON.stringify({ ready: true, requestId: bodyId, note: "就绪" }));
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  context.after(() => new Promise(resolve => server.close(resolve)));
  const dependencies = {
    projectRoot: value.root,
    git: args => args[0] === "rev-parse" ? "b".repeat(40) : "",
    ci: { Project: class {}, preview: async () => { previews++; } },
    fetch: (url, options) => fetch(`http://127.0.0.1:${server.address().port}${url.pathname}`, options),
  };
  for (scenario of ["cacheable", "wrong-header", "wrong-body", "quoted-no-store", "malformed-policy",
    "public-conflict", "invalid-utf8"]) {
    await assert.rejects(runRelease("preview", value.env, dependencies), { message: "EXPERIENCE_API_NOT_READY" });
    assert.equal(previews, 0);
  }
  scenario = "fresh";
  assert.equal((await runRelease("preview", value.env, dependencies)).providerOperation, "preview_completed");
  assert.equal(previews, 1);
  assert.equal(seen.length, 8);
  assert.equal(new Set(seen).size, seen.length);
  assert.ok(seen.every(value => /^miniapp-ready-[a-f0-9-]{36}$/.test(value)));
});

test("release rejects placeholder ids, repo keys, loose permissions and symlinks", (context) => {
  const value = fixture(context);
  assert.throws(() => validateReleaseEnvironment({ ...value.env, LTM_WECHAT_APP_ID: "touristappid" }, { projectRoot: value.root }), /PRODUCTION_APP_ID_REQUIRED/);
  chmodSync(value.key, 0o644); assert.throws(() => validateReleaseEnvironment(value.env, { projectRoot: value.root }), /PRIVATE_KEY_FILE_UNSAFE/);
  chmodSync(value.key, 0o600); const link = join(value.base, "link.key"); symlinkSync(value.key, link);
  assert.throws(() => validateReleaseEnvironment({ ...value.env, LTM_WECHAT_PRIVATE_KEY_PATH: link }, { projectRoot: value.root }), /PRIVATE_KEY_FILE_UNSAFE/);
});

test("release rejects dot-prefixed key directories inside the project", (context) => {
  const value = fixture(context);
  for (const name of ["..keys", "..signing"]) {
    const directory = join(value.root, name); mkdirSync(directory);
    const key = join(directory, "private.key"); writeFileSync(key, "k".repeat(256), { mode: 0o600 });
    assert.throws(() => validateReleaseEnvironment({ ...value.env, LTM_WECHAT_PRIVATE_KEY_PATH: key },
      { projectRoot: value.root }), /PRIVATE_KEY_FILE_UNSAFE/);
  }
});

test("release rejects dot-prefixed private key files inside the project", (context) => {
  const value = fixture(context);
  const key = join(value.root, "..private.key"); writeFileSync(key, "k".repeat(256), { mode: 0o600 });
  assert.throws(() => validateReleaseEnvironment({ ...value.env, LTM_WECHAT_PRIVATE_KEY_PATH: key },
    { projectRoot: value.root }), /PRIVATE_KEY_FILE_UNSAFE/);
});

test("release rejects an outside alias resolving to a project-contained private key", (context) => {
  const value = fixture(context);
  const directory = join(value.root, "..keys"); mkdirSync(directory);
  writeFileSync(join(directory, "private.key"), "k".repeat(256), { mode: 0o600 });
  const alias = join(value.base, "external-key-directory"); symlinkSync(directory, alias, "dir");
  assert.throws(() => validateReleaseEnvironment({ ...value.env, LTM_WECHAT_PRIVATE_KEY_PATH: join(alias, "private.key") },
    { projectRoot: value.root }), /PRIVATE_KEY_FILE_UNSAFE/);
});

test("release permits external keys in similarly prefixed sibling directories", async (context) => {
  const { realpathSync } = await import("node:fs");
  const value = fixture(context);
  for (const name of ["project-neighbor", "..keys"]) {
    const directory = join(value.base, name); mkdirSync(directory);
    const key = join(directory, "private.key"); writeFileSync(key, "k".repeat(256), { mode: 0o600 });
    const result = validateReleaseEnvironment({ ...value.env, LTM_WECHAT_PRIVATE_KEY_PATH: key }, { projectRoot: value.root });
    assert.equal(result.appid, value.env.LTM_WECHAT_APP_ID);
    assert.equal(result.privateKeyPath, realpathSync(key));
  }
});
