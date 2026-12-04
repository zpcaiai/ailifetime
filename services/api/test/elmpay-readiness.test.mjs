import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const script = fileURLToPath(new URL("../elmpay-acceptance.mjs", import.meta.url));
const marker = "PRIVATE-READINESS-BODY-CREDENTIAL-MARKER";

async function fixture(t, handler) {
  const dir = await mkdtemp(join(tmpdir(), "elmpay-readonly-ready-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const cert = join(dir, "cert.pem"), key = join(dir, "key.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-out", cert, "-keyout", key], { stdio: "ignore" });
  const requests = [], connectionHeaders = [];
  const server = createServer({ cert: await readFile(cert), key: await readFile(key) }, (request, response) => {
    requests.push([request.method, request.url, request.headers.authorization, request.headers.cookie]);
    connectionHeaders.push(request.headers.connection);
    handler(request, response);
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  const origin = "https://127.0.0.1:" + server.address().port;
  const config = join(dir, "private.json");
  await writeFile(config, JSON.stringify({ productionApiOrigin: origin }), { mode: 0o600 });
  async function probe(path = config, trust = true) {
    const options = { cwd: dir, timeout: 16_000, env: { PATH: process.env.PATH,
      ...(process.env.NODE_V8_COVERAGE ? { NODE_V8_COVERAGE: process.env.NODE_V8_COVERAGE } : {}),
      ...(trust ? { NODE_EXTRA_CA_CERTS: cert } : {}) } };
    let result;
    try { result = { ...(await run(process.execPath, [script, "ready", path], options)), code: 0 }; }
    catch (error) {
      assert.equal(error.code, 1, error.message);
      result = error;
    }
    assert.equal(result.stderr, "");
    assert.ok(!result.stdout.includes(marker));
    assert.ok(!result.stdout.includes(origin));
    const receipt = JSON.parse(result.stdout);
    assert.equal(receipt.mode, "ready");
    assert.equal(receipt.scope, "READ_ONLY_HTTPS_READINESS");
    assert.equal(receipt.formalOperations, "NOT_RUN");
    assert.ok(receipt.pid > 0);
    assert.equal(receipt.status, result.code === 0 ? "PASS" : "FAIL");
    return { code: result.code, receipt };
  }
  return { dir, config, origin, requests, connectionHeaders, server, probe };
}

test("ready performs one unauthenticated HTTPS GET without merchant configuration", async t => {
  const f = await fixture(t, (_request, response) => response.writeHead(200).end(marker));
  const { code, receipt } = await f.probe();
  assert.equal(code, 0);
  assert.equal(receipt.phase, "production-readiness");
  assert.deepEqual(receipt.observations, { readinessStatus: 200 });
  assert.deepEqual(f.requests, [["GET", "/health/ready", undefined, undefined]]);
  assert.deepEqual(f.connectionHeaders, ["close"]);
});

test("ready preserves non-200 status and never follows a redirect", async t => {
  let status = 503;
  const f = await fixture(t, (_request, response) => response.writeHead(status,
    { Location: "/" + marker }).end(marker));
  for (const value of [503, 401, 302]) {
    await t.test("status " + value, async () => {
      status = value;
      const { code, receipt } = await f.probe();
      assert.equal(code, 1);
      assert.deepEqual(receipt.observations, { readinessStatus: value, failureCategory: "http_status" });
    });
  }
  assert.deepEqual(f.requests, Array.from({ length: 3 }, () => ["GET", "/health/ready", undefined, undefined]));
});

test("ready rejects unsafe or extra configuration before making any request", async t => {
  const f = await fixture(t, (_request, response) => response.writeHead(200).end());
  const original = { productionApiOrigin: f.origin };
  const cases = [null, [], {}, { ...original, productionChangeApproved: true },
    { ...original, environment: { token: marker } }, { productionApiOrigin: f.origin.replace("https:", "http:") },
    { productionApiOrigin: f.origin + "/" + marker }, { productionApiOrigin: f.origin + "?token=" + marker },
    { productionApiOrigin: f.origin + "#" + marker },
    { productionApiOrigin: f.origin.replace("//", "//" + marker + "@") }];
  for (const [index, value] of cases.entries()) {
    await t.test("config boundary " + index, async () => {
      await writeFile(f.config, JSON.stringify(value));
      const { code, receipt } = await f.probe();
      assert.equal(code, 1);
      assert.equal(receipt.phase, "readiness-config");
      assert.deepEqual(receipt.observations, {});
    });
  }
  await writeFile(f.config, JSON.stringify(original));
  for (const kind of ["world-readable", "relative", "symlink"]) {
    await t.test(kind, async () => {
      let path = f.config;
      if (kind === "world-readable") await chmod(f.config, 0o644);
      if (kind === "relative") path = "private.json";
      if (kind === "symlink") { path = join(f.dir, "link.json"); await symlink(f.config, path); }
      const { code, receipt } = await f.probe(path);
      assert.equal(code, 1);
      assert.equal(receipt.phase, "readiness-config");
      assert.deepEqual(receipt.observations, {});
      await chmod(f.config, 0o600);
    });
  }
  assert.equal(f.requests.length, 0);
});

test("ready verifies TLS certificates and redacts certificate failure", async t => {
  const f = await fixture(t, (_request, response) => response.writeHead(200).end(marker));
  const { code, receipt } = await f.probe(f.config, false);
  assert.equal(code, 1);
  assert.deepEqual(receipt.observations, { failureCategory: "tls_certificate" });
  assert.equal(f.requests.length, 0);
});

test("ready distinguishes connection reset from an HTTP application response", async t => {
  const f = await fixture(t, (_request, response) => response.writeHead(200).end());
  const tcp = createTcpServer(socket => socket.destroy());
  await new Promise(resolve => tcp.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => tcp.close(resolve)));
  await writeFile(f.config, JSON.stringify({ productionApiOrigin: "https://127.0.0.1:" + tcp.address().port }));
  const { code, receipt } = await f.probe();
  assert.equal(code, 1);
  assert.deepEqual(receipt.observations, { failureCategory: "connection_reset" });
  assert.equal(f.requests.length, 0);
});

test("ready reports refused connection without exposing the target", async t => {
  const f = await fixture(t, (_request, response) => response.writeHead(200).end());
  await new Promise(resolve => f.server.close(resolve));
  const { code, receipt } = await f.probe();
  assert.equal(code, 1);
  assert.deepEqual(receipt.observations, { failureCategory: "connection_refused" });
  assert.equal(f.requests.length, 0);
});

test("ready enforces the actual 10-second request deadline", async t => {
  const f = await fixture(t, () => {});
  const started = performance.now();
  const { code, receipt } = await f.probe();
  assert.equal(code, 1);
  assert.deepEqual(receipt.observations, { failureCategory: "timeout" });
  assert.ok(performance.now() - started >= 9000);
  assert.deepEqual(f.requests, [["GET", "/health/ready", undefined, undefined]]);
});
