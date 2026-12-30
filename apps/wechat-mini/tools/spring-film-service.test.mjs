import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { validateMiniProgram } from "./validate-miniprogram.mjs";

const miniRoot = new URL("../miniprogram/", import.meta.url);
const ENROLLED_ORIGIN = ["https:", "", "api.product.cn"].join("/");
const LOOPBACK_HTTP = ["http:", "", "127.0.0.1:8765"].join("/");
const LOCALHOST_HTTPS = ["https:", "", "localhost"].join("/");

function loadCjs(relPath, sandbox = {}) {
  const code = readFileSync(new URL(relPath, miniRoot), "utf8");
  const module = { exports: {} };
  runInNewContext(code, {
    module,
    exports: module.exports,
    URL,
    Uint8Array,
    ArrayBuffer,
    Promise,
    Set,
    Map,
    Object,
    Number,
    String,
    Array,
    Math,
    Date,
    Error,
    encodeURIComponent,
    ...sandbox,
  });
  return module.exports;
}

test("spring-film subpackage policy and service enforce standalone spring_film purpose, S01 limits, and no localhost in release", async () => {
  const policy = loadCjs("pages/spring-film/policy.js");
  assert.equal(policy.version, "spring-film-consent-v1");
  assert.match(policy.text, /30秒.*AI.*年龄变换授权不可通用/);
  assert.equal(policy.text.includes("evidenceHash"), false);

  const requests = [];
  const wxRuntime = {
    getExtConfigSync: () => ({ apiBaseUrl: ENROLLED_ORIGIN, apiAllowedOrigins: [ENROLLED_ORIGIN] }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: "release", appId: "wx0123456789abcdef" } }),
    getRandomValues: (arr) => { arr.fill(9); },
    getImageInfo: (opts) => opts.success({ type: "png", width: 1024, height: 1024 }),
    getFileSystemManager: () => ({
      stat: (opts) => opts.success({ stats: { size: 8 } }),
      readFile: (opts) => opts.success({ data: Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10]).buffer.slice(opts.position, opts.position + opts.length) }),
    }),
    request: (req) => {
      requests.push(req);
      if (req.url.endsWith("/v1/uploads")) req.success({ statusCode: 201, data: { uploadId: "up-sf-1", nextOffset: 0 } });
      else if (req.url.endsWith("/chunks")) req.success({ statusCode: 200, data: { nextOffset: 8 } });
      else if (req.url.endsWith("/complete")) req.success({ statusCode: 200, data: { uploadId: "up-sf-1", assetId: "asset-sf-1", state: "available" } });
      else if (req.url.endsWith("/v1/spring-films/quote")) req.success({ statusCode: 200, data: { data: { quoteId: "q-1", maxCostMinor: 1800, planDigest: "a".repeat(64) } } });
      else if (req.url.endsWith("/v1/spring-films") && req.method === "POST") req.success({ statusCode: 202, data: { data: { jobId: "job-1", revision: 1, stage: "CAST" } } });
      else if (req.url.endsWith("/v1/spring-films/job-1/approve")) req.success({ statusCode: 200, data: { data: { jobId: "job-1", revision: 1, stage: "FRAMES" } } });
      else if (req.url.endsWith("/v1/spring-films/job-1/shots/3/retry")) req.success({ statusCode: 200, data: { data: { jobId: "job-1", shot: 3, attempt: 2 } } });
      else if (req.url.endsWith("/v1/spring-films/job-1/cancel")) req.success({ statusCode: 200, data: { data: { jobId: "job-1", stage: "CANCELLED" } } });
      else if (req.url.endsWith("/v1/spring-films/job-1/delivery")) req.success({ statusCode: 200, data: { data: { downloadPath: "/v1/spring-films/job-1/media/final.mp4?token=abc" } } });
      else if (req.url.endsWith("/v1/spring-films/job-1") && req.method === "DELETE") req.success({ statusCode: 200, data: { data: { jobId: "job-1", stage: "DELETED" } } });
      else req.success({ statusCode: 200, data: { data: { jobId: "job-1", stage: "WAIT_CAST_REVIEW" } } });
    },
  };

  const api = loadCjs("services/api.js", {
    require: () => ({ requireSession: () => ({ accessToken: "t".repeat(24), actorId: "user-1", purpose: "age_transformation" }), clear() {} }),
    wx: wxRuntime,
  });
  const sha256 = loadCjs("services/sha256.js");
  const upload = loadCjs("services/upload.js", {
    require: (s) => (s === "./api" ? api : s === "./sha256" ? sha256 : null),
    wx: wxRuntime,
  });
  const service = loadCjs("pages/spring-film/service.js", {
    require: (s) => {
      if (s === "../../services/api") return api;
      if (s === "../../services/upload") return upload;
      if (s === "../../services/session") return { requireSession: () => ({ actorId: "user-1", accessToken: "t".repeat(24), purpose: "age_transformation" }) };
      if (s === "./policy") return policy;
      throw new Error("unexpected require: " + s);
    },
    wx: wxRuntime,
  });

  assert.throws(() => api.productionOrigin(LOOPBACK_HTTP), /PRODUCTION_API_CONFIGURATION_INVALID/);
  assert.throws(() => api.productionOrigin(LOCALHOST_HTTPS), /PRODUCTION_API_CONFIGURATION_INVALID/);

  const file = await service.preflightSource("/tmp/portrait.png");
  assert.equal(file.contentType, "image/png");
  const uploaded = await service.uploadPrivateSource(file, () => {});
  assert.equal(uploaded.assetId, "asset-sf-1");

  await service.grantConsent("asset-sf-1", "consent-sf-1");
  await service.quote({ aspect: "16:9", motif: 0, includeOptionalTails: false });
  await service.create({
    sourceAssetId: "asset-sf-1",
    consentId: "consent-sf-1",
    quoteId: "q-1",
    maxCostMinor: 1800,
    greeting: "新春快乐",
    planDigest: "a".repeat(64),
    adultSingleConfirmed: true,
  }, "idem-create-1");
  await service.get("job-1");
  await service.approveCast("job-1", { castDigest: "b".repeat(64), expectedRevision: 1 }, "idem-approve-1");
  await service.retryShot("job-1", 3, "idem-retry-3");
  await service.cancel("job-1", "idem-cancel-1");
  await service.delivery("job-1");
  await service.remove("job-1", "idem-del-1");

  assert.ok(requests.length >= 11);
  assert.ok(requests.every((r) => r.header["X-Purpose"] === "spring_film"));
  const approveReq = requests.find((r) => r.url.endsWith("/approve"));
  assert.equal(approveReq.header["If-Match"], "\"1\"");

  await assert.rejects(
    () => service.create({
      sourceAssetId: "asset-sf-1",
      consentId: "consent-sf-1",
      quoteId: "q-1",
      maxCostMinor: 1800,
      greeting: "新春快乐",
      planDigest: "a".repeat(64),
      adultSingleConfirmed: false,
    }, "idem-bad"),
    /ADULT_SINGLE_CONFIRMATION_REQUIRED/,
  );

  const validated = validateMiniProgram();
  assert.ok(validated.packages.main <= 2_000_000);
  assert.ok(validated.packages["pages/spring-film"] <= 2_000_000);
});
