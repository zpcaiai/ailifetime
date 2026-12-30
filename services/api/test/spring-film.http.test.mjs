import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { deflateSync } from "node:zlib";
const { createCapabilityRegistry } = await import("@ltm/capabilities").catch(() => ({ createCapabilityRegistry: () => ({}) }));
import {
  LifeTimeMachineRuntime,
  SPRING_FILM_POLICY_VERSION,
  SPRING_FILM_PURPOSE,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  FileSpringFilmObjectStore,
  SpringFilmScopedMediaVault,
  SpringFilmService,
  SqliteSpringFilmStore,
  StaticTokenAuthenticator,
  createApiServer,
} from "../dist/index.js";

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i];
    for (let k = 0; k < 8; k += 1) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  return (c ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const t = Buffer.from(type, "ascii");
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}
function syntheticPng(seed = 80) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(640, 0); ihdr.writeUInt32BE(640, 4); ihdr[8] = 8; ihdr[9] = 2;
  const rowLen = 1 + 640 * 3;
  const raw = Buffer.alloc(rowLen * 640, seed);
  for (let y = 0; y < 640; y += 1) raw[y * rowLen] = 0;
  return Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", deflateSync(raw, { level: 1 })), pngChunk("IEND", Buffer.alloc(0))]);
}
function syntheticMp4(seed) {
  return Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from("ftypmp42"), Buffer.alloc(96, seed)]);
}

function dispatchInProcess(server, method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : (Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body), "utf8"));
    const normHeaders = {};
    if (payload && !Buffer.isBuffer(body)) normHeaders["content-type"] = "application/json";
    if (payload) normHeaders["content-length"] = String(payload.byteLength);
    for (const [k, v] of Object.entries(headers)) normHeaders[k.toLowerCase()] = String(v);

    const req = new Readable({
      read() {
        if (payload) this.push(payload);
        this.push(null);
      },
    });
    req.method = method;
    req.url = path;
    req.headers = normHeaders;
    req.socket = { remoteAddress: "127.0.0.1", destroy() {} };

    const resHeaders = {};
    const chunks = [];
    const res = new EventEmitter();
    res.statusCode = 200;
    res.headersSent = false;
    res.writableEnded = false;
    res.setHeader = (k, v) => { resHeaders[String(k).toLowerCase()] = v; };
    res.getHeader = (k) => resHeaders[String(k).toLowerCase()];
    res.removeHeader = (k) => { delete resHeaders[String(k).toLowerCase()]; };
    res.writeHead = (code, hdrs) => {
      res.statusCode = code;
      if (hdrs && typeof hdrs === "object") {
        for (const [k, v] of Object.entries(hdrs)) resHeaders[String(k).toLowerCase()] = v;
      }
      res.headersSent = true;
      return res;
    };
    res.write = (chunk) => {
      res.headersSent = true;
      if (chunk !== undefined && chunk !== null) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8"));
      }
      return true;
    };
    res.end = (chunk) => {
      if (chunk !== undefined && chunk !== null) res.write(chunk);
      res.headersSent = true;
      res.writableEnded = true;
      const buf = Buffer.concat(chunks);
      const ct = String(resHeaders["content-type"] ?? "");
      res.emit("finish");
      res.emit("close");
      resolve({
        status: res.statusCode,
        headers: resHeaders,
        raw: buf,
        json: ct.includes("application/json") && buf.length > 0 ? JSON.parse(buf.toString("utf8")) : null,
      });
    };
    try {
      server.emit("request", req, res);
    } catch (err) {
      reject(err);
    }
  });
}

let activeServer = null;
let useInProcess = false;

function unixRequest(socketPath, method, path, { headers = {}, body } = {}) {
  if (useInProcess) return dispatchInProcess(activeServer, method, path, { headers, body });
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : (Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body), "utf8"));
    const req = http.request(
      {
        socketPath,
        method,
        path,
        headers: {
          ...(payload && !Buffer.isBuffer(body) ? { "content-type": "application/json" } : {}),
          ...(payload ? { "content-length": String(payload.byteLength) } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          const ct = String(res.headers["content-type"] ?? "");
          resolve({
            status: res.statusCode,
            headers: res.headers,
            raw: buf,
            json: ct.includes("application/json") && buf.length > 0 ? JSON.parse(buf.toString("utf8")) : null,
          });
        });
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

test("S07 HTTP E2E: /v1/spring-films full contract over createApiServer (quote, 202 create, ETag approve, retry, delivery, cross-tenant 404, delete)", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-sf-http-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const now = new Date("2026-12-28T05:00:00.000Z");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "runtime.sqlite"),
    allowLegacyConsentPolicy: true,
    clock: { now: () => now },
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    trustedEvidenceKeys: [{
      issuer: "http-issuer",
      provider: "http-id",
      keyId: "http-k1",
      algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      allowedScopes: ["identity.participant.register:*"],
      allowedEnvironments: ["sandbox"],
    }],
  });

  const enroll = (tenantId, userId, n) => {
    const svc = { actorId: "svc", tenantId, roles: ["platform_admin", "service_account"], purpose: "identity_verification", requestId: `r${n}`, operationId: `o${n}`, stepUp: true };
    const expiresAt = "2026-12-30T05:00:00.000Z";
    const mutation = { operation: "participant.register", tenantId, participantId: userId, ownerActorId: userId, minorStatus: "adult", expiresAt, expectedVersion: null };
    runtime.registerExternalEvidence(svc, {
      evidence: signExternalEvidence({
        version: "ltm.external-evidence.v1", evidenceId: `ev${n}`, tenantId, issuer: "http-issuer", provider: "http-id",
        environment: "sandbox", scope: participantEvidenceScope(mutation), artifactSha256: "a".repeat(64),
        issuedAt: "2026-12-28T04:50:00.000Z", expiresAt: "2026-12-30T06:00:00.000Z",
        nonce: `http-spring-nonce-0123456789-${n}`, replayPolicy: "single_use", algorithm: "Ed25519", keyId: "http-k1",
      }, privateKey.export({ type: "pkcs8", format: "pem" }).toString()),
      idempotencyKey: `evk${n}`,
    });
    runtime.registerParticipant(svc, { participantId: userId, ownerActorId: userId, minorStatus: "adult", expiresAt, expectedVersion: null, evidenceId: `ev${n}`, idempotencyKey: `rk${n}` });
  };
  enroll("tenant-1", "owner-1", 1);
  enroll("tenant-2", "intruder-2", 2);

  const ownerActor = { tenantId: "tenant-1", actorId: "owner-1", roles: ["consumer"], purpose: SPRING_FILM_PURPOSE, requestId: "init" };
  runtime.grantConsent(ownerActor, {
    id: "consent-http-sf-1",
    participantId: "owner-1",
    grantorCapacity: "self",
    purpose: SPRING_FILM_PURPOSE,
    scope: { resource: "media.asset:upload-src-1", actions: ["ingest", "spring_film", "delete"] },
    policyVersion: SPRING_FILM_POLICY_VERSION,
    evidenceHash: "c".repeat(64),
    idempotencyKey: "g-http-sf-1",
  });

  const store = new SqliteSpringFilmStore(join(dir, "sf.sqlite"));
  const vault = new SpringFilmScopedMediaVault({
    objects: new FileSpringFilmObjectStore(join(dir, "objects")),
    signingSecret: "http-e2e-spring-film-hmac-secret!",
    now: () => now,
  });
  let seq = 1;
  const springFilmService = new SpringFilmService({
    store,
    runtime,
    vault,
    provider: {
      providerName: "google-vertex",
      imageModel: "gemini-2.5-flash-image",
      videoModel: "veo-3.1-generate-001",
      generateImage: async () => syntheticPng((seq++ * 19) % 230 + 10),
      startVideo: async () => `op-http-${seq++}`,
      pollVideo: async (op) => syntheticMp4((Number(op.split("-").at(-1)) * 13) % 240 + 5),
    },
    composer: {
      compose: async () => ({
        mp4Bytes: syntheticMp4(200),
        verification: {
          codec: "h264", pixelFormat: "yuv420p", audioCodec: "aac", sampleRateHz: 48000, audioChannels: 2,
          fps: 24, totalFrames: 720, durationSeconds: 30, cutFrames: [0, 96, 192, 288, 384, 480, 576, 720],
          decodedCleanly: true, captionsVerified: true, aiLabelBurned: true,
        },
      }),
    },
    rawUploads: { readUploadedBytes: async () => syntheticPng(100) },
    now: () => now,
  });

  const ownerToken = "owner-secret-bearer-token-123456";
  const intruderToken = "intruder-secret-bearer-token-123456";
  const ageOnlyToken = "age-only-secret-bearer-token-123456";
  const server = createApiServer({
    runtime,
    capabilityRegistry: createCapabilityRegistry(),
    appEnvironment: "test",
    staticDirectory: null,
    springFilm: { service: springFilmService, vault },
    authenticator: new StaticTokenAuthenticator([
      { token: ownerToken, actorId: "owner-1", tenantId: "tenant-1", roles: ["consumer"], allowedPurposes: ["spring_film", "age_transformation"] },
      { token: intruderToken, actorId: "intruder-2", tenantId: "tenant-2", roles: ["consumer"], allowedPurposes: ["spring_film"] },
      { token: ageOnlyToken, actorId: "owner-1", tenantId: "tenant-1", roles: ["consumer"], allowedPurposes: ["age_transformation"] },
    ]),
  });

  activeServer = server;
  const socketPath = join(dir, "api.sock");
  await new Promise((resolve, reject) => {
    const onErr = (err) => {
      if (err && (err.code === "EPERM" || err.code === "EACCES")) {
        useInProcess = true;
        resolve();
      } else {
        reject(err);
      }
    };
    server.once("error", onErr);
    server.listen(socketPath, () => {
      server.off("error", onErr);
      resolve();
    });
  });
  t.after(async () => {
    if (!useInProcess && server.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    store.close();
    runtime.close();
  });

  const ownerHeaders = { authorization: `Bearer ${ownerToken}`, "x-purpose": "spring_film" };
  const intruderHeaders = { authorization: `Bearer ${intruderToken}`, "x-purpose": "spring_film" };

  // 1. Wrong purpose rejected
  const wrongPurposeRes = await unixRequest(socketPath, "POST", "/v1/spring-films/quote", {
    headers: { authorization: `Bearer ${ownerToken}`, "x-purpose": "age_transformation" },
    body: { aspect: "16:9", motif: 0 },
  });
  assert.equal([400, 403].includes(wrongPurposeRes.status), true, JSON.stringify(wrongPurposeRes.json));
  assert.equal(wrongPurposeRes.json.error.code, "PURPOSE_REQUIRED");

  // 2. Quote
  const quoteRes = await unixRequest(socketPath, "POST", "/v1/spring-films/quote", {
    headers: ownerHeaders,
    body: { aspect: "16:9", motif: 0, includeOptionalTails: false },
  });
  assert.equal(quoteRes.status, 200);
  const quote = quoteRes.json.data;
  assert.equal(quote.scope.billedVideoSeconds, 56);

  // 3. Reject caller body attempting to override tenantId / actorId
  const spoofRes = await unixRequest(socketPath, "POST", "/v1/spring-films", {
    headers: { ...ownerHeaders, "idempotency-key": "idem-spoof" },
    body: {
      tenantId: "spoofed-tenant",
      sourceAssetId: "upload-src-1",
      consentId: "consent-http-sf-1",
      quoteId: quote.quoteId,
      maxCostMinor: quote.maxCostMinor,
      planDigest: quote.planDigest,
      adultSingleConfirmed: true,
    },
  });
  assert.equal(spoofRes.status, 422);

  // 4. Create -> 202 Accepted, replay -> 202 with X-Idempotent-Replayed, mutated body -> 409
  const createBody = {
    sourceAssetId: "upload-src-1",
    consentId: "consent-http-sf-1",
    quoteId: quote.quoteId,
    maxCostMinor: quote.maxCostMinor,
    greeting: "万事胜意",
    planDigest: quote.planDigest,
    adultSingleConfirmed: true,
  };
  const createRes = await unixRequest(socketPath, "POST", "/v1/spring-films", {
    headers: { ...ownerHeaders, "idempotency-key": "idem-http-create-1" },
    body: createBody,
  });
  assert.equal(createRes.status, 202);
  assert.equal(createRes.headers.etag, '"1"');
  const jobId = createRes.json.data.jobId;

  const replayRes = await unixRequest(socketPath, "POST", "/v1/spring-films", {
    headers: { ...ownerHeaders, "idempotency-key": "idem-http-create-1" },
    body: createBody,
  });
  assert.equal(replayRes.status, 202);
  assert.equal(replayRes.headers["x-idempotent-replayed"], "true");

  const conflictRes = await unixRequest(socketPath, "POST", "/v1/spring-films", {
    headers: { ...ownerHeaders, "idempotency-key": "idem-http-create-1" },
    body: { ...createBody, greeting: "异体请求" },
  });
  assert.equal(conflictRes.status, 409);

  // 5. Advance A..D -> WAIT_CAST_REVIEW, verify cast preview token works for owner and 404 for intruder
  for (let i = 0; i < 4; i += 1) await springFilmService.advanceOneStep("tenant-1", "owner-1", jobId);
  const statusRes = await unixRequest(socketPath, "GET", `/v1/spring-films/${jobId}`, { headers: ownerHeaders });
  assert.equal(statusRes.status, 200);
  assert.equal(statusRes.json.data.stage, "WAIT_CAST_REVIEW");
  assert.equal(statusRes.json.data.castReferences.length, 4);

  const previewPath = statusRes.json.data.castReferences[0].previewPath;
  const ownerPreview = await unixRequest(socketPath, "GET", previewPath, { headers: ownerHeaders });
  assert.equal(ownerPreview.status, 200);
  assert.equal(ownerPreview.headers["content-type"], "image/png");

  const intruderStatus = await unixRequest(socketPath, "GET", `/v1/spring-films/${jobId}`, { headers: intruderHeaders });
  assert.equal(intruderStatus.status, 404);
  const intruderPreview = await unixRequest(socketPath, "GET", previewPath, { headers: intruderHeaders });
  assert.equal(intruderPreview.status, 404);

  // 6. Approve cast with stale If-Match -> 409; matching If-Match -> 200
  const staleApprove = await unixRequest(socketPath, "POST", `/v1/spring-films/${jobId}/approve`, {
    headers: { ...ownerHeaders, "idempotency-key": "idem-ap-stale", "if-match": '"9"' },
    body: { castDigest: statusRes.json.data.castDigest, checklistConfirmed: true },
  });
  assert.equal(staleApprove.status, 409);

  const okApprove = await unixRequest(socketPath, "POST", `/v1/spring-films/${jobId}/approve`, {
    headers: { ...ownerHeaders, "idempotency-key": "idem-ap-ok", "if-match": '"1"' },
    body: { castDigest: statusRes.json.data.castDigest, checklistConfirmed: true },
  });
  assert.equal(okApprove.status, 200);
  assert.equal(okApprove.json.data.stage, "FRAMES");

  // 7. Advance remaining frames, clips, and render -> REVIEW -> visual review -> READY -> delivery
  for (let i = 0; i < 40; i += 1) {
    const step = await springFilmService.advanceOneStep("tenant-1", "owner-1", jobId);
    if (step.stage === "REVIEW") break;
  }
  const revRes = await unixRequest(socketPath, "POST", `/v1/spring-films/${jobId}/review`, {
    headers: { ...ownerHeaders, "idempotency-key": "idem-rev-1" },
    body: { decision: "approve" },
  });
  assert.equal(revRes.status, 200);
  assert.equal(revRes.json.data.stage, "READY");

  const delivRes = await unixRequest(socketPath, "GET", `/v1/spring-films/${jobId}/delivery`, { headers: ownerHeaders });
  assert.equal(delivRes.status, 200);
  const mp4Dl = await unixRequest(socketPath, "GET", delivRes.json.data.video.downloadPath, { headers: ownerHeaders });
  assert.equal(mp4Dl.status, 200);
  assert.equal(mp4Dl.headers["content-type"], "video/mp4");

  const srtDl = await unixRequest(socketPath, "GET", delivRes.json.data.captions.downloadPath, { headers: ownerHeaders });
  assert.equal(srtDl.status, 200);
  assert.match(srtDl.raw.toString("utf8"), /万事胜意/);

  // 8. DELETE /v1/spring-films/{jobId} purges media and invalidates previously issued download links
  const delRes = await unixRequest(socketPath, "DELETE", `/v1/spring-films/${jobId}`, {
    headers: { ...ownerHeaders, "idempotency-key": "idem-del-http-1" },
  });
  assert.equal(delRes.status, 200);
  assert.equal(delRes.json.data.stage, "DELETED");

  const afterDelMp4 = await unixRequest(socketPath, "GET", delivRes.json.data.video.downloadPath, { headers: ownerHeaders });
  assert.equal(afterDelMp4.status, 404);
});
