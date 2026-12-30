import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { EventEmitter } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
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
  FfmpegSpringFilmComposer,
  FileSpringFilmObjectStore,
  SpringFilmScopedMediaVault,
  SpringFilmService,
  SqliteSpringFilmStore,
  StaticTokenAuthenticator,
  createApiServer,
} from "../dist/index.js";

const cjkProbe = spawnSync("fc-list", [":lang=zh"], { encoding: "utf8" });
const hasFfmpeg = spawnSync("ffmpeg", ["-version"], { stdio: "ignore" }).status === 0 &&
  spawnSync("ffprobe", ["-version"], { stdio: "ignore" }).status === 0 &&
  cjkProbe.status === 0 &&
  Boolean(cjkProbe.stdout && cjkProbe.stdout.trim().length > 0);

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

function makeRealTestMp4Clip(shotNo) {
  const dur = shotNo === 7 ? 7 : 5;
  const hexColor = `${(shotNo * 31).toString(16).padStart(2, "0")}6040`;
  return execFileSync("ffmpeg", [
    "-v", "error", "-f", "lavfi",
    "-i", `color=c=0x${hexColor}:s=640x360:d=${dur}:r=24`,
    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-threads", "2",
    "-movflags", "frag_keyframe+empty_moov", "-f", "mp4", "pipe:1",
  ]);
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


test("Real FfmpegSpringFilmComposer E2E: HTTP API synthesizes and delivers a verified 720-frame 24fps H.264+AAC 30s MP4", { skip: !hasFfmpeg ? "ffmpeg/ffprobe not installed on host PATH" : false }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-sf-real-ffmpeg-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const now = new Date("2026-12-28T05:00:00.000Z");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "rt.sqlite"),
    allowLegacyConsentPolicy: true,
    clock: { now: () => now },
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    trustedEvidenceKeys: [{
      issuer: "ff-issuer",
      provider: "ff-id",
      keyId: "ff-k1",
      algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      allowedScopes: ["identity.participant.register:*"],
      allowedEnvironments: ["sandbox"],
    }],
  });
  const idSvc = {
    actorId: "id-svc",
    tenantId: "tenant-ff",
    roles: ["platform_admin", "service_account"],
    purpose: "identity_verification",
    requestId: "ff-reg-1",
    operationId: "op-ff-reg-1",
    stepUp: true,
  };
  const expiresAt = "2026-12-30T05:00:00.000Z";
  const mutation = {
    operation: "participant.register",
    tenantId: "tenant-ff",
    participantId: "actor-ff",
    ownerActorId: "actor-ff",
    minorStatus: "adult",
    expiresAt,
    expectedVersion: null,
  };
  runtime.registerExternalEvidence(idSvc, {
    evidence: signExternalEvidence({
      version: "ltm.external-evidence.v1",
      evidenceId: "ev-ff-1",
      tenantId: "tenant-ff",
      issuer: "ff-issuer",
      provider: "ff-id",
      environment: "sandbox",
      scope: participantEvidenceScope(mutation),
      artifactSha256: "d".repeat(64),
      issuedAt: "2026-12-28T04:55:00.000Z",
      expiresAt: "2026-12-30T06:00:00.000Z",
      nonce: "spring-film-ffmpeg-nonce-12345",
      replayPolicy: "single_use",
      algorithm: "Ed25519",
      keyId: "ff-k1",
    }, privateKey.export({ type: "pkcs8", format: "pem" }).toString()),
    idempotencyKey: "ev-ff-k1",
  });
  runtime.registerParticipant(idSvc, {
    participantId: "actor-ff",
    ownerActorId: "actor-ff",
    minorStatus: "adult",
    expiresAt,
    expectedVersion: null,
    evidenceId: "ev-ff-1",
    idempotencyKey: "reg-ff-k1",
  });

  const owner = { tenantId: "tenant-ff", actorId: "actor-ff", roles: ["consumer"], purpose: SPRING_FILM_PURPOSE, requestId: "ff0" };
  runtime.grantConsent(owner, {
    id: "consent-ff-1",
    participantId: "actor-ff",
    grantorCapacity: "self",
    purpose: SPRING_FILM_PURPOSE,
    scope: { resource: "media.asset:src-ff-1", actions: ["ingest", "spring_film", "delete"] },
    policyVersion: SPRING_FILM_POLICY_VERSION,
    evidenceHash: "f".repeat(64),
    idempotencyKey: "g-ff-1",
  });

  const store = new SqliteSpringFilmStore(join(dir, "sf.sqlite"));
  const vault = new SpringFilmScopedMediaVault({
    objects: new FileSpringFilmObjectStore(join(dir, "vault")),
    signingSecret: "real-ffmpeg-spring-film-hmac-secret!",
    now: () => now,
  });

  let imgIdx = 1;
  let vidIdx = 0;
  const service = new SpringFilmService({
    store,
    runtime,
    vault,
    provider: {
      providerName: "google-vertex",
      imageModel: "gemini-2.5-flash-image",
      videoModel: "veo-3.1-generate-001",
      generateImage: async () => syntheticPng((imgIdx++ * 23) % 230 + 10),
      startVideo: async () => { vidIdx += 1; return `op-real-ff-${vidIdx}`; },
      pollVideo: async (op) => makeRealTestMp4Clip(Number(op.split("-").at(-1))),
    },
    composer: new FfmpegSpringFilmComposer("python3"),
    rawUploads: { readUploadedBytes: async () => syntheticPng(91) },
    now: () => now,
  });

  const token = "real-ffmpeg-owner-bearer-token-12345";
  const server = createApiServer({
    runtime,
    capabilityRegistry: createCapabilityRegistry(),
    appEnvironment: "test",
    staticDirectory: null,
    springFilm: { service, vault },
    authenticator: new StaticTokenAuthenticator([
      { token, actorId: "actor-ff", tenantId: "tenant-ff", roles: ["consumer"], allowedPurposes: ["spring_film"] },
    ]),
  });

  activeServer = server;
  const sock = join(dir, "ff.sock");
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
    server.listen(sock, () => {
      server.off("error", onErr);
      resolve();
    });
  });
  t.after(async () => {
    if (!useInProcess && server.listening) {
      await new Promise((r) => server.close(r));
    }
    store.close();
    runtime.close();
  });

  const hdr = { authorization: `Bearer ${token}`, "x-purpose": "spring_film" };
  const q = (await unixRequest(sock, "POST", "/v1/spring-films/quote", {
    headers: hdr, body: { aspect: "16:9", motif: 0, includeOptionalTails: false },
  })).json.data;

  const jobId = (await unixRequest(sock, "POST", "/v1/spring-films", {
    headers: { ...hdr, "idempotency-key": "idem-ff-create" },
    body: {
      sourceAssetId: "src-ff-1", consentId: "consent-ff-1", quoteId: q.quoteId,
      maxCostMinor: q.maxCostMinor, greeting: "阖家团圆年年好", planDigest: q.planDigest, adultSingleConfirmed: true,
    },
  })).json.data.jobId;

  for (let i = 0; i < 4; i += 1) await service.advanceOneStep("tenant-ff", "actor-ff", jobId);
  const st = (await unixRequest(sock, "GET", `/v1/spring-films/${jobId}`, { headers: hdr })).json.data;
  await unixRequest(sock, "POST", `/v1/spring-films/${jobId}/approve`, {
    headers: { ...hdr, "idempotency-key": "idem-ff-ap", "if-match": '"1"' },
    body: { castDigest: st.castDigest, checklistConfirmed: true },
  });

  for (let i = 0; i < 30; i += 1) {
    const s = await service.advanceOneStep("tenant-ff", "actor-ff", jobId);
    if (s.stage === "REVIEW") break;
  }
  await unixRequest(sock, "POST", `/v1/spring-films/${jobId}/review`, {
    headers: { ...hdr, "idempotency-key": "idem-ff-rev" },
    body: { decision: "approve" },
  });

  const deliv = (await unixRequest(sock, "GET", `/v1/spring-films/${jobId}/delivery`, { headers: hdr })).json.data;
  const mp4Res = await unixRequest(sock, "GET", deliv.video.downloadPath, { headers: hdr });
  assert.equal(mp4Res.status, 200);

  const savedMp4 = join(dir, "delivered.mp4");
  writeFileSync(savedMp4, mp4Res.raw);
  const probe = JSON.parse(execFileSync("ffprobe", [
    "-v", "error", "-show_streams", "-show_format", "-of", "json", savedMp4,
  ], { encoding: "utf8" }));
  const v = probe.streams.find((s) => s.codec_type === "video");
  const a = probe.streams.find((s) => s.codec_type === "audio");
  assert.equal(v.codec_name, "h264");
  assert.equal(v.pix_fmt, "yuv420p");
  assert.equal(v.width, 1280);
  assert.equal(v.height, 720);
  assert.equal(v.avg_frame_rate, "24/1");
  assert.equal(Number(v.nb_frames), 720);
  assert.equal(a.codec_name, "aac");
  assert.equal(a.sample_rate, "48000");
  assert.equal(a.channels, 2);
  assert.ok(Math.abs(Number(probe.format.duration) - 30) <= 0.042);
});
