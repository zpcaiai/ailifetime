import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { deflateSync } from "node:zlib";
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
  SpringFilmWorker,
  SqliteSpringFilmStore,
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
function syntheticPng(seed = 77) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(640, 0); ihdr.writeUInt32BE(640, 4); ihdr[8] = 8; ihdr[9] = 2;
  const rowLen = 1 + 640 * 3;
  const raw = Buffer.alloc(rowLen * 640, seed);
  for (let y = 0; y < 640; y += 1) raw[y * rowLen] = 0;
  return Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", deflateSync(raw, { level: 1 })), pngChunk("IEND", Buffer.alloc(0))]);
}
function syntheticMp4(tag) {
  return Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from("ftypmp42"), Buffer.alloc(64, tag)]);
}

test("S09: SpringFilmWorker drains background queue to WAIT_CAST_REVIEW, pauses cleanly, then drains post-approval frames/clips/render to REVIEW under dual-worker contention", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-sf-worker-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const now = new Date("2026-12-28T06:00:00.000Z");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "rt.sqlite"),
    allowLegacyConsentPolicy: true,
    clock: { now: () => now },
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    trustedEvidenceKeys: [{
      issuer: "wk-issuer", provider: "wk-id", keyId: "wk-k1", algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      allowedScopes: ["identity.participant.register:*"], allowedEnvironments: ["sandbox"],
    }],
  });
  const idSvc = { actorId: "id-svc", tenantId: "t-wk", roles: ["platform_admin", "service_account"], purpose: "identity_verification", requestId: "r1", operationId: "o1", stepUp: true };
  const mutation = { operation: "participant.register", tenantId: "t-wk", participantId: "u-wk", ownerActorId: "u-wk", minorStatus: "adult", expiresAt: "2026-12-30T06:00:00.000Z", expectedVersion: null };
  runtime.registerExternalEvidence(idSvc, {
    evidence: signExternalEvidence({
      version: "ltm.external-evidence.v1", evidenceId: "ev-wk-1", tenantId: "t-wk", issuer: "wk-issuer", provider: "wk-id",
      environment: "sandbox", scope: participantEvidenceScope(mutation), artifactSha256: "c".repeat(64),
      issuedAt: "2026-12-28T05:55:00.000Z", expiresAt: "2026-12-30T07:00:00.000Z", nonce: "spring-film-worker-nonce-12345",
      replayPolicy: "single_use", algorithm: "Ed25519", keyId: "wk-k1",
    }, privateKey.export({ type: "pkcs8", format: "pem" }).toString()),
    idempotencyKey: "ev-wk-k1",
  });
  runtime.registerParticipant(idSvc, { ...mutation, evidenceId: "ev-wk-1", idempotencyKey: "reg-wk-k1" });

  const actor = { tenantId: "t-wk", actorId: "u-wk", roles: ["consumer"], purpose: SPRING_FILM_PURPOSE, requestId: "wk-req" };
  runtime.grantConsent(actor, {
    id: "consent-wk-1", participantId: "u-wk", grantorCapacity: "self", purpose: SPRING_FILM_PURPOSE,
    scope: { resource: "media.asset:src-wk-1", actions: ["ingest", "spring_film", "delete"] },
    policyVersion: SPRING_FILM_POLICY_VERSION, evidenceHash: "e".repeat(64), idempotencyKey: "g-wk-1",
  });

  const store = new SqliteSpringFilmStore(join(dir, "wk.sqlite"));
  t.after(() => { store.close(); runtime.close(); });
  const vault = new SpringFilmScopedMediaVault({
    objects: new FileSpringFilmObjectStore(join(dir, "vault")),
    signingSecret: "worker-spring-film-hmac-secret-32b!",
    now: () => now,
  });

  let imageCount = 0;
  let videoCount = 0;
  const service = new SpringFilmService({
    store, runtime, vault,
    provider: {
      providerName: "google-vertex", imageModel: "gemini-2.5-flash-image", videoModel: "veo-3.1-generate-001",
      generateImage: async () => { imageCount += 1; return syntheticPng(imageCount + 20); },
      startVideo: async () => { videoCount += 1; return `op-wk-${videoCount}`; },
      pollVideo: async (op) => syntheticMp4(Number(op.split("-").at(-1))),
    },
    composer: {
      compose: async () => ({
        mp4Bytes: syntheticMp4(199),
        verification: {
          codec: "h264", pixelFormat: "yuv420p", audioCodec: "aac", sampleRateHz: 48000, audioChannels: 2,
          fps: 24, totalFrames: 720, durationSeconds: 30, cutFrames: [0, 96, 192, 288, 384, 480, 576, 720],
          decodedCleanly: true, captionsVerified: true, aiLabelBurned: true,
        },
      }),
    },
    rawUploads: { readUploadedBytes: async () => syntheticPng(15) },
    now: () => now,
  });

  const q = service.quote(actor, { aspect: "16:9", motif: 1, includeOptionalTails: false });
  const created = await service.create(actor, {
    sourceAssetId: "src-wk-1", consentId: "consent-wk-1", quoteId: q.quoteId,
    maxCostMinor: q.maxCostMinor, greeting: "新春顺遂", planDigest: q.planDigest, adultSingleConfirmed: true,
  }, "idem-wk-create");

  const workerA = new SpringFilmWorker({ store, service, workerId: "worker-a" });
  const workerB = new SpringFilmWorker({ store, service, workerId: "worker-b" });

  // Drain cast A-D with two concurrent workers; must stop at WAIT_CAST_REVIEW with exact 4 image calls & 0 video calls
  for (let i = 0; i < 6; i += 1) {
    await Promise.all([workerA.runOnce(), workerB.runOnce()]);
  }
  const atReview = service.getStatus(actor, created.jobId);
  assert.equal(atReview.stage, "WAIT_CAST_REVIEW");
  assert.equal(imageCount, 4);
  assert.equal(videoCount, 0);

  // Idle tick while waiting for human approval does nothing
  const idleRes = await workerA.runOnce();
  assert.equal(idleRes.processedCount, 0);

  // Approve cast, then run background loop via AbortController until REVIEW
  service.approveCast(actor, created.jobId, { expectedRevision: atReview.revision, castDigest: atReview.castDigest, checklistConfirmed: true }, "idem-wk-approve");
  const ac = new AbortController();
  const loopPromise = workerA.start({ pollIntervalMs: 5, signal: ac.signal });
  for (let i = 0; i < 40; i += 1) {
    if (service.getStatus(actor, created.jobId).stage === "REVIEW") break;
    await new Promise((r) => setTimeout(r, 15));
  }
  ac.abort();
  await loopPromise;

  const finalStatus = service.getStatus(actor, created.jobId);
  assert.equal(finalStatus.stage, "REVIEW");
  assert.equal(imageCount, 11);
  assert.equal(videoCount, 7);
});
