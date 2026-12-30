import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { deflateSync } from "node:zlib";
import {
  DomainError,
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
function syntheticPng(seedByte = 42, width = 640, height = 640) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4); ihdr[8] = 8; ihdr[9] = 2;
  const rowLen = 1 + width * 3;
  const raw = Buffer.alloc(rowLen * height, seedByte);
  for (let y = 0; y < height; y += 1) raw[y * rowLen] = 0;
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("eXIf", Buffer.from("MM\x00*\x00\x00\x00\x08PrivateGPS", "binary")),
    pngChunk("IDAT", deflateSync(raw, { level: 1 })),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}
function syntheticMp4(tagByte) {
  return Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from("ftypmp42"), Buffer.alloc(64, tagByte)]);
}

function setupRuntimeWithAdult(dir, now = new Date("2026-12-28T05:00:00.000Z")) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "core-runtime.sqlite"),
    allowLegacyConsentPolicy: true,
    clock: { now: () => now },
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    trustedEvidenceKeys: [{
      issuer: "sf-issuer",
      provider: "sf-id",
      keyId: "sf-k1",
      algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      allowedScopes: ["identity.participant.register:*"],
      allowedEnvironments: ["sandbox"],
    }],
  });
  const registerAdult = (tenantId, participantId, idx) => {
    const service = {
      actorId: "id-svc",
      tenantId,
      roles: ["platform_admin", "service_account"],
      purpose: "identity_verification",
      requestId: `reg-${idx}`,
      operationId: `op-reg-${idx}`,
      stepUp: true,
    };
    const expiresAt = "2026-12-30T05:00:00.000Z";
    const mutation = {
      operation: "participant.register",
      tenantId,
      participantId,
      ownerActorId: participantId,
      minorStatus: "adult",
      expiresAt,
      expectedVersion: null,
    };
    runtime.registerExternalEvidence(service, {
      evidence: signExternalEvidence({
        version: "ltm.external-evidence.v1",
        evidenceId: `ev-${idx}`,
        tenantId,
        issuer: "sf-issuer",
        provider: "sf-id",
        environment: "sandbox",
        scope: participantEvidenceScope(mutation),
        artifactSha256: "e".repeat(64),
        issuedAt: "2026-12-28T04:55:00.000Z",
        expiresAt: "2026-12-30T06:00:00.000Z",
        nonce: `spring-film-nonce-0123456789-${idx}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: "sf-k1",
      }, privateKey.export({ type: "pkcs8", format: "pem" }).toString()),
      idempotencyKey: `ev-k-${idx}`,
    });
    runtime.registerParticipant(service, {
      participantId,
      ownerActorId: participantId,
      minorStatus: "adult",
      expiresAt,
      expectedVersion: null,
      evidenceId: `ev-${idx}`,
      idempotencyKey: `reg-k-${idx}`,
    });
  };
  registerAdult("tenant-a", "user-1", 1);
  registerAdult("tenant-a", "user-2", 2);
  registerAdult("tenant-b", "user-1", 3);
  runtime._testPublicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  return runtime;
}

test("S01-S14: SpringFilmService enforces raw provider billing quote, purpose isolation, A-only source purge, cast gate, polling/reconcile, retry, cancel, and cascade delete", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-sf-svc-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let nowMs = Date.parse("2026-12-28T05:00:00.000Z");
  const runtime = setupRuntimeWithAdult(dir, new Date(nowMs));
  const store = new SqliteSpringFilmStore(join(dir, "spring-film.sqlite"));
  t.after(() => store.close());
  const vault = new SpringFilmScopedMediaVault({
    objects: new FileSpringFilmObjectStore(join(dir, "vault")),
    signingSecret: "spring-film-test-signing-secret-32b",
    now: () => new Date(nowMs),
  });

  let imgSeq = 0;
  let vidSeq = 0;
  const polledOnce = new Set();
  let failNextNode = null;
  let timeoutNextNode = false;

  const provider = {
    providerName: "google-vertex",
    imageModel: "gemini-2.5-flash-image",
    videoModel: "veo-3.1-generate-001",
    async generateImage() {
      if (timeoutNextNode) {
        timeoutNextNode = false;
        throw new Error("AMBIGUOUS_UPSTREAM_TIMEOUT");
      }
      imgSeq += 1;
      return syntheticPng((imgSeq * 17) % 240 + 5);
    },
    async startVideo() {
      vidSeq += 1;
      return `op-veo-${vidSeq}`;
    },
    async pollVideo(opName) {
      if (failNextNode && opName === failNextNode) {
        failNextNode = null;
        throw new DomainError("DEPENDENCY_UNAVAILABLE", "simulated poll failure");
      }
      if (!polledOnce.has(opName)) {
        polledOnce.add(opName);
        return null;
      }
      const n = Number(opName.split("-").at(-1));
      return syntheticMp4(n + 10);
    },
  };

  const composer = {
    async compose({ clips }) {
      assert.equal(clips.length, 7);
      assert.equal(new Set(clips.map((c) => c.sha256)).size, 7);
      return {
        mp4Bytes: syntheticMp4(99),
        verification: {
          codec: "h264",
          pixelFormat: "yuv420p",
          audioCodec: "aac",
          sampleRateHz: 48000,
          audioChannels: 2,
          fps: 24,
          totalFrames: 720,
          durationSeconds: 30.004,
          cutFrames: [0, 96, 192, 288, 384, 480, 576, 720],
          decodedCleanly: true,
          captionsVerified: true,
          aiLabelBurned: true,
        },
      };
    },
  };

  const sourceBytes = syntheticPng(77);
  const service = new SpringFilmService({
    store,
    runtime,
    vault,
    provider,
    composer,
    rawUploads: {
      readUploadedBytes: async () => sourceBytes,
    },
    now: () => new Date(nowMs),
  });

  const actor = { tenantId: "tenant-a", actorId: "user-1", roles: ["consumer"], purpose: SPRING_FILM_PURPOSE, requestId: "r1" };
  const ageActor = { ...actor, purpose: "age_transformation" };
  const otherUser = { tenantId: "tenant-a", actorId: "user-2", roles: ["consumer"], purpose: SPRING_FILM_PURPOSE, requestId: "r2" };
  const crossTenant = { tenantId: "tenant-b", actorId: "user-1", roles: ["consumer"], purpose: SPRING_FILM_PURPOSE, requestId: "r3" };

  // S11: Provider raw 8s billing per shot -> 7 * 8 = 56 billed seconds (never under-quoted as 30s!)
  const q = service.quote(actor, { aspect: "16:9", motif: 0, includeOptionalTails: false });
  assert.equal(q.scope.logicalVideoSeconds, 30);
  assert.equal(q.scope.billedVideoSeconds, 56);
  assert.deepEqual(q.scope.billedShotSeconds, [8, 8, 8, 8, 8, 8, 8]);
  assert.equal(q.scope.imageTaskCount, 11);
  assert.equal(q.scope.videoTaskCount, 7);
  assert.equal(q.maxCostMinor, 11 * 40 + 56 * 50); // 3240

  // S02: age_transformation consent MUST NOT satisfy spring_film job creation
  runtime.grantConsent(ageActor, {
    id: "consent-age-1",
    participantId: "user-1",
    grantorCapacity: "self",
    purpose: "age_transformation",
    scope: { resource: "media.asset:src-photo-1", actions: ["ingest", "transform", "spring_film", "delete"] },
    policyVersion: "age-transformation-consent-v1",
    evidenceHash: "a".repeat(64),
    idempotencyKey: "g-age-1",
  });
  await assert.rejects(
    () => service.create(actor, {
      sourceAssetId: "src-photo-1",
      consentId: "consent-age-1",
      quoteId: q.quoteId,
      maxCostMinor: q.maxCostMinor,
      greeting: "新春快乐",
      planDigest: q.planDigest,
      adultSingleConfirmed: true,
    }, "idem-age-fail"),
    (err) => err instanceof DomainError && err.code.startsWith("CONSENT_"),
  );

  // Grant standalone spring_film consent
  runtime.grantConsent(actor, {
    id: "consent-sf-1",
    participantId: "user-1",
    grantorCapacity: "self",
    purpose: SPRING_FILM_PURPOSE,
    scope: { resource: "media.asset:src-photo-1", actions: ["ingest", "spring_film", "delete"] },
    policyVersion: SPRING_FILM_POLICY_VERSION,
    evidenceHash: "b".repeat(64),
    idempotencyKey: "g-sf-1",
  });

  // S11: Over-budget cap rejected atomically with ZERO provider calls
  service.setAccountBudgetCap("tenant-a", "user-1", q.maxCostMinor - 1);
  await assert.rejects(
    () => service.create(actor, {
      sourceAssetId: "src-photo-1",
      consentId: "consent-sf-1",
      quoteId: q.quoteId,
      maxCostMinor: q.maxCostMinor,
      greeting: "新春快乐",
      planDigest: q.planDigest,
      adultSingleConfirmed: true,
    }, "idem-over-cap"),
    /budget cap exceeded/i,
  );
  assert.equal(imgSeq, 0);

  // Raise cap to allow full job + 1 video retry
  service.setAccountBudgetCap("tenant-a", "user-1", q.maxCostMinor + 800);
  const created = await service.create(actor, {
    sourceAssetId: "src-photo-1",
    consentId: "consent-sf-1",
    quoteId: q.quoteId,
    maxCostMinor: q.maxCostMinor + 500,
    greeting: "愿岁岁常欢愉",
    planDigest: q.planDigest,
    adultSingleConfirmed: true,
  }, "idem-job-1");
  assert.equal(created.stage, "CAST");
  assert.equal(created.replayed, false);

  // Idempotent replay vs 409 conflict (S13)
  const replayed = await service.create(actor, {
    sourceAssetId: "src-photo-1",
    consentId: "consent-sf-1",
    quoteId: q.quoteId,
    maxCostMinor: q.maxCostMinor + 500,
    greeting: "愿岁岁常欢愉",
    planDigest: q.planDigest,
    adultSingleConfirmed: true,
  }, "idem-job-1");
  assert.equal(replayed.jobId, created.jobId);
  assert.equal(replayed.replayed, true);
  await assert.rejects(
    () => service.create(actor, {
      sourceAssetId: "src-photo-1",
      consentId: "consent-sf-1",
      quoteId: q.quoteId,
      maxCostMinor: q.maxCostMinor + 500,
      greeting: "篡改祝福语",
      planDigest: q.planDigest,
      adultSingleConfirmed: true,
    }, "idem-job-1"),
    (err) => err instanceof DomainError && err.code === "VERSION_CONFLICT",
  );

  // S03 & S04: Advance A, B, C, D -> source photo deleted immediately after A; stops at WAIT_CAST_REVIEW
  const stepA = await service.advanceOneStep("tenant-a", "user-1", created.jobId);
  assert.equal(stepA.actedNodeId, "A");
  const afterAStatus = service.getStatus(actor, created.jobId);
  assert.ok(afterAStatus.sourceCleanedAt, "source photo must be purged immediately after step A");
  await assert.rejects(
    () => vault.readScoped(actor, created.jobId, 1, "src-photo-1"),
    (err) => err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND",
  );

  for (const expected of ["B", "C", "D"]) {
    const step = await service.advanceOneStep("tenant-a", "user-1", created.jobId);
    assert.equal(step.actedNodeId, expected);
  }
  const waitReview = service.getStatus(actor, created.jobId);
  assert.equal(waitReview.stage, "WAIT_CAST_REVIEW");
  assert.equal(waitReview.castReferences.length, 4);
  assert.equal(vidSeq, 0, "zero video calls before cast approval");

  // Extra worker tick during WAIT_CAST_REVIEW does NOTHING
  const blockedTick = await service.advanceOneStep("tenant-a", "user-1", created.jobId);
  assert.equal(blockedTick.actedNodeId, null);
  assert.equal(imgSeq, 4);

  // S12: Cross-tenant & non-owner isolation
  assert.throws(() => service.getStatus(otherUser, created.jobId), (e) => e instanceof DomainError && e.code === "RESOURCE_NOT_FOUND");
  assert.throws(() => service.getStatus(crossTenant, created.jobId), (e) => e instanceof DomainError && e.code === "RESOURCE_NOT_FOUND");
  assert.throws(() => service.cancel(otherUser, created.jobId, "idem-c"), (e) => e instanceof DomainError && e.code === "RESOURCE_NOT_FOUND");

  // Approve cast with stale revision -> 409; valid If-Match + castDigest -> FRAMES
  assert.throws(
    () => service.approveCast(actor, created.jobId, { expectedRevision: 2, castDigest: waitReview.castDigest, checklistConfirmed: true }, "idem-ap-bad"),
    (e) => e instanceof DomainError && e.code === "VERSION_CONFLICT",
  );
  const approved = service.approveCast(
    actor,
    created.jobId,
    { expectedRevision: 1, castDigest: waitReview.castDigest, checklistConfirmed: true },
    "idem-ap-1",
  );
  assert.equal(approved.stage, "FRAMES");

  // Advance 7 first frames (F2, F5, F7, F1, F3, F4, F6)
  const frameOrder = [];
  for (let i = 0; i < 7; i += 1) {
    const s = await service.advanceOneStep("tenant-a", "user-1", created.jobId);
    frameOrder.push(s.actedNodeId);
  }
  assert.deepEqual(frameOrder, ["F2", "F5", "F7", "F1", "F3", "F4", "F6"]);
  assert.equal(service.getStatus(actor, created.jobId).stage, "CLIPS");

  // Submit & poll V1..V7 (injecting a confirmed failure on V3 attempt 1 to test single-shot retry + receipt deduplication!)
  for (let shot = 1; shot <= 7; shot += 1) {
    const startStep = await service.advanceOneStep("tenant-a", "user-1", created.jobId);
    assert.equal(startStep.actedNodeId, `V${shot}`);
    if (shot === 3) {
      // Simulate confirmed failure receipt on V3 attempt 1
      const v3Node = service.getStatus(actor, created.jobId).nodes.find((n) => n.nodeId === "V3");
      await service.ingestProviderReceipt({
        provider: "google-vertex",
        operationName: v3Node.providerOperation,
        eventId: "ev-v3-fail-1",
        tenantId: "tenant-a",
        actorId: "user-1",
        jobId: created.jobId,
        revision: 1,
        nodeId: "V3",
        attempt: 1,
        succeeded: false,
        errorCode: "MOTION_LIMB_DRIFT",
      });
      // Single-shot retry creates attempt 2 for V3
      const retried = service.retryShot(actor, created.jobId, 3, "idem-retry-v3");
      assert.equal(retried.attempt, 2);
      assert.equal(retried.nodeId, "V3");
      const restartV3 = await service.advanceOneStep("tenant-a", "user-1", created.jobId);
      assert.equal(restartV3.actedNodeId, "V3");
    }
    // First poll returns null (in progress), second poll completes using the SAME operationName (S10)
    await service.advanceOneStep("tenant-a", "user-1", created.jobId);
    await service.advanceOneStep("tenant-a", "user-1", created.jobId);
  }

  // S13: Re-ingesting duplicate provider receipt settles 0 extra minor units
  const beforeDupCost = service.getStatus(actor, created.jobId).cost.settledMinor;
  const v1Node = service.getStatus(actor, created.jobId).nodes.find((n) => n.nodeId === "V1");
  const dupRes = await service.ingestProviderReceipt({
    provider: "google-vertex",
    operationName: v1Node.providerOperation,
    eventId: `poll-done-${v1Node.providerOperation}`,
    tenantId: "tenant-a",
    actorId: "user-1",
    jobId: created.jobId,
    revision: 1,
    nodeId: "V1",
    attempt: 1,
    succeeded: true,
    bytes: syntheticMp4(11),
    mimeType: "video/mp4",
  });
  assert.equal(dupRes.deduplicated, true);
  assert.equal(service.getStatus(actor, created.jobId).cost.settledMinor, beforeDupCost);

  // Advance RENDER -> REVIEW (blocked from delivery until human visual review passes!)
  const renderStep = await service.advanceOneStep("tenant-a", "user-1", created.jobId);
  assert.equal(renderStep.stage, "REVIEW");
  await assert.rejects(() => service.getDelivery(actor, created.jobId), /READY stage/);

  // Human visual review approval -> READY -> delivery succeeds
  service.approveVisualReview(actor, created.jobId, { decision: "approve" }, "idem-vis-1");
  const delivery = await service.getDelivery(actor, created.jobId);
  assert.equal(delivery.stage, "READY");
  assert.equal(delivery.video.frames, 720);
  assert.equal(delivery.aiLabel, "AI 生成");

  // Cascade delete purges all vault assets and blocks subsequent delivery/status
  const deleted = await service.deleteJob(actor, created.jobId, "idem-del-job-1");
  assert.equal(deleted.stage, "DELETED");
  assert.ok(deleted.purgedAssetCount >= 19);
  assert.throws(() => service.getStatus(actor, created.jobId), (e) => e instanceof DomainError && e.code === "RESOURCE_NOT_FOUND");

  // S10 & S14: Second job verifies ambiguous timeout reconcile lock + cancel & late result quarantine
  const q2 = service.quote(actor, { aspect: "9:16", motif: 1, includeOptionalTails: false });
  service.setAccountBudgetCap("tenant-a", "user-1", 20_000);
  const job2 = await service.create(actor, {
    sourceAssetId: "src-photo-1",
    consentId: "consent-sf-1",
    quoteId: q2.quoteId,
    maxCostMinor: q2.maxCostMinor,
    greeting: "平安顺遂",
    planDigest: q2.planDigest,
    adultSingleConfirmed: true,
  }, "idem-job-2");

  timeoutNextNode = true;
  await assert.rejects(() => service.advanceOneStep("tenant-a", "user-1", job2.jobId), /AMBIGUOUS_UPSTREAM_TIMEOUT/);
  assert.equal(service.getStatus(actor, job2.jobId).stage, "RECONCILE");
  const imgsBeforeReconcileTick = imgSeq;
  const lockedTick = await service.advanceOneStep("tenant-a", "user-1", job2.jobId);
  assert.equal(lockedTick.stage, "RECONCILE");
  assert.equal(lockedTick.actedNodeId, null);
  assert.equal(imgSeq, imgsBeforeReconcileTick, "ambiguous submission must NEVER blindly re-submit");

  // Cancel job2, then deliver a late callback -> late_quarantined, zero stage advancement
  const cancelled = service.cancel(actor, job2.jobId, "idem-cancel-2");
  assert.equal(cancelled.stage, "CANCELLED");
  const late = await service.ingestProviderReceipt({
    provider: "google-vertex",
    operationName: "op-late-a",
    eventId: "ev-late-1",
    tenantId: "tenant-a",
    actorId: "user-1",
    jobId: job2.jobId,
    revision: 1,
    nodeId: "A",
    attempt: 1,
    succeeded: true,
    bytes: syntheticPng(33),
    mimeType: "image/png",
  });
  assert.equal(late.outcome, "late_quarantined");
  assert.equal(service.getStatus(actor, job2.jobId).stage, "CANCELLED");
});

test("S13: Multi-process OS child-process contention on shared SQLite WAL database creates job once and rejects conflicting payload", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-sf-multiproc-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const now = new Date("2026-12-28T05:00:00.000Z");
  const runtime = setupRuntimeWithAdult(dir, now);
  const dbPath = join(dir, "shared.sqlite");
  const vaultDir = join(dir, "vault");
  const sourceFile = join(dir, "source.png");
  writeFileSync(sourceFile, syntheticPng(55));

  const actor = { tenantId: "tenant-a", actorId: "user-1", roles: ["consumer"], purpose: SPRING_FILM_PURPOSE, requestId: "mp-0" };
  runtime.grantConsent(actor, {
    id: "consent-mp-1",
    participantId: "user-1",
    grantorCapacity: "self",
    purpose: SPRING_FILM_PURPOSE,
    scope: { resource: "media.asset:src-mp-1", actions: ["ingest", "spring_film", "delete"] },
    policyVersion: SPRING_FILM_POLICY_VERSION,
    evidenceHash: "f".repeat(64),
    idempotencyKey: "g-mp-1",
  });

  const setupStore = new SqliteSpringFilmStore(dbPath);
  const setupVault = new SpringFilmScopedMediaVault({
    objects: new FileSpringFilmObjectStore(vaultDir),
    signingSecret: "multiproc-spring-film-secret-32bytes!",
    now: () => now,
  });
  const setupSvc = new SpringFilmService({
    store: setupStore,
    runtime,
    vault: setupVault,
    rawUploads: { readUploadedBytes: async () => syntheticPng(55) },
    now: () => now,
  });
  const quote = setupSvc.quote(actor, { aspect: "16:9", motif: 2, includeOptionalTails: false });
  setupStore.close();
  runtime.close();

  const pubPemPath = join(dir, "trusted-pub.pem");
  writeFileSync(pubPemPath, runtime._testPublicKeyPem, "utf8");
  const workerScript = join(dir, "worker.mjs");
  const apiDistUrl = new URL("../dist/index.js", import.meta.url).href;
  const coreDistUrl = new URL("../../../packages/core/dist/index.js", import.meta.url).href;
  writeFileSync(workerScript, `
    import { copyFileSync, existsSync, readFileSync } from "node:fs";
    import { LifeTimeMachineRuntime } from ${JSON.stringify(coreDistUrl)};
    import { FileSpringFilmObjectStore, SpringFilmScopedMediaVault, SpringFilmService, SqliteSpringFilmStore } from ${JSON.stringify(apiDistUrl)};
    const [dbPath, corePath, pubPemFile, vaultDir, srcPath, quoteId, planDigest, maxCost, greeting, idemKey] = process.argv.slice(2);
    const pidCore = corePath + "." + process.pid;
    copyFileSync(corePath, pidCore);
    for (const ext of ["-wal", "-shm"]) {
      if (existsSync(corePath + ext)) copyFileSync(corePath + ext, pidCore + ext);
    }
    const now = new Date("2026-12-28T05:00:00.000Z");
    const runtime = new LifeTimeMachineRuntime({
      databasePath: pidCore,
      allowLegacyConsentPolicy: true,
      clock: { now: () => now },
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
      trustedEvidenceKeys: [{
        issuer: "sf-issuer",
        provider: "sf-id",
        keyId: "sf-k1",
        algorithm: "Ed25519",
        publicKeyPem: readFileSync(pubPemFile, "utf8"),
        allowedScopes: ["identity.participant.register:*"],
        allowedEnvironments: ["sandbox"],
      }],
    });
    const store = new SqliteSpringFilmStore(dbPath);
    const vault = new SpringFilmScopedMediaVault({ objects: new FileSpringFilmObjectStore(vaultDir), signingSecret: "multiproc-spring-film-secret-32bytes!", now: () => now });
    const svc = new SpringFilmService({ store, runtime, vault, rawUploads: { readUploadedBytes: async () => readFileSync(srcPath) }, now: () => now });
    const actor = { tenantId: "tenant-a", actorId: "user-1", roles: ["consumer"], purpose: "spring_film", requestId: "w-" + process.pid };
    try {
      const res = await svc.create(actor, {
        sourceAssetId: "src-mp-1",
        consentId: "consent-mp-1",
        quoteId,
        maxCostMinor: Number(maxCost),
        greeting,
        planDigest,
        adultSingleConfirmed: true,
      }, idemKey);
      process.stdout.write(JSON.stringify({ ok: true, res }));
    } catch (err) {
      process.stdout.write(JSON.stringify({ ok: false, code: err.code || err.message, message: err.message }));
    } finally {
      store.close();
      runtime.close();
    }
  `);

  const runChild = (greeting, key) => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [
      workerScript, dbPath, join(dir, "core-runtime.sqlite"), pubPemPath, vaultDir, sourceFile,
      quote.quoteId, quote.planDigest, String(quote.maxCostMinor), greeting, key,
    ]);
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("close", (code) => {
      if (code !== 0 && !out) reject(new Error(err || `exit ${code}`));
      else resolve(JSON.parse(out));
    });
  });

  // Two concurrent OS processes with identical key & body -> both succeed returning the exact same single jobId!
  const [r1, r2] = await Promise.all([
    runChild("新年吉祥", "shared-idem-key-1"),
    runChild("新年吉祥", "shared-idem-key-1"),
  ]);
  assert.equal(r1.ok, true, JSON.stringify(r1));
  assert.equal(r2.ok, true, JSON.stringify(r2));
  assert.equal(r1.res.jobId, r2.res.jobId);
  assert.equal([r1.res.replayed, r2.res.replayed].includes(false), true);

  // Third OS process with same key but mutated greeting -> 409 VERSION_CONFLICT!
  const rConflict = await runChild("异体冲突请求", "shared-idem-key-1");
  assert.equal(rConflict.ok, false);
  assert.equal(rConflict.code, "VERSION_CONFLICT");

  const checkStore = new SqliteSpringFilmStore(dbPath);
  const count = checkStore.db.prepare("SELECT COUNT(*) AS c FROM spring_film_jobs").get().c;
  checkStore.close();
  assert.equal(count, 1);
});
