import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import test from "node:test";
import {
  DomainError,
  LifeTimeMachineRuntime,
  QUALITY_CONTROLS,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import { AgeTimelineOrchestratorService } from "../dist/age-timeline-orchestrator.js";
import { B16VideoAudioCaptionPipelineService } from "../dist/b16-video-pipeline-service.js";
import { B16_VISIBLE_AI_DISCLOSURE, b16Sha256 } from "../dist/b16-video-render-graph.js";

function expectDomainCode(promise, expectedCode) {
  return assert.rejects(promise, (err) => err instanceof DomainError && err.code === expectedCode);
}

function makeActors(tenantId = "tenant-b16-unit") {
  const consumer = {
    actorId: "user-alice",
    tenantId,
    identityKind: "consumer",
    roles: ["consumer"],
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "age_transformation",
    requestId: "req-b16-consumer",
    stepUp: true,
  };
  const guardian = {
    actorId: "guardian-alice",
    tenantId,
    identityKind: "consumer",
    roles: ["consumer", "guardian"],
    guardianVerified: true,
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "age_transformation",
    requestId: "req-b16-guardian",
    stepUp: true,
  };
  const otherConsumer = {
    ...consumer,
    actorId: "user-mallory",
    requestId: "req-b16-mallory",
  };
  const admin = {
    actorId: "admin-bob",
    tenantId,
    identityKind: "platform_operations",
    roles: ["platform_admin"],
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b16-admin",
    stepUp: true,
    stepUpIssuedAt: "2026-08-20T11:58:00.000Z",
    stepUpExpiresAt: "2026-08-20T12:10:00.000Z",
  };
  const worker1 = {
    actorId: "media-worker-1",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account"],
    permissions: ["record:create", "record:read", "record:update", "record:list", "consent:read", "audit:append"],
    purpose: "age_transformation",
    requestId: "req-b16-worker-1",
    stepUp: true,
  };
  const worker2 = {
    ...worker1,
    actorId: "media-worker-2",
    requestId: "req-b16-worker-2",
  };
  const unprivWorker = {
    ...worker1,
    actorId: "media-worker-unpriv",
    permissions: ["record:read"],
  };
  return { consumer, guardian, otherConsumer, admin, worker1, worker2, unprivWorker };
}

test("B16VideoAudioCaptionPipelineService: retryable 4-stage pipeline, 4 derivative profiles, QR verification, voice consent & B05/B15 cascades", async (t) => {
  let currentNow = new Date("2026-08-20T12:00:00.000Z");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b16-unit-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: ":memory:",
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    clock: { now: () => currentNow },
  });
  const service = new B16VideoAudioCaptionPipelineService(runtime, () => currentNow);
  const actors = makeActors();

  t.after(() => {
    runtime.close();
  });

  async function ensureParticipantRegistered({
    participantId,
    ownerActorId,
    minorStatus = "adult",
    guardianActorId,
    sourceAssetId,
  }) {
    const sys = {
      actorId: "b16-identity-seeder",
      tenantId: actors.consumer.tenantId,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      permissions: ["*"],
      purpose: "age_transformation",
      requestId: `req-reg-${participantId}`,
      operationId: `op-reg-${participantId}-${sourceAssetId}`,
    };
    const evExpiresAt = "2026-08-21T00:00:00.000Z"; // 12h external evidence TTL
    const partExpiresAt = "2026-08-21T00:00:00.000Z";
    const mutation = {
      operation: "participant.register",
      tenantId: actors.consumer.tenantId,
      participantId,
      ownerActorId,
      minorStatus,
      expiresAt: partExpiresAt,
      expectedVersion: null,
    };
    const ev = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId: `ev-${participantId}-${randomUUID().slice(0, 8)}`,
        tenantId: actors.consumer.tenantId,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(mutation),
        artifactSha256: "f".repeat(64),
        issuedAt: "2026-08-20T11:55:00.000Z",
        expiresAt: evExpiresAt,
        nonce: `nonce-${randomUUID()}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedEvidenceKey.keyId,
      },
      privatePem,
    );
    await runtime.registerExternalEvidence(sys, { evidence: ev, idempotencyKey: `idem-ev-${ev.evidenceId}` });
    try {
      await runtime.registerParticipant(sys, {
        participantId,
        ownerActorId,
        minorStatus,
        expiresAt: partExpiresAt,
        expectedVersion: null,
        evidenceId: ev.evidenceId,
        idempotencyKey: `idem-part-${participantId}`,
      });
    } catch (err) {
      if (!(err instanceof DomainError && err.code === "VERSION_CONFLICT")) throw err;
    }

    const scope = { resource: `media.asset:${sourceAssetId}`, actions: ["ingest", "transform"] };
    if (minorStatus === "minor") {
      const authId = `gauth-${participantId}-${sourceAssetId}`;
      const authMut = {
        operation: "participant-authority.grant",
        tenantId: actors.consumer.tenantId,
        authorizationId: authId,
        authorizedActorId: guardianActorId,
        participantId,
        capacity: "guardian",
        scope,
        expiresAt: partExpiresAt,
      };
      const authEv = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: `ev-g-${randomUUID().slice(0, 8)}`,
          tenantId: actors.consumer.tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(authMut),
          artifactSha256: "e".repeat(64),
          issuedAt: "2026-08-20T11:55:00.000Z",
          expiresAt: evExpiresAt,
          nonce: `nonce-${randomUUID()}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privatePem,
      );
      await runtime.registerExternalEvidence(sys, { evidence: authEv, idempotencyKey: `idem-gev-${authEv.evidenceId}` });
      await runtime.grantParticipantAuthority(
        { ...sys, operationId: `op-gauth-${authId}` },
        {
          authorizationId: authId,
        authorizedActorId: guardianActorId,
        participantId,
        capacity: "guardian",
        scope,
        expiresAt: partExpiresAt,
        evidenceId: authEv.evidenceId,
        idempotencyKey: `idem-gauth-${authId}`,
      });
      return runtime.grantConsent(actors.guardian, {
        id: `consent-age-${sourceAssetId}`,
        participantId,
        grantorCapacity: "guardian",
        purpose: "age_transformation",
        scope,
        policyVersion: "privacy-2026.1",
        evidenceHash: b16Sha256(`consent-ev:${sourceAssetId}`),
        idempotencyKey: `seed-consent-age:${sourceAssetId}`,
      });
    }

    return runtime.grantConsent(actors.consumer, {
      id: `consent-age-${sourceAssetId}`,
      participantId,
      grantorCapacity: "self",
      purpose: "age_transformation",
      scope,
      policyVersion: "privacy-2026.1",
      evidenceHash: b16Sha256(`consent-ev:${sourceAssetId}`),
      idempotencyKey: `seed-consent-age:${sourceAssetId}`,
    });
  }

  async function seedCleanB07AndPublishedB14Project(options = {}) {
    const sourceAssetId = options.sourceAssetId ?? "asset-src-alice-1";
    const projectId = options.projectId ?? "proj-alice-1";
    const containsMinor = options.containsMinor === true;
    const ownerActor = containsMinor ? actors.guardian : actors.consumer;
    const participantId = containsMinor ? "child-leo-1" : actors.consumer.actorId;

    const consentRes = await ensureParticipantRegistered({
      participantId,
      ownerActorId: ownerActor.actorId,
      minorStatus: containsMinor ? "minor" : "adult",
      guardianActorId: actors.guardian.actorId,
      sourceAssetId,
    });

    // Seed B07 clean persisted intake (envelope matches B07 acceptPhoto contract)
    await runtime.createRecord(
      {
        ...actors.worker1,
        roles: ["service_account", "platform_admin"],
        permissions: ["*"],
        guardianVerified: true,
      },
      {
        collection: "media.intake-results",
        id: sourceAssetId,
        processingPurpose: "age_transformation",
        ownerActorId: ownerActor.actorId,
        participantIds: [],
        data: {
          assetId: sourceAssetId,
          executionState: "persisted",
          malwareState: "clean",
          magicVerified: true,
          containsMinor,
          participantIds: [participantId],
          canonicalSha256: b16Sha256(`canonical:${sourceAssetId}`),
        },
        idempotencyKey: `seed-b07:${sourceAssetId}`,
      },
    );

    const b14 = new AgeTimelineOrchestratorService({ runtime });
    const ages = containsMinor ? [6, 10, 16] : [8, 30, 65];
    const seedSha = b16Sha256(`seed:${projectId}`);
    const createdProj = await b14.createProject(
      ownerActor,
      {
        projectId,
        sourceAssetId,
        participantIds: [participantId],
        currentAge: containsMinor ? 10 : 30,
        targetAges: ages,
        seed: seedSha,
        promptPolicyVersion: "prompt-2026.1",
        templateId: "classic-portrait-v1",
        creativeExtrapolationAcknowledged: true,
      },
      `idem-b14-create:${projectId}`,
    );

    const plannedNodes = createdProj.data.generationPlan.nodes;
    for (const age of ages) {
      const plannedNode = plannedNodes.find((n) => n.targetAge === age);
      await b14.recordNodeOutput(
        actors.worker1,
        projectId,
        {
          targetAge: age,
          attempt: 1,
          outputAssetId: `out-${projectId}-age-${age}`,
          outputSha256: b16Sha256(`out:${projectId}:${age}`),
          modelVersion: "seedream-v2",
          seed: plannedNode.seed,
          replayParametersSha256: plannedNode.replayParametersSha256,
          promptPolicyVersion: "prompt-2026.1",
          costMinor: 120,
          qualityResultId: `qr-${projectId}-${age}`,
          traceId: `trace-${projectId}-${age}`,
          qualityScores: {
            identitySimilarity: 0.92,
            ageAccuracy: 0.9,
            artifactCleanliness: 0.93,
            framingConsistency: 0.91,
          },
          demographicDrift: {
            genderPresentationConsistent: true,
            ethnicitySkinToneConsistent: true,
            driftClassification: "none",
          },
          publicFigureCheck: {
            similarityScore: 0.12,
            matchedCelebrityOrPublicFigure: false,
            classifierVersion: "pubfig-v2",
          },
        },
        `idem-b14-node:${projectId}:${age}`,
      );
    }

    return { sourceAssetId, projectId, ageConsent: consentRes.value, ownerActor };
  }

  const seeded = await seedCleanB07AndPublishedB14Project();

  await t.test("RBAC, purpose, step-up TTL, and license catalog registration", async () => {
    await expectDomainCode(
      service.registerLicensedAsset(
        { ...actors.admin, purpose: "commerce" },
        {},
        "idem-b16-bad-purpose",
      ),
      "AUTH_FORBIDDEN",
    );
    await expectDomainCode(
      service.registerLicensedAsset(
        actors.consumer,
        {},
        "idem-b16-consumer-lic",
      ),
      "AUTH_FORBIDDEN",
    );
    await expectDomainCode(
      service.registerLicensedAsset(
        { ...actors.admin, stepUpExpiresAt: "2026-08-20T11:59:00.000Z" },
        {},
        "idem-b16-expired-stepup",
      ),
      "AUTH_FORBIDDEN",
    );

    const lic = await service.registerLicensedAsset(
      actors.admin,
      {
        licenseId: "lic-bgm-warm-01",
        assetType: "music",
        assetRefId: "bgm-warm-piano-01",
        assetSha256: b16Sha256("bgm-warm-piano-01"),
        copyrightHolder: "LTM Sound Studio",
        licenseKind: "royalty_free_platform",
        allowedTerritories: ["CN", "HK", "SG"],
        validFrom: "2026-01-01T00:00:00Z",
        expiresAt: "2026-08-20T18:00:00Z",
        ageRating: "all_ages",
      },
      "idem-b16-lic-warm-01",
    );
    assert.equal(lic.licenseId, "lic-bgm-warm-01");
  });

  await t.test("Negative Case 3 & B16-R04..R05: audio_mix succeeds + mux_package fails -> preserves completed stages without partial publish -> retry recovers & emits all 4 derivatives + QR verification", async () => {
    const job = await service.createRenderJob(
      actors.consumer,
      {
        renderId: "render-job-001",
        projectId: seeded.projectId,
        profiles: ["mobile_share", "hd_download", "studio_screen", "print_qr_card"],
        renderGraph: {
          ordering: "chronological",
          transitionMode: "interpolated",
          continuityProbes: [
            {
              fromNodeId: "age-8",
              toNodeId: "age-30",
              identitySimilarity: 0.91,
              flickerScore: 0.08,
              opticalFlowDiscontinuity: 0.12,
              shotJumpScore: 0.1,
            },
            {
              fromNodeId: "age-30",
              toNodeId: "age-65",
              identitySimilarity: 0.65,
              flickerScore: 0.29,
              opticalFlowDiscontinuity: 0.15,
              shotJumpScore: 0.14,
            },
          ],
        },
        audioCaptionConfig: {
          deliveryTerritory: "CN",
          narration: {
            enabled: true,
            narratorProfile: "family_warm",
            scriptText: "跨越童年至银发的AI示意性影像纪念。",
          },
          music: {
            enabled: true,
            musicLicenseId: "lic-bgm-warm-01",
            templateCategory: "family_piano",
          },
          captionTracks: [
            {
              locale: "zh-CN",
              label: "简体中文",
              isDefault: true,
              cues: [
                { startMs: 0, endMs: 4000, text: "童年到青年（AI示意合成）" },
                { startMs: 4200, endMs: 8500, text: "岁月温情留影" },
              ],
            },
            {
              locale: "en-US",
              label: "English",
              isDefault: false,
              cues: [
                { startMs: 0, endMs: 4000, text: "Childhood to adulthood (AI simulation)" },
                { startMs: 4200, endMs: 8500, text: "Warm memories across time" },
              ],
            },
          ],
        },
      },
      "idem-b16-create-render-001",
    );

    assert.equal(job.status, "queued");
    assert.equal(job.published, false);
    assert.equal(job.renderGraph.continuitySummary.overallState, "degraded_safe_fade");
    assert.equal(job.renderGraph.transitions[0].effectiveMode, "interpolated");
    assert.equal(job.renderGraph.transitions[1].effectiveMode, "safe_fade");
    assert.equal(job.audioCaptionManifest.narration.voiceCloning, false);

    await expectDomainCode(
      service.executeOrRetryStages(actors.unprivWorker, "render-job-001", {}, "idem-b16-unpriv-exec"),
      "AUTH_FORBIDDEN",
    );

    // Attempt 1: transcode, captions, and audio_mix SUCCEED, but mux_package FAILS!
    const partialRes = await service.executeOrRetryStages(
      actors.worker1,
      "render-job-001",
      {
        workerId: "media-worker-1",
        stageOutcomes: {
          mux_package: {
            outcome: "transient_failure",
            errorCode: "MUXER_CONTAINER_IO_ERROR",
            errorMessage: "Temporary MP4 muxer scratch I/O error after audio mix succeeded",
          },
        },
      },
      "idem-b16-exec-attempt-1",
    );

    assert.equal(partialRes.job.status, "partial_failed_retryable");
    assert.equal(partialRes.job.published, false);
    assert.equal(partialRes.job.masterAsset, null);
    assert.equal(partialRes.derivatives.length, 0);
    assert.deepEqual(partialRes.executedStages, ["transcode", "captions", "audio_mix", "mux_package"]);
    assert.equal(partialRes.job.stageCheckpoints.audio_mix.status, "completed");
    assert.equal(partialRes.job.stageCheckpoints.mux_package.status, "failed_retryable");
    const savedAudioMixSha = partialRes.job.stageCheckpoints.audio_mix.artifactSha256;
    assert.ok(savedAudioMixSha);

    await expectDomainCode(
      service.getDerivativeArtifact(actors.consumer, "render-job-001", "mobile_share"),
      "PROCESSING_RESTRICTED",
    );

    const replayPartial = await service.executeOrRetryStages(
      actors.worker2,
      "render-job-001",
      {
        workerId: "media-worker-1",
        stageOutcomes: {
          mux_package: {
            outcome: "transient_failure",
            errorCode: "MUXER_CONTAINER_IO_ERROR",
            errorMessage: "Temporary MP4 muxer scratch I/O error after audio mix succeeded",
          },
        },
      },
      "idem-b16-exec-attempt-1",
    );
    assert.equal(replayPartial.job.status, "partial_failed_retryable");

    await expectDomainCode(
      service.createRenderJob(
        actors.consumer,
        { renderId: "r-conflict", projectId: seeded.projectId },
        "idem-b16-create-render-001",
      ),
      "IDEMPOTENCY_CONFLICT",
    );
    await expectDomainCode(
      service.executeOrRetryStages(
        actors.worker2,
        "render-job-001",
        { workerId: "media-worker-2" },
        "idem-b16-exec-attempt-1",
      ),
      "IDEMPOTENCY_CONFLICT",
    );

    // B16-P0-02: Other consumer replaying Alice's exact payload + Idempotency-Key gets AUTH_FORBIDDEN (zero job leak, zero key poisoning)
    await expectDomainCode(
      service.createRenderJob(
        actors.otherConsumer,
        {
          renderId: "render-job-001",
          projectId: seeded.projectId,
        },
        "idem-b16-create-render-001",
      ),
      "AUTH_FORBIDDEN",
    );
    // Unprivileged / wrong-owner attempt with a fresh key does NOT poison Alice's subsequent use of that key!
    await expectDomainCode(
      service.createRenderJob(
        actors.otherConsumer,
        {
          renderId: "render-poison-attempt",
          projectId: seeded.projectId,
        },
        "idem-b16-shared-key-unpoisoned",
      ),
      "AUTH_FORBIDDEN",
    );

    // Attempt 2: skips transcode/captions/audio_mix and executes ONLY mux_package!
    const completedRes = await service.executeOrRetryStages(
      actors.worker2,
      "render-job-001",
      { workerId: "media-worker-2" },
      "idem-b16-exec-attempt-2",
    );

    assert.equal(completedRes.job.status, "published");
    assert.equal(completedRes.job.published, true);
    assert.deepEqual(completedRes.skippedCompletedStages, ["transcode", "captions", "audio_mix"]);
    assert.deepEqual(completedRes.executedStages, ["mux_package"]);
    assert.equal(completedRes.job.stageCheckpoints.audio_mix.artifactSha256, savedAudioMixSha);
    assert.equal(completedRes.job.stageCheckpoints.audio_mix.attempts, 1);
    assert.equal(completedRes.job.stageCheckpoints.mux_package.attempts, 2);
    assert.equal(completedRes.derivatives.length, 4);

    const masterSha = completedRes.job.masterAsset.masterSha256;
    for (const profileId of ["mobile_share", "hd_download", "studio_screen", "print_qr_card"]) {
      const d = await service.getDerivativeArtifact(actors.consumer, "render-job-001", profileId);
      assert.equal(d.masterSha256, masterSha);
      assert.equal(d.visibleAiDisclosure, B16_VISIBLE_AI_DISCLOSURE);
      assert.match(d.provenanceLineageSha256, /^[a-f0-9]{64}$/u);
    }

    await expectDomainCode(
      service.getRenderJobProjection(actors.otherConsumer, "render-job-001"),
      "AUTH_FORBIDDEN",
    );

    const qrDeriv = completedRes.derivatives.find((d) => d.profileId === "print_qr_card");
    assert.ok(qrDeriv?.qrTokenId);
    const qrVerified = await service.verifyPrintQrCard(actors.consumer, qrDeriv.qrTokenId);
    assert.equal(qrVerified.verified, true);
    assert.equal(qrVerified.masterSha256, masterSha);
    assert.equal(qrVerified.illustrativeNonPredictive, true);
  });

  await t.test("B16-R03: Separate voice_cloning consent required & withdrawal immediately cascades to block projection and QR", async () => {
    await expectDomainCode(
      service.createRenderJob(
        actors.consumer,
        {
          renderId: "render-voice-wrong-consent",
          projectId: seeded.projectId,
          profiles: ["mobile_share"],
          audioCaptionConfig: {
            narration: {
              enabled: true,
              voiceCloning: true,
              voiceConsentId: seeded.ageConsent.id,
              scriptText: "这段回忆献给家人。",
            },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "献给家人（AI示意）" }] }],
          },
        },
        "idem-b16-voice-wrong-consent",
      ),
      "CONSENT_REQUIRED",
    );

    const voiceConsent = await runtime.grantConsent(
      { ...actors.consumer, purpose: "voice_cloning" },
      {
        id: "consent-voice-alice-01",
        participantId: actors.consumer.actorId,
        grantorCapacity: "self",
        purpose: "voice_cloning",
        scope: { resource: `media.asset:${seeded.sourceAssetId}`, actions: ["synthesize_voice"] },
        policyVersion: "privacy-2026.1",
        evidenceHash: b16Sha256("voice-consent-ev-alice-01"),
        idempotencyKey: "idem-grant-voice-alice-01",
      },
    );

    await service.createRenderJob(
      actors.consumer,
      {
        renderId: "render-voice-ok-01",
        projectId: seeded.projectId,
        profiles: ["mobile_share", "print_qr_card"],
        audioCaptionConfig: {
          narration: {
            enabled: true,
            voiceCloning: true,
            voiceConsentId: voiceConsent.value.id,
            scriptText: "这段回忆献给家人。",
          },
          captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "献给家人（AI示意）" }] }],
        },
      },
      "idem-b16-voice-ok-01",
    );
    const execVoice = await service.executeOrRetryStages(
      actors.worker1,
      "render-voice-ok-01",
      {},
      "idem-b16-voice-exec-01",
    );
    assert.equal(execVoice.job.published, true);
    const voiceQr = execVoice.derivatives.find((d) => d.profileId === "print_qr_card");

    await runtime.withdrawConsent(
      { ...actors.consumer, purpose: "voice_cloning" },
      {
        consentId: voiceConsent.value.id,
        expectedVersion: voiceConsent.value.version,
        reason: "revoke voice synthesis authorization",
        idempotencyKey: "idem-withdraw-voice-alice-01",
      },
    );

    await expectDomainCode(
      service.getRenderJobProjection(actors.consumer, "render-voice-ok-01"),
      "CONSENT_WITHDRAWN",
    );
    await expectDomainCode(
      service.verifyPrintQrCard(actors.consumer, voiceQr.qrTokenId),
      "CONSENT_WITHDRAWN",
    );

    const nonVoiceProj = await service.getRenderJobProjection(actors.consumer, "render-job-001");
    assert.equal(nonVoiceProj.job.published, true);
  });

  await t.test("Minor safeguards, B15 quality traffic stop, license mid-flight expiry, and B05 deletion cascade", async () => {
    const minorSeed = await seedCleanB07AndPublishedB14Project({
      sourceAssetId: "asset-src-minor-1",
      projectId: "proj-minor-1",
      containsMinor: true,
    });
    await expectDomainCode(
      service.createRenderJob(
        minorSeed.ownerActor,
        {
          renderId: "render-minor-adult-narrator",
          projectId: minorSeed.projectId,
          audioCaptionConfig: {
            narration: { enabled: true, narratorProfile: "adult_romance", scriptText: "童年纪念" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "童年纪念" }] }],
          },
        },
        "idem-b16-minor-adult-blocked",
      ),
      "PROCESSING_RESTRICTED",
    );

    await service.createRenderJob(
      actors.consumer,
      {
        renderId: "render-lic-expire-midflight",
        projectId: seeded.projectId,
        profiles: ["mobile_share"],
        audioCaptionConfig: {
          deliveryTerritory: "CN",
          music: { enabled: true, musicLicenseId: "lic-bgm-warm-01" },
          captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "AI示意纪念" }] }],
        },
      },
      "idem-b16-lic-midflight-create",
    );
    currentNow = new Date("2026-08-20T19:00:00.000Z");
    await expectDomainCode(
      service.executeOrRetryStages(actors.worker1, "render-lic-expire-midflight", {}, "idem-b16-lic-midflight-exec"),
      "PROCESSING_RESTRICTED",
    );
    currentNow = new Date("2026-08-20T12:05:00.000Z");

    await runtime.createRecord(
      { ...actors.worker1, roles: ["service_account", "platform_admin"], permissions: ["*"] },
      {
        collection: QUALITY_CONTROLS,
        id: "qctrl-stop-b16-1",
        processingPurpose: "age_transformation",
        ownerActorId: null,
        participantIds: [],
        data: {
          state: "stopped",
          modelVersion: "seedream-v2",
          context: {
            provider: "generation-engine",
            templateId: "classic-portrait-v1",
            subjectMode: "single",
            operation: "age",
          },
        },
        idempotencyKey: "seed-qctrl-stop-1",
      },
    );
    await expectDomainCode(
      service.executeOrRetryStages(actors.worker1, "render-lic-expire-midflight", {}, "idem-b16-stopped-exec"),
      "PROCESSING_RESTRICTED",
    );

    await runtime.createRecord(
      { ...actors.worker1, roles: ["service_account", "platform_admin"], permissions: ["*"], purpose: "product_operation" },
      {
        collection: "media.deletion-receipts",
        id: seeded.sourceAssetId,
        processingPurpose: "product_operation",
        ownerActorId: actors.consumer.actorId,
        participantIds: [],
        data: { assetId: seeded.sourceAssetId, deletedAt: currentNow.toISOString() },
        idempotencyKey: "seed-b05-del-alice-1",
      },
    );
    await expectDomainCode(
      service.getRenderJobProjection(actors.consumer, "render-job-001"),
      "PROCESSING_RESTRICTED",
    );
    await expectDomainCode(
      service.getDerivativeArtifact(actors.consumer, "render-job-001", "hd_download"),
      "PROCESSING_RESTRICTED",
    );
    // B16-P0-02: Replaying idempotency key after B05 deletion must NOT resurrect deleted media or cached derivatives!
    await expectDomainCode(
      service.executeOrRetryStages(
        actors.worker2,
        "render-job-001",
        { workerId: "media-worker-2" },
        "idem-b16-exec-attempt-2",
      ),
      "PROCESSING_RESTRICTED",
    );

    // B16-P1-01, B16-P1-02, B16-P1-04, B16-P2-03, B16-P2-04 regressions on minor project + standalone guardian & studio_operator:
    const standaloneGuardian = {
      actorId: actors.guardian.actorId,
      tenantId: actors.guardian.tenantId,
      roles: ["guardian"],
      guardianVerified: true,
      permissions: ["record:create", "record:read"],
      purpose: "age_transformation",
      requestId: "req-standalone-guardian",
      stepUp: true,
    };
    const studioOperator = {
      actorId: "studio-op-1",
      tenantId: actors.consumer.tenantId,
      roles: ["studio_operator"],
      guardianVerified: true,
      permissions: ["record:create", "record:read"],
      purpose: "age_transformation",
      requestId: "req-studio-op-1",
      stepUp: true,
    };

    // B16-P1-02: Spoofed keyframe nodeId or probe identitySimilarity > B14 server ceiling (0.92) fails closed
    await expectDomainCode(
      service.createRenderJob(
        standaloneGuardian,
        {
          renderId: "render-minor-spoof-nodeid",
          projectId: minorSeed.projectId,
          renderGraph: {
            keyframes: [
              { nodeId: "forged-node-a", targetAge: 6 },
              { nodeId: "forged-node-b", targetAge: 10 },
            ],
          },
          audioCaptionConfig: {
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "童年故事" }] }],
          },
        },
        "idem-minor-spoof-nodeid",
      ),
      "VALIDATION_FAILED",
    );
    await expectDomainCode(
      service.createRenderJob(
        standaloneGuardian,
        {
          renderId: "render-minor-inflated-probe",
          projectId: minorSeed.projectId,
          renderGraph: {
            continuityProbes: [
              {
                fromNodeId: "age-6",
                toNodeId: "age-10",
                identitySimilarity: 0.99,
                flickerScore: 0.05,
                opticalFlowDiscontinuity: 0.05,
                shotJumpScore: 0.05,
              },
            ],
          },
          audioCaptionConfig: {
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "童年故事" }] }],
          },
        },
        "idem-minor-inflated-probe",
      ),
      "PROCESSING_RESTRICTED",
    );

    // Clear B15 quality traffic stop before creating & executing minor studio job
    const qctrlCurr = await runtime.getRecord(
      { ...actors.worker1, roles: ["service_account", "platform_admin"], permissions: ["*"] },
      QUALITY_CONTROLS,
      "qctrl-stop-b16-1",
    );
    await runtime.updateRecord(
      { ...actors.worker1, roles: ["service_account", "platform_admin"], permissions: ["*"] },
      {
        collection: QUALITY_CONTROLS,
        id: "qctrl-stop-b16-1",
        expectedVersion: qctrlCurr.version,
        data: { ...qctrlCurr.data, state: "active" },
        idempotencyKey: "idem-qctrl-resume-unit-1",
      },
    );

    // B16-P1-04: Standalone guardian creates minor job, SQL envelope persists containsMinor === true, and studio_operator can read studio_screen derivative!
    const minorJob = await service.createRenderJob(
      standaloneGuardian,
      {
        renderId: "render-minor-studio-01",
        projectId: minorSeed.projectId,
        profiles: ["studio_screen", "print_qr_card"],
        audioCaptionConfig: {
          deliveryTerritory: "CN",
          music: { enabled: true, musicLicenseId: "lic-bgm-warm-01", templateCategory: "child_lullaby" },
          captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "童年故事（AI示意）" }] }],
        },
      },
      "idem-minor-studio-01",
    );
    assert.equal(minorJob.containsMinor, true);
    const minorRawEnv = await runtime.getRecord(
      { ...actors.worker1, roles: ["service_account", "platform_admin"], permissions: ["*"], guardianVerified: true },
      "media.b16-render-jobs",
      "render-minor-studio-01",
    );
    assert.equal(minorRawEnv.containsMinor, true);

    const minorExec = await service.executeOrRetryStages(
      actors.worker1,
      "render-minor-studio-01",
      {},
      "idem-minor-studio-exec-01",
    );
    assert.equal(minorExec.job.published, true);
    const studioDeriv = await service.getDerivativeArtifact(
      studioOperator,
      "render-minor-studio-01",
      "studio_screen",
    );
    assert.equal(studioDeriv.profileId, "studio_screen");

    // B16-P2-03: Terminal stage failure sets job.status === "failed_terminal"
    await service.createRenderJob(
      standaloneGuardian,
      {
        renderId: "render-minor-terminal-fail",
        projectId: minorSeed.projectId,
        profiles: ["mobile_share"],
        audioCaptionConfig: {
          captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "童年故事（AI示意）" }] }],
        },
      },
      "idem-minor-term-create",
    );
    const termRes = await service.executeOrRetryStages(
      actors.worker1,
      "render-minor-terminal-fail",
      {
        stageOutcomes: {
          transcode: { outcome: "terminal_failure", errorCode: "CORRUPT_CODEC", errorMessage: "Permanent codec profile error" },
        },
      },
      "idem-minor-term-exec",
    );
    assert.equal(termRes.job.status, "failed_terminal");

    // B16-P1-01 & B16-P2-04: Revoking music license AFTER publication immediately blocks projection/derivatives/QR, and license cannot be un-revoked!
    await service.registerLicensedAsset(
      actors.admin,
      {
        licenseId: "lic-bgm-warm-01",
        assetType: "music",
        assetRefId: "bgm-warm-piano-01",
        assetSha256: b16Sha256("bgm-warm-piano-01"),
        copyrightHolder: "LTM Sound Studio",
        licenseKind: "royalty_free_platform",
        allowedTerritories: ["CN", "HK", "SG"],
        validFrom: "2026-01-01T00:00:00Z",
        expiresAt: "2026-08-20T18:00:00Z",
        ageRating: "all_ages",
        revoked: true,
      },
      "idem-b16-lic-warm-revoke",
    );
    await expectDomainCode(
      service.getRenderJobProjection(standaloneGuardian, "render-minor-studio-01"),
      "PROCESSING_RESTRICTED",
    );
    await expectDomainCode(
      service.getDerivativeArtifact(studioOperator, "render-minor-studio-01", "studio_screen"),
      "PROCESSING_RESTRICTED",
    );
    await expectDomainCode(
      service.registerLicensedAsset(
        actors.admin,
        {
          licenseId: "lic-bgm-warm-01",
          assetType: "music",
          assetRefId: "bgm-warm-piano-01",
          assetSha256: b16Sha256("bgm-warm-piano-01"),
          copyrightHolder: "LTM Sound Studio",
          licenseKind: "royalty_free_platform",
          allowedTerritories: ["CN", "HK", "SG"],
          validFrom: "2026-01-01T00:00:00Z",
          expiresAt: "2026-08-20T18:00:00Z",
          ageRating: "all_ages",
          revoked: false,
        },
        "idem-b16-lic-warm-unrevoke-blocked",
      ),
      "PROCESSING_RESTRICTED",
    );
  });
});
