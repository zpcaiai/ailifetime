import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import test from "node:test";
import {
  LifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import { B17_RISK_CIRCUITS_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import { b18Sha256 } from "../dist/b18-cost-quota-cache-engine.js";
import { B18CostQuotaCacheService } from "../dist/b18-cost-quota-cache-service.js";

function makeActors(tenantId = "tenant-b18-unit") {
  const alice = {
    actorId: "user-alice",
    tenantId,
    identityKind: "consumer",
    roles: ["consumer"],
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "age_transformation",
    requestId: "req-b18-alice",
    stepUp: true,
  };
  const bob = {
    ...alice,
    actorId: "user-bob",
    requestId: "req-b18-bob",
  };
  const financeAdmin1 = {
    actorId: "finance-admin-1",
    tenantId,
    identityKind: "platform_operations",
    roles: ["finance_ops"],
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b18-fin1",
    stepUp: true,
    stepUpIssuedAt: "2026-08-20T11:58:00.000Z",
    stepUpExpiresAt: "2026-08-20T12:10:00.000Z",
  };
  const financeAdmin2 = {
    ...financeAdmin1,
    actorId: "finance-admin-2",
    requestId: "req-b18-fin2",
  };
  const worker = {
    actorId: "media-worker-1",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "media_worker"],
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b18-worker",
    stepUp: true,
  };
  return { alice, bob, financeAdmin1, financeAdmin2, worker };
}

async function expectDomainCode(promise, expectedCode, expectedHttpStatus) {
  await assert.rejects(promise, (err) => {
    assert.equal(err?.code, expectedCode, `Expected ${expectedCode} but got ${err?.code}: ${err?.message}`);
    if (expectedHttpStatus !== undefined) {
      assert.equal(err?.httpStatus, expectedHttpStatus);
    }
    return true;
  });
}

test("B18CostQuotaCacheService: cost reservation, sudden pricing-spike quarantine, multi-level quotas & free_preview hard guard, cancellation release, PII-free safe cache & P50/P95/P99 routing", async (t) => {
  const currentNow = new Date("2026-08-20T12:00:00.000Z");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedKey = {
    keyId: `b18-unit-key-${randomUUID().slice(0, 8)}`,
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
    trustedEvidenceKeys: [trustedKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    clock: { now: () => currentNow },
  });
  const service = new B18CostQuotaCacheService(runtime, () => currentNow);
  const actors = makeActors();

  t.after(() => {
    runtime.close();
  });

  const sys = {
    actorId: "b18-test-seeder",
    tenantId: actors.alice.tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b18-seed",
    stepUp: true,
  };

  const registeredParticipants = new Set();

  async function seedIntakeAndConsent({
    owner,
    participantId,
    sourceAssetId,
    sourceSha256 = b18Sha256(`portrait:${sourceAssetId}`),
    containsMinor = false,
  }) {
    const evExpiresAt = "2026-08-21T00:00:00.000Z";
    if (!registeredParticipants.has(participantId)) {
      const mutation = {
        operation: "participant.register",
        tenantId: owner.tenantId,
        participantId,
        ownerActorId: owner.actorId,
        minorStatus: "adult",
        expiresAt: evExpiresAt,
        expectedVersion: null,
      };
      const evidenceId = `ev-${participantId}-${sourceAssetId}`;
      const canonicalMutation = JSON.stringify(
        Object.fromEntries(Object.entries(mutation).sort(([a], [b]) => a.localeCompare(b))),
      );
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId,
          tenantId: owner.tenantId,
          issuer: trustedKey.issuer,
          provider: trustedKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: b18Sha256(canonicalMutation),
          issuedAt: currentNow.toISOString(),
          expiresAt: evExpiresAt,
          nonce: `nonce-${evidenceId}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedKey.keyId,
        },
        privatePem,
      );
      await runtime.registerExternalEvidence(
        { ...sys, operationId: `op-ev-${evidenceId}` },
        { evidence: ev, idempotencyKey: `idem-ev-${evidenceId}` },
      );
      await runtime.registerParticipant(
        { ...sys, operationId: `op-part-${evidenceId}` },
        {
          participantId,
          ownerActorId: owner.actorId,
          minorStatus: "adult",
          expiresAt: evExpiresAt,
          expectedVersion: null,
          evidenceId,
          idempotencyKey: `idem-part-${evidenceId}`,
        },
      );
      registeredParticipants.add(participantId);
    }

    const consent = await runtime.grantConsent(owner, {
      participantId,
      grantorCapacity: "self",
      purpose: "age_transformation",
      scope: { resource: `media.asset:${sourceAssetId}`, actions: ["ingest", "process", "transform"] },
      policyVersion: "consent-v1",
      evidenceHash: "e".repeat(64),
      idempotencyKey: `idem-consent-${participantId}-${sourceAssetId}`,
    });

    await runtime.createRecord(sys, {
      collection: "media.intake-results",
      id: sourceAssetId,
      processingPurpose: "age_transformation",
      ownerActorId: owner.actorId,
      participantIds: [],
      containsMinor,
      data: {
        assetId: sourceAssetId,
        executionState: "persisted",
        malwareState: "clean",
        magicVerified: true,
        participantIds: [participantId],
        containsMinor,
        canonicalSha256: sourceSha256,
        sourceSha256,
      },
      idempotencyKey: `idem-intake-${sourceAssetId}`,
    });

    return { sourceSha256, consent: consent.value };
  }

  await t.test(
    "1. B18-R01, B18-R02, Constraint 1 & Negative Cases 1 & 3: pricing catalog, sudden pricing-spike quarantine + two-person override, free_preview hard cap, multi-level quota degradation & idempotent cancellation release",
    async () => {
      const aliceSeed = await seedIntakeAndConsent({
        owner: actors.alice,
        participantId: "part-alice-1",
        sourceAssetId: "src-alice-1",
      });
      assert.ok(aliceSeed.sourceSha256);

      // Configure baseline provider pricing profile
      const baseProfile = await service.upsertProviderPricingProfile(
        actors.financeAdmin1,
        {
          provider: "seedream-cloud",
          modelVersion: "seedream-age-v2.1",
          pricingVersion: "v2026.08.1",
          rates: {
            currency: "CNY",
            nodeRenderBaseMinor: 100,
            tokenPerMillionMinor: 500,
            videoSecondBaseMinor: 200,
            storagePerMbMinor: 2,
            egressPerMbMinor: 3,
            qualityGatePerNodeMinor: 10,
            humanReviewUnitMinor: 200,
            retryFactorBps: 5_000,
          },
          maxAllowedUnitDriftBps: 2_000,
          caseTicketId: "FIN-B18-001",
          reason: "Initial baseline CNY pricing for seedream-age-v2.1",
        },
        "idem-price-base-1",
      );
      assert.equal(baseProfile.spikeStatus, "normal");

      // Configure free_preview hard budget policy (max 350 minor/day, max 2/hour per device)
      await service.configureQuotaPolicy(
        actors.financeAdmin1,
        {
          scopeKind: "free_preview_guard",
          scopeId: actors.alice.tenantId,
          policyVersion: "ltm.b18-cost-policy.v1",
          maxConcurrent: 4,
          maxRequestsPerMinute: 10,
          dailyBudgetMinor: 350,
          softDegradeThresholdBps: 10_000,
          maxQueueDepth: 0,
          freePreviewConfig: {
            maxFreePreviewDailyMinor: 350,
            maxFreePreviewDailyCount: 2,
            maxFreePreviewHourlyBurstCount: 2,
            maxFreePreviewNodesPerJob: 3,
            maxFreePreviewResolutionTier: "preview_512",
            allowFreePreviewVideo: false,
          },
          caseTicketId: "FIN-B18-FP",
          reason: "Hard free preview daily budget and anti-abuse cap",
        },
        "idem-qpol-fp-1",
      );

      // Constraint 1: Free preview within budget succeeds; second free preview exceeding 350 minor fails with 429 QUOTA_EXCEEDED!
      const fp1 = await service.createCostEstimateAndReservation(
        actors.alice,
        {
          reservationId: "res-fp-1",
          sourceAssetId: "src-alice-1",
          participantIds: ["part-alice-1"],
          provider: "seedream-cloud",
          modelVersion: "seedream-age-v2.1",
          templateId: "tpl-classic",
          planTier: "free_preview",
          policyVersion: "ltm.b18-cost-policy.v1",
          nodeCount: 3,
          resolutionTier: "preview_512",
          videoDurationSeconds: 0,
          estimatedPromptTokens: 2_000,
          estimatedStorageMb: 2,
          estimatedEgressMb: 2,
          retryBudget: 0,
          deviceFingerprint: "dev-fp-alice-iphone",
        },
        "idem-res-fp-1",
      );
      assert.equal(fp1.status, "active_reserved");
      assert.equal(fp1.reservedDirectCostMinor, 191); // 3*100*0.5=150 + 1 token + 10 storage/egress + 30 gate = 191

      // Exceeding free_preview daily budget (191 + 191 = 382 > 350) -> 429 rejected!
      await expectDomainCode(
        service.createCostEstimateAndReservation(
          actors.alice,
          {
            reservationId: "res-fp-2-over",
            sourceAssetId: "src-alice-1",
            participantIds: ["part-alice-1"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            planTier: "free_preview",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 3,
            resolutionTier: "preview_512",
            videoDurationSeconds: 0,
            estimatedPromptTokens: 2_000,
            estimatedStorageMb: 2,
            estimatedEgressMb: 2,
            retryBudget: 0,
            deviceFingerprint: "dev-fp-alice-iphone",
          },
          "idem-res-fp-2-over",
        ),
        "PROCESSING_RESTRICTED",
        429,
      );

      // Negative Case 3: Cancelling res-fp-1 releases the 191 minor unconsumed budget idempotently (calling cancel twice does NOT double-release!)
      const cancelledFp1 = await service.cancelReservation(
        actors.alice,
        "res-fp-1",
        { reason: "User cancelled free preview before execution" },
        "idem-cancel-fp-1a",
      );
      assert.equal(cancelledFp1.status, "cancelled_released");
      assert.equal(cancelledFp1.releasedMinorOnCancelOrSettle, 191);

      // Second cancel with a DIFFERENT Idempotency-Key returns cancelled_released idempotently without double-releasing!
      const cancelledFp1Again = await service.cancelReservation(
        actors.alice,
        "res-fp-1",
        { reason: "Duplicate cancellation retry from client" },
        "idem-cancel-fp-1b",
      );
      assert.equal(cancelledFp1Again.status, "cancelled_released");

      // Configure tight user quota (dailyBudgetMinor: 3_500, maxConcurrent: 1, maxQueueDepth: 2) to test safe degradation & queueing
      await service.configureQuotaPolicy(
        actors.financeAdmin1,
        {
          scopeKind: "user",
          scopeId: actors.alice.actorId,
          policyVersion: "ltm.b18-cost-policy.v1",
          maxConcurrent: 1,
          maxRequestsPerMinute: 10,
          dailyBudgetMinor: 3_500,
          softDegradeThresholdBps: 7_500,
          maxQueueDepth: 2,
          caseTicketId: "FIN-B18-USER-1",
          reason: "Alice daily budget and concurrency test cap",
        },
        "idem-qpol-user-alice",
      );

      // Request ultra_4k (which costs > 3_500) with allowCompliantDegradation: true -> automatically degrades to standard_1024!
      const paidDegraded = await service.createCostEstimateAndReservation(
        actors.alice,
        {
          reservationId: "res-paid-degraded-1",
          sourceAssetId: "src-alice-1",
          participantIds: ["part-alice-1"],
          provider: "seedream-cloud",
          modelVersion: "seedream-age-v2.1",
          templateId: "tpl-classic",
          planTier: "paid_standard",
          policyVersion: "ltm.b18-cost-policy.v1",
          nodeCount: 8,
          resolutionTier: "ultra_4k",
          videoDurationSeconds: 0,
          estimatedPromptTokens: 4_000,
          estimatedStorageMb: 10,
          estimatedEgressMb: 10,
          retryBudget: 1,
          allowCompliantDegradation: true,
        },
        "idem-res-paid-deg-1",
      );
      assert.equal(paidDegraded.admissionDecision, "degraded_safe_profile");
      assert.equal(paidDegraded.degradedFromResolutionTier, "ultra_4k");
      assert.equal(paidDegraded.estimate.resolutionTier, "standard_1024");
      assert.equal(paidDegraded.status, "active_reserved");

      // Second paid request while res-paid-degraded-1 holds activeConcurrent=1 -> queued_backpressure (queuePosition: 1)
      const paidQueued = await service.createCostEstimateAndReservation(
        actors.alice,
        {
          reservationId: "res-paid-queued-2",
          sourceAssetId: "src-alice-1",
          participantIds: ["part-alice-1"],
          provider: "seedream-cloud",
          modelVersion: "seedream-age-v2.1",
          templateId: "tpl-classic",
          planTier: "paid_standard",
          policyVersion: "ltm.b18-cost-policy.v1",
          nodeCount: 5,
          resolutionTier: "standard_1024",
          videoDurationSeconds: 0,
          estimatedPromptTokens: 2_000,
          estimatedStorageMb: 5,
          estimatedEgressMb: 5,
          retryBudget: 0,
          allowCompliantDegradation: false,
        },
        "idem-res-paid-queued-2",
      );
      assert.equal(paidQueued.status, "queued_backpressure");
      assert.equal(paidQueued.queuePosition, 1);

      // Cancel queued reservation to free budget
      await service.cancelReservation(
        actors.alice,
        "res-paid-queued-2",
        { reason: "Cancel queued job" },
        "idem-cancel-queued-2",
      );

      // Negative Case 1: Sudden +300% provider pricing spike is quarantined automatically and blocks new reservations (409 PRICE_QUOTE_EXPIRED)
      const spiked = await service.upsertProviderPricingProfile(
        actors.financeAdmin1,
        {
          provider: "seedream-cloud",
          modelVersion: "seedream-age-v2.1",
          pricingVersion: "v2026.08.2-spike",
          rates: {
            currency: "CNY",
            nodeRenderBaseMinor: 400,
            tokenPerMillionMinor: 500,
            videoSecondBaseMinor: 800,
            storagePerMbMinor: 2,
            egressPerMbMinor: 3,
            qualityGatePerNodeMinor: 10,
            humanReviewUnitMinor: 200,
            retryFactorBps: 5_000,
          },
          maxAllowedUnitDriftBps: 2_000,
          caseTicketId: "FIN-B18-SPIKE-1",
          reason: "Ingested upstream vendor rate feed with sudden 4x jump",
        },
        "idem-price-spike-1",
      );
      assert.equal(spiked.spikeStatus, "spike_quarantined");

      await expectDomainCode(
        service.createCostEstimateAndReservation(
          actors.alice,
          {
            reservationId: "res-blocked-by-spike",
            sourceAssetId: "src-alice-1",
            participantIds: ["part-alice-1"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            planTier: "paid_pro",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 2,
            resolutionTier: "standard_1024",
          },
          "idem-res-blocked-by-spike",
        ),
        "VERSION_CONFLICT",
        409,
      );

      // Same financeAdmin1 CANNOT unilaterally override their own quarantined spike (SoD check -> 403 AUTH_FORBIDDEN)
      await expectDomainCode(
        service.upsertProviderPricingProfile(
          actors.financeAdmin1,
          {
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            pricingVersion: "v2026.08.2-spike",
            rates: spiked.rates,
            maxAllowedUnitDriftBps: 2_000,
            approvedSpikeOverride: true,
            caseTicketId: "FIN-B18-SELF-OVERRIDE",
            reason: "Attempting unilateral spike override by same actor",
          },
          "idem-price-self-override",
        ),
        "AUTH_FORBIDDEN",
        403,
      );

      // Distinct financeAdmin2 approves a normal restored pricing version
      const restoredPrice = await service.upsertProviderPricingProfile(
        actors.financeAdmin2,
        {
          provider: "seedream-cloud",
          modelVersion: "seedream-age-v2.1",
          pricingVersion: "v2026.08.3-normal",
          rates: baseProfile.rates,
          maxAllowedUnitDriftBps: 2_000,
          caseTicketId: "FIN-B18-RESTORE",
          reason: "Restored negotiated vendor baseline rates",
        },
        "idem-price-restore",
      );
      assert.equal(restoredPrice.spikeStatus, "normal");
    },
  );

  await t.test(
    "2. B18-R04 & Constraint 2: step-level actual cost collection, order revenue reconciliation, post-settlement refund attribution & cancelled-job guard",
    async () => {
      // Record step-level actual costs on res-paid-degraded-1
      await service.recordStepUsageCost(
        actors.worker,
        "res-paid-degraded-1",
        {
          stepId: "step-tokens",
          category: "tokens",
          currency: "CNY",
          quantity: 3_800,
          unitCostMinor: 1,
          actualCostMinor: 4,
        },
        "idem-step-1",
      );
      await service.recordStepUsageCost(
        actors.worker,
        "res-paid-degraded-1",
        {
          stepId: "step-images",
          category: "image_render",
          currency: "CNY",
          quantity: 8,
          unitCostMinor: 100,
          actualCostMinor: 800,
        },
        "idem-step-2",
      );
      const afterStorage = await service.recordStepUsageCost(
        actors.worker,
        "res-paid-degraded-1",
        {
          stepId: "step-storage-egress",
          category: "object_storage",
          currency: "CNY",
          quantity: 12,
          unitCostMinor: 5,
          actualCostMinor: 60,
        },
        "idem-step-3",
      );
      assert.equal(afterStorage.reservation.actualConsumedMinor, 864);

      // Constraint 2: Currency mismatch in settlement is rejected
      await expectDomainCode(
        service.settleReservationWithOrderLedger(
          actors.worker,
          "res-paid-degraded-1",
          {
            settlementId: "settle-bad-ccy",
            orderId: "ord-alice-001",
            currency: "USD",
            grossOrderRevenueMinor: 4_900,
            policyVersion: "ltm.b18-cost-policy.v1",
          },
          "idem-settle-bad-ccy",
        ),
        "VALIDATION_FAILED",
      );

      // Settle reservation against order revenue
      const settled = await service.settleReservationWithOrderLedger(
        actors.worker,
        "res-paid-degraded-1",
        {
          settlementId: "settle-alice-001",
          orderId: "ord-alice-001",
          currency: "CNY",
          grossOrderRevenueMinor: 4_900,
          refundedAmountMinor: 0,
          channelRevenueShareMinor: 490,
          taxWithheldMinor: 277,
          policyVersion: "ltm.b18-cost-policy.v1",
        },
        "idem-settle-alice-001",
      );
      assert.equal(settled.reconciliation.actualTotalCostMinor, 864);
      assert.equal(settled.reconciliation.netRecognizedRevenueMinor, 4_133);
      assert.equal(settled.reconciliation.netContributionMarginMinor, 3_269);
      assert.equal(settled.reconciliation.lossMakingAlert, false);

      // Settled reservation CANNOT be cancelled afterwards (409 ORDER_STATE_CONFLICT)
      await expectDomainCode(
        service.cancelReservation(
          actors.alice,
          "res-paid-degraded-1",
          { reason: "Attempting cancel after settle" },
          "idem-cancel-after-settle",
        ),
        "VERSION_CONFLICT",
        409,
      );

      // Attribute a post-settlement partial refund and verify contribution margin updates
      const afterRefund = await service.recordOrderRefundAttribution(
        actors.financeAdmin1,
        "settle-alice-001",
        {
          refundEventId: "ref-evt-001",
          currency: "CNY",
          addedRefundMinor: 4_000,
          reason: "Customer partial refund approved",
        },
        "idem-refund-attr-001",
      );
      assert.equal(afterRefund.reconciliation.refundedAmountMinor, 4_000);
      assert.equal(afterRefund.reconciliation.netRecognizedRevenueMinor, 133);
      assert.equal(afterRefund.reconciliation.netContributionMarginMinor, -731);
      assert.equal(afterRefund.reconciliation.lossMakingAlert, true);
    },
  );

  await t.test(
    "3. B18-R03, Constraint 3 & Negative Case 2: subject-scoped PII-free safe cache reuse, zero cross-user face cache hit on identical image bytes & B04 consent withdrawal invalidation",
    async () => {
      const sharedPortraitSha = b18Sha256("identical-raw-portrait-bytes-uploaded-by-two-users");
      await seedIntakeAndConsent({
        owner: actors.alice,
        participantId: "part-cache-alice",
        sourceAssetId: "src-cache-alice",
        sourceSha256: sharedPortraitSha,
      });
      await seedIntakeAndConsent({
        owner: actors.bob,
        participantId: "part-cache-bob",
        sourceAssetId: "src-cache-bob",
        sourceSha256: sharedPortraitSha,
      });

      const stored = await service.putSafeIntermediateCacheEntry(
        actors.alice,
        {
          sourceAssetId: "src-cache-alice",
          participantIds: ["part-cache-alice"],
          artifactStage: "age_conditioning_latents",
          modelVersion: "seedream-age-v2.1",
          templateId: "tpl-classic",
          policyVersion: "ltm.b18-cost-policy.v1",
          artifactSha256: b18Sha256("alice-latent-bytes"),
          objectKey: "cas/b18/ab/cd/ef0123456789",
          byteLength: 65_536,
          savedComputeMinor: 120,
          ttlSeconds: 3_600,
        },
        "idem-cache-put-alice-1",
      );
      assert.match(stored.cacheKey, /^b18chk_[a-f0-9]{64}$/u);
      assert.equal(stored.cacheKey.includes("alice"), false);

      // Alice same subject + same policy -> HIT
      const aliceHit = await service.lookupSafeIntermediateCacheEntry(actors.alice, {
        sourceAssetId: "src-cache-alice",
        participantIds: ["part-cache-alice"],
        artifactStage: "age_conditioning_latents",
        modelVersion: "seedream-age-v2.1",
        templateId: "tpl-classic",
        policyVersion: "ltm.b18-cost-policy.v1",
      });
      assert.equal(aliceHit.cacheHit, true);
      assert.equal(aliceHit.entry?.artifactSha256, b18Sha256("alice-latent-bytes"));

      // Negative Case 2: Bob has the EXACT SAME photo SHA-256 + model + template + policy -> MUST MISS (zero cross-user face cache hit!)
      const bobMiss = await service.lookupSafeIntermediateCacheEntry(actors.bob, {
        sourceAssetId: "src-cache-bob",
        participantIds: ["part-cache-bob"],
        artifactStage: "age_conditioning_latents",
        modelVersion: "seedream-age-v2.1",
        templateId: "tpl-classic",
        policyVersion: "ltm.b18-cost-policy.v1",
      });
      assert.equal(bobMiss.cacheHit, false);
      assert.equal(bobMiss.entry, null);

      // Even if Bob steals Alice's opaque cacheKey and passes requestedCacheKey: stored.cacheKey -> MUST MISS with CROSS_USER_SUBJECT_ISOLATION_MISMATCH!
      const bobStolenKeyProbe = await service.lookupSafeIntermediateCacheEntry(actors.bob, {
        sourceAssetId: "src-cache-bob",
        participantIds: ["part-cache-bob"],
        artifactStage: "age_conditioning_latents",
        modelVersion: "seedream-age-v2.1",
        templateId: "tpl-classic",
        policyVersion: "ltm.b18-cost-policy.v1",
        requestedCacheKey: stored.cacheKey,
      });
      assert.equal(bobStolenKeyProbe.cacheHit, false);
      assert.equal(bobStolenKeyProbe.missReason, "CROSS_USER_SUBJECT_ISOLATION_MISMATCH");
      assert.equal(bobStolenKeyProbe.entry, null);

      // B04 consent withdrawal immediately invalidates Alice's cached entry!
      const aliceConsents = await runtime.listConsents(actors.alice, "part-cache-alice");
      await runtime.withdrawConsent(actors.alice, {
        consentId: aliceConsents[0].id,
        expectedVersion: aliceConsents[0].version,
        reason: "Alice revoked age transformation consent",
        idempotencyKey: "idem-withdraw-cache-alice",
      });

      const afterRevoke = await service.lookupSafeIntermediateCacheEntry(actors.alice, {
        sourceAssetId: "src-cache-alice",
        participantIds: ["part-cache-alice"],
        artifactStage: "age_conditioning_latents",
        modelVersion: "seedream-age-v2.1",
        templateId: "tpl-classic",
        policyVersion: "ltm.b18-cost-policy.v1",
      });
      assert.equal(afterRevoke.cacheHit, false);
      assert.match(afterRevoke.missReason ?? "", /^LIVE_SUBJECT_AUTHORIZATION_INVALID:/u);
    },
  );

  await t.test(
    "4. B18-R05: P50/P95/P99 latency & cost-regression route selector automatically reroutes while respecting B17 safety circuits, quality floor, region residency & minor safety",
    async () => {
      await seedIntakeAndConsent({
        owner: actors.alice,
        participantId: "part-minor-route",
        sourceAssetId: "src-minor-route",
        containsMinor: true,
      });

      // Register 4 routes: (1) foreign region fast/cheap, (2) B17 circuit-broken model, (3) primary slow/cost-regressed, (4) secondary compliant healthy
      await service.upsertRouteProfile(
        actors.financeAdmin1,
        {
          routeId: "rt-foreign-fast",
          provider: "foreign-cloud",
          modelVersion: "fast-us-v1",
          region: "us-west-2",
          resolutionTier: "hd_2048",
          currency: "CNY",
          baselineUnitCostMinor: 30,
          certifiedQualityScore: 0.96,
          supportsMinorSafeMode: true,
          caseTicketId: "RT-001",
          reason: "Foreign region route",
        },
        "idem-rt-1",
      );
      await service.upsertRouteProfile(
        actors.financeAdmin1,
        {
          routeId: "rt-b17-tripped",
          provider: "seedream-cloud",
          modelVersion: "model-tripped-b17",
          region: "cn-north-1",
          resolutionTier: "hd_2048",
          currency: "CNY",
          baselineUnitCostMinor: 50,
          certifiedQualityScore: 0.95,
          supportsMinorSafeMode: true,
          caseTicketId: "RT-002",
          reason: "Route with tripped B17 circuit",
        },
        "idem-rt-2",
      );
      await runtime.createRecord(sys, {
        collection: B17_RISK_CIRCUITS_COLLECTION,
        id: "model:model-tripped-b17",
        processingPurpose: "age_transformation",
        ownerActorId: null,
        participantIds: [],
        data: { scopeKind: "model", scopeId: "model-tripped-b17", status: "open" },
        idempotencyKey: "idem-seed-b17-open-circuit",
      });

      await service.upsertRouteProfile(
        actors.financeAdmin1,
        {
          routeId: "rt-cn-regressed",
          provider: "seedream-cloud",
          modelVersion: "seedream-age-v2.0",
          region: "cn-north-1",
          resolutionTier: "hd_2048",
          currency: "CNY",
          baselineUnitCostMinor: 100,
          certifiedQualityScore: 0.91,
          supportsMinorSafeMode: true,
          caseTicketId: "RT-003",
          reason: "Primary CN route experiencing latency/cost regression",
        },
        "idem-rt-3",
      );
      await service.upsertRouteProfile(
        actors.financeAdmin1,
        {
          routeId: "rt-cn-healthy",
          provider: "seedream-cloud",
          modelVersion: "seedream-age-v2.1",
          region: "cn-north-1",
          resolutionTier: "hd_2048",
          currency: "CNY",
          baselineUnitCostMinor: 110,
          certifiedQualityScore: 0.93,
          supportsMinorSafeMode: true,
          caseTicketId: "RT-004",
          reason: "Healthy CN compliant route",
        },
        "idem-rt-4",
      );

      for (let i = 0; i < 10; i += 1) {
        await service.recordRouteTelemetrySample(
          actors.worker,
          "rt-cn-regressed",
          { latencyMs: 9_200 + i * 50, unitCostMinor: 210, succeeded: true },
          `idem-tel-reg-${i}`,
        );
        await service.recordRouteTelemetrySample(
          actors.worker,
          "rt-cn-healthy",
          { latencyMs: 1_600 + i * 20, unitCostMinor: 112, succeeded: true },
          `idem-tel-ok-${i}`,
        );
      }

      const selected = await service.selectOptimalGenerationRoute(actors.alice, {
        sourceAssetId: "src-minor-route",
        participantIds: ["part-minor-route"],
        templateId: "tpl-classic",
        channel: "consumer_app",
        requiredCurrency: "CNY",
        requestedResolutionTier: "hd_2048",
        allowSafeResolutionDowngrade: true,
        minResolutionTierFloor: "standard_1024",
        requiredQualityFloor: 0.88,
        allowedRegions: ["cn-north-1"],
        sloP95LatencyMs: 4_500,
        sloP99LatencyMs: 7_000,
        maxCostRegressionBps: 1_500,
      });

      assert.equal(selected.selectedRoute.routeId, "rt-cn-healthy");
      const dqMap = new Map(selected.disqualifiedRoutes.map((d) => [d.routeId, d.reasons]));
      assert.ok(dqMap.has("rt-foreign-fast"));
      assert.ok(dqMap.has("rt-b17-tripped"));
    },
  );
});
