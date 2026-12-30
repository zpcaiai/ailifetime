import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import test from "node:test";
import {
  LifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import { B17SafetyProvenanceService } from "../dist/b17-safety-provenance-service.js";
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
  const guardianParent = {
    actorId: "guardian-parent-1",
    tenantId,
    identityKind: "consumer",
    roles: ["guardian"],
    guardianVerified: true,
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "age_transformation",
    requestId: "req-b18-guardian",
    stepUp: true,
  };
  const financeOp1 = {
    actorId: "finance-operator-1",
    tenantId,
    identityKind: "platform_operations",
    roles: ["finance_operator"],
    permissions: ["*"],
    purpose: "finance_operations",
    requestId: "req-b18-fin1",
    stepUp: true,
    stepUpIssuedAt: "2026-08-20T11:58:00.000Z",
    stepUpExpiresAt: "2026-08-20T12:10:00.000Z",
  };
  const financeOp2 = {
    ...financeOp1,
    actorId: "finance-operator-2",
    requestId: "req-b18-fin2",
  };
  const expiredStepUpFinance = {
    ...financeOp1,
    actorId: "finance-expired-stepup",
    stepUpIssuedAt: undefined,
    stepUpExpiresAt: "2020-01-01T00:00:00.000Z",
  };
  const b17Admin = {
    actorId: "b17-safety-admin-1",
    tenantId,
    identityKind: "platform_operations",
    roles: ["platform_admin"],
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b17-admin",
    stepUp: true,
    stepUpIssuedAt: "2026-08-20T11:58:00.000Z",
    stepUpExpiresAt: "2026-08-20T12:10:00.000Z",
  };
  const worker = {
    actorId: "pipeline-worker-1",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account"],
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b18-worker",
    stepUp: true,
  };
  return { alice, bob, guardianParent, financeOp1, financeOp2, expiredStepUpFinance, b17Admin, worker };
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
  const b17Service = new B17SafetyProvenanceService(runtime, { clock: () => currentNow });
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
    "1. B18-R01, B18-R02, Constraint 1 & Negative Cases 1 & 3: canonical finance_operator + step-up TTL enforcement, sudden pricing-spike quarantine + two-person override, free_preview hard cap + device rollback, atomic CAS queueing & same-key 429 retry recovery",
    async () => {
      await seedIntakeAndConsent({
        owner: actors.alice,
        participantId: "part-alice-1",
        sourceAssetId: "src-alice-1",
      });

      // B18-P0-04: Expired stepUpExpiresAt (even with stepUpIssuedAt undefined, as in StaticTokenAuthenticator) -> 403!
      await expectDomainCode(
        service.upsertProviderPricingProfile(
          actors.expiredStepUpFinance,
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
            caseTicketId: "FIN-EXP-01",
            reason: "Expired step-up must be rejected",
          },
          "idem-price-exp-stepup",
        ),
        "AUTH_FORBIDDEN",
        403,
      );

      // B18-P0-04: service_account cannot perform human cost admin governance -> 403!
      await expectDomainCode(
        service.upsertProviderPricingProfile(
          { ...actors.worker, roles: ["service_account", "platform_admin"] },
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
            caseTicketId: "FIN-SVC-01",
            reason: "Service account must not mutate pricing governance",
          },
          "idem-price-svc-blocked",
        ),
        "AUTH_FORBIDDEN",
        403,
      );

      // Standalone canonical finance_operator + purpose: finance_operations configures baseline pricing
      const baseProfile = await service.upsertProviderPricingProfile(
        actors.financeOp1,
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

      // B18-P2-01: End-user consumer cannot read raw internal vendor pricing profiles -> 403!
      await expectDomainCode(
        service.getProviderPricingProfile(actors.alice, "seedream-cloud", "seedream-age-v2.1"),
        "AUTH_FORBIDDEN",
        403,
      );

      // Configure free_preview hard budget policy (max 350 minor/day, max 2/hour per device)
      await service.configureQuotaPolicy(
        actors.financeOp1,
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
      assert.equal(fp1.reservedDirectCostMinor, 191);

      // Exceeding free_preview daily budget (191 + 191 = 382 > 350) -> 429 rejected!
      const retryableFpPayload = {
        reservationId: "res-fp-2-retryable",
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
      };
      await expectDomainCode(
        service.createCostEstimateAndReservation(
          actors.alice,
          retryableFpPayload,
          "idem-res-fp-2-same-key",
        ),
        "PROCESSING_RESTRICTED",
        429,
      );

      // Negative Case 3 + B18-P0-06: Cancel res-fp-1 (releasing user + device free-preview quota),
      // then retry res-fp-2-retryable with the EXACT SAME Idempotency-Key -> MUST SUCCEED (no permanent 429 poisoning, no leaked device slot)!
      const cancelledFp1 = await service.cancelReservation(
        actors.alice,
        "res-fp-1",
        { reason: "User cancelled free preview before execution" },
        "idem-cancel-fp-1a",
      );
      assert.equal(cancelledFp1.status, "cancelled_released");
      assert.equal(cancelledFp1.releasedMinorOnCancelOrSettle, 191);

      const cancelledFp1Again = await service.cancelReservation(
        actors.alice,
        "res-fp-1",
        { reason: "Duplicate cancellation retry from client" },
        "idem-cancel-fp-1b",
      );
      assert.equal(cancelledFp1Again.status, "cancelled_released");

      const fp2Recovered = await service.createCostEstimateAndReservation(
        actors.alice,
        retryableFpPayload,
        "idem-res-fp-2-same-key",
      );
      assert.equal(fp2Recovered.status, "active_reserved");

      // B18-P0-05: Free preview step usage CANNOT overrun reservedDirectCostMinor!
      await expectDomainCode(
        service.recordStepUsageCost(
          actors.worker,
          "res-fp-2-retryable",
          {
            stepId: "step-fp-overrun",
            category: "image_render",
            currency: "CNY",
            quantity: 3,
            unitCostMinor: 100,
            actualCostMinor: 250,
          },
          "idem-step-fp-overrun",
        ),
        "PROCESSING_RESTRICTED",
        429,
      );
      await service.cancelReservation(
        actors.alice,
        "res-fp-2-retryable",
        { reason: "Clean up free preview" },
        "idem-cancel-fp-2",
      );

      // Configure tight user quota (dailyBudgetMinor: 3_500, maxConcurrent: 1, maxQueueDepth: 2)
      await service.configureQuotaPolicy(
        actors.financeOp1,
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

      // B18-P0-05: Launch TWO concurrent paid reservations simultaneously against maxConcurrent=1!
      // Exactly ONE must be active_reserved and ONE must be queued_backpressure (proving atomic CAS concurrency check)!
      const [concA, concB] = await Promise.all([
        service.createCostEstimateAndReservation(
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
        ),
        service.createCostEstimateAndReservation(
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
        ),
      ]);
      const statuses = [concA.status, concB.status].sort();
      assert.deepEqual(statuses, ["active_reserved", "queued_backpressure"]);

      const activeId = concA.status === "active_reserved" ? concA.reservationId : concB.reservationId;
      const queuedId = concA.status === "queued_backpressure" ? concA.reservationId : concB.reservationId;

      // B18-P0-05: Attempting to execute step-usage on queuedId WHILE activeId still occupies maxConcurrent=1 fails with 429!
      await expectDomainCode(
        service.recordStepUsageCost(
          actors.worker,
          queuedId,
          {
            stepId: "step-premature-queued",
            category: "tokens",
            currency: "CNY",
            quantity: 100,
            unitCostMinor: 1,
            actualCostMinor: 1,
          },
          "idem-step-queued-blocked",
        ),
        "PROCESSING_RESTRICTED",
        429,
      );

      // If res-paid-degraded-1 happened to be queued in the race, cancel res-paid-queued-2 only if it was queued;
      // otherwise ensure res-paid-degraded-1 is active for subtest 2!
      if (queuedId === "res-paid-queued-2") {
        await service.cancelReservation(
          actors.alice,
          "res-paid-queued-2",
          { reason: "Cancel queued job" },
          "idem-cancel-queued-2",
        );
      } else {
        await service.cancelReservation(
          actors.alice,
          "res-paid-queued-2",
          { reason: "Cancel active job to test automatic queue promotion on res-paid-degraded-1" },
          "idem-cancel-active-2",
        );
      }

      // Negative Case 1: Sudden +300% provider pricing spike is quarantined and blocks new reservations (409)
      const spiked = await service.upsertProviderPricingProfile(
        actors.financeOp1,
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
        service.upsertProviderPricingProfile(
          actors.financeOp1,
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

      const restoredPrice = await service.upsertProviderPricingProfile(
        actors.financeOp2,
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
      assert.ok(activeId);
    },
  );

  await t.test(
    "2. B18-R04, B18-P0-02 & Constraint 2: consumers blocked (403) from self-settle/step-usage/refund forgery; worker records step costs, reconciles order revenue & attributes refunds",
    async () => {
      // B18-P0-02: Consumer Alice CANNOT record fake step usage or self-settle her own reservation to reset quota!
      await expectDomainCode(
        service.recordStepUsageCost(
          actors.alice,
          "res-paid-degraded-1",
          {
            stepId: "forged-zero-step",
            category: "tokens",
            currency: "CNY",
            quantity: 1,
            unitCostMinor: 0,
            actualCostMinor: 0,
          },
          "idem-alice-forge-step",
        ),
        "AUTH_FORBIDDEN",
        403,
      );
      await expectDomainCode(
        service.settleReservationWithOrderLedger(
          actors.alice,
          "res-paid-degraded-1",
          {
            settlementId: "forged-self-settle",
            orderId: "forged-order",
            currency: "CNY",
            grossOrderRevenueMinor: 100,
            policyVersion: "ltm.b18-cost-policy.v1",
          },
          "idem-alice-forge-settle",
        ),
        "AUTH_FORBIDDEN",
        403,
      );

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
      assert.equal(afterStorage.reservation.status, "active_reserved");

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
      assert.equal(settled.reconciliation.netContributionMarginMinor, 3_269);

      // B18-P0-02: Consumer Alice CANNOT forge refund attributions -> 403!
      await expectDomainCode(
        service.recordOrderRefundAttribution(
          actors.alice,
          "settle-alice-001",
          {
            refundEventId: "forged-ref-001",
            currency: "CNY",
            addedRefundMinor: 100,
            reason: "Forged refund",
          },
          "idem-alice-forge-refund",
        ),
        "AUTH_FORBIDDEN",
        403,
      );

      const afterRefund = await service.recordOrderRefundAttribution(
        actors.financeOp1,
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
      assert.equal(afterRefund.reconciliation.netContributionMarginMinor, -731);
      assert.equal(afterRefund.reconciliation.lossMakingAlert, true);
    },
  );

  await t.test(
    "3. B18-R03, B18-P1-02..03, Constraint 3 & Negative Case 2: worker subjectOwnerActorId binding, cross-user anti-oracle 403, zero cross-user face cache hit on identical image bytes & B04 revocation",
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

      // B18-P0-02: End-user consumer cannot write cache entries directly -> 403!
      await expectDomainCode(
        service.putSafeIntermediateCacheEntry(
          actors.alice,
          {
            subjectOwnerActorId: actors.alice.actorId,
            sourceAssetId: "src-cache-alice",
            participantIds: ["part-cache-alice"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
            artifactSha256: b18Sha256("alice-latent-bytes"),
            objectKey: "cas/b18/ab/cd/ef0123456789",
            byteLength: 65_536,
          },
          "idem-alice-direct-cache-write",
        ),
        "AUTH_FORBIDDEN",
        403,
      );

      // B18-P1-02: Confused-deputy worker supplying Bob as subjectOwnerActorId for Alice's sourceAssetId -> 403!
      await expectDomainCode(
        service.putSafeIntermediateCacheEntry(
          actors.worker,
          {
            subjectOwnerActorId: actors.bob.actorId,
            sourceAssetId: "src-cache-alice",
            participantIds: ["part-cache-alice"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
            artifactSha256: b18Sha256("alice-latent-bytes"),
            objectKey: "cas/b18/ab/cd/ef0123456789",
            byteLength: 65_536,
          },
          "idem-worker-wrong-subject",
        ),
        "AUTH_FORBIDDEN",
        403,
      );

      // B18-P1-02: Bob probing Alice's sourceAssetId gets uniform 403 AUTH_FORBIDDEN (no deletion/consent oracle!)
      await expectDomainCode(
        service.lookupSafeIntermediateCacheEntry(actors.bob, {
          sourceAssetId: "src-cache-alice",
          participantIds: ["part-cache-alice"],
          artifactStage: "age_conditioning_latents",
          modelVersion: "seedream-age-v2.1",
          templateId: "tpl-classic",
          policyVersion: "ltm.b18-cost-policy.v1",
        }),
        "AUTH_FORBIDDEN",
        403,
      );

      const stored = await service.putSafeIntermediateCacheEntry(
        actors.worker,
        {
          subjectOwnerActorId: actors.alice.actorId,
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

      // Worker lookup WITH Alice's subjectOwnerActorId -> HIT
      const workerAliceHit = await service.lookupSafeIntermediateCacheEntry(actors.worker, {
        subjectOwnerActorId: actors.alice.actorId,
        sourceAssetId: "src-cache-alice",
        participantIds: ["part-cache-alice"],
        artifactStage: "age_conditioning_latents",
        modelVersion: "seedream-age-v2.1",
        templateId: "tpl-classic",
        policyVersion: "ltm.b18-cost-policy.v1",
      });
      assert.equal(workerAliceHit.cacheHit, true);

      // Negative Case 2: Bob with IDENTICAL photo SHA-256 + stolen cacheKey -> MISS (CROSS_USER_SUBJECT_ISOLATION_MISMATCH)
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
    "4. B18-R05 & B18-P0-01: guardian subject role + real B17SafetyProvenanceService open_tripped circuit blocks route selection, reservation & cache lookup",
    async () => {
      await seedIntakeAndConsent({
        owner: actors.guardianParent,
        participantId: "part-minor-route",
        sourceAssetId: "src-minor-route",
        containsMinor: true,
      });

      // Trip model-tripped-b17 through REAL B17SafetyProvenanceService (writes authoritative status: "open_tripped")!
      const trippedCircuit = await b17Service.overrideRiskCircuitBreaker(
        actors.b17Admin,
        "model",
        "model-tripped-b17",
        {
          action: "trip",
          reason: "Real B17 safety circuit trip for B18 integration verification",
          caseTicketId: "SAFE-B17-TRIP-01",
          policyVersion: "ltm.b17-safety-policy.v2",
        },
        "idem-real-b17-trip-01",
      );
      assert.equal(trippedCircuit.status, "open_tripped");

      // B18-P0-01: Reservation against real B17 open_tripped model fails closed with 503!
      await expectDomainCode(
        service.createCostEstimateAndReservation(
          actors.guardianParent,
          {
            reservationId: "res-guardian-tripped-blocked",
            sourceAssetId: "src-minor-route",
            participantIds: ["part-minor-route"],
            provider: "seedream-cloud",
            modelVersion: "model-tripped-b17",
            templateId: "tpl-classic",
            planTier: "paid_standard",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 4,
            resolutionTier: "standard_1024",
          },
          "idem-res-guardian-tripped",
        ),
        "DEPENDENCY_UNAVAILABLE",
        503,
      );

      // B18-P0-01: Cache lookup on real B17 open_tripped model returns cacheHit: false (B17_SAFETY_CIRCUIT_OPEN)!
      const trippedCacheLookup = await service.lookupSafeIntermediateCacheEntry(actors.guardianParent, {
        sourceAssetId: "src-minor-route",
        participantIds: ["part-minor-route"],
        artifactStage: "age_conditioning_latents",
        modelVersion: "model-tripped-b17",
        templateId: "tpl-classic",
        policyVersion: "ltm.b18-cost-policy.v1",
      });
      assert.equal(trippedCacheLookup.cacheHit, false);
      assert.equal(trippedCacheLookup.missReason, "B17_SAFETY_CIRCUIT_OPEN:model:model-tripped-b17");

      await service.upsertRouteProfile(
        actors.financeOp1,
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
        actors.financeOp1,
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
          reason: "Route with real open_tripped B17 circuit",
        },
        "idem-rt-2",
      );
      await service.upsertRouteProfile(
        actors.financeOp1,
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
        actors.financeOp1,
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

      // Guardian parent selects route -> disqualifies foreign region AND real B17 open_tripped route, selecting rt-cn-healthy!
      const selected = await service.selectOptimalGenerationRoute(actors.guardianParent, {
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
      assert.deepEqual(dqMap.get("rt-b17-tripped"), ["B17_SAFETY_CIRCUIT_OPEN"]);
    },
  );
});
