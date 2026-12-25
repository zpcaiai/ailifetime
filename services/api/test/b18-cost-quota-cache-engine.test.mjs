import assert from "node:assert/strict";
import test from "node:test";
import {
  assertB18NoPlaintextSensitiveMaterial,
  b18Sha256,
  computeB18RoutePercentiles,
  deriveB18SafeCacheKey,
  estimateB18GenerationCost,
  evaluateB18MultiLevelQuota,
  evaluateB18ProviderPricingDrift,
  parseB18PolicyVersion,
  reconcileB18ActualCostAndRevenue,
  requireB18IdempotencyKey,
  selectB18CompliantRoute,
  validateB18SafeCacheReuse,
} from "../dist/b18-cost-quota-cache-engine.js";

function basePricingProfile(overrides = {}) {
  return {
    provider: "seedream-cloud",
    modelVersion: "seedream-age-v2.1",
    pricingVersion: "price-2026-08-v1",
    rates: {
      currency: "CNY",
      nodeRenderBaseMinor: 120,
      tokenPerMillionMinor: 800,
      videoSecondBaseMinor: 300,
      storagePerMbMinor: 2,
      egressPerMbMinor: 4,
      qualityGatePerNodeMinor: 15,
      humanReviewUnitMinor: 250,
      retryFactorBps: 5_000,
    },
    maxAllowedUnitDriftBps: 2_000,
    spikeStatus: "normal",
    spikeReasons: [],
    ...overrides,
  };
}

test("B18 engine 1: B18-R01, Constraint 2 & Negative Case 1 — explainable minor-unit cost estimate & sudden provider pricing-spike quarantine", () => {
  const profile = basePricingProfile();
  const est = estimateB18GenerationCost({
    pricingProfile: profile,
    planTier: "paid_pro",
    nodeCount: 10,
    resolutionTier: "hd_2048",
    videoDurationSeconds: 12,
    estimatedPromptTokens: 25_000,
    estimatedStorageMb: 40,
    estimatedEgressMb: 60,
    retryBudget: 2,
    humanReviewRequired: false,
    channelRevenueShareBps: 1_500,
    quotedGrossOrderMinor: 19_900,
  });

  assert.equal(est.currency, "CNY");
  assert.equal(est.unit, "minor");
  assert.equal(est.lines.length, 8);
  // 10 * 120 * 1.8 = 2160; tokens ceil(25000*800/1e6)=20; video 12 * 300 * 1.8 = 6480 -> baseCompute = 8660
  assert.equal(est.baseComputeMinor, 8_660);
  // retryBudget=2 @ 50% = 8660
  assert.equal(est.retryReserveMinor, 8_660);
  // storage 40*2=80 + egress 60*4=240 = 320
  assert.equal(est.storageAndBandwidthMinor, 320);
  // quality gate 10 * 15 = 150
  assert.equal(est.reviewAndGateMinor, 150);
  assert.equal(est.totalReservedDirectCostMinor, 17_790);
  // channel share 15% of 19900 = 2985 -> net contribution = 19900 - 2985 - 17790 = -875
  assert.equal(est.channelRevenueShareMinor, 2_985);
  assert.equal(est.projectedNetContributionMinor, -875);
  assert.match(est.explanationSha256, /^[a-f0-9]{64}$/u);

  // Negative Case 1: Sudden 250% provider price spike is detected and quarantined unless explicitly approved
  const drift = evaluateB18ProviderPricingDrift({
    previousRates: profile.rates,
    nextRates: {
      ...profile.rates,
      nodeRenderBaseMinor: 420,
      videoSecondBaseMinor: 950,
    },
    maxAllowedUnitDriftBps: 2_000,
  });
  assert.equal(drift.spikeDetected, true);
  assert.equal(drift.spikeStatus, "spike_quarantined");
  assert.ok(drift.maxObservedDriftBps >= 20_000);

  const quarantinedProfile = basePricingProfile({
    pricingVersion: "price-2026-08-spiked",
    spikeStatus: drift.spikeStatus,
    spikeReasons: drift.breachedFields,
  });
  assert.throws(
    () =>
      estimateB18GenerationCost({
        pricingProfile: quarantinedProfile,
        planTier: "paid_standard",
        nodeCount: 5,
        resolutionTier: "standard_1024",
        videoDurationSeconds: 0,
        estimatedPromptTokens: 5_000,
        estimatedStorageMb: 10,
        estimatedEgressMb: 10,
        retryBudget: 1,
        channelRevenueShareBps: 0,
      }),
    (err) => err?.code === "VERSION_CONFLICT" && err?.details?.catalogCode === "PRICE_QUOTE_EXPIRED",
  );
});

test("B18 engine 2: B18-R02 & Constraint 1 — multi-level quotas (queueing, safe degradation, hard cap) and free_preview hard budget + anti-abuse", () => {
  const profile = basePricingProfile();
  const freePreviewEst = estimateB18GenerationCost({
    pricingProfile: profile,
    planTier: "free_preview",
    nodeCount: 2,
    resolutionTier: "preview_512",
    videoDurationSeconds: 0,
    estimatedPromptTokens: 2_000,
    estimatedStorageMb: 2,
    estimatedEgressMb: 2,
    retryBudget: 0,
    channelRevenueShareBps: 0,
  });

  // Constraint 1: Free preview hard budget exceeded -> rejected_hard_cap (never calls upstream or spills to paid)
  const freeRejected = evaluateB18MultiLevelQuota({
    nowMs: 1_750_000_000_000,
    planTier: "free_preview",
    estimate: freePreviewEst,
    allowCompliantDegradation: true,
    limits: [],
    states: [],
    freePreviewGuard: {
      maxFreePreviewDailyMinor: 300,
      maxFreePreviewDailyCount: 3,
      maxFreePreviewHourlyBurstCount: 2,
      maxFreePreviewNodesPerJob: 3,
      maxFreePreviewResolutionTier: "preview_512",
      allowFreePreviewVideo: false,
      userDailyFreePreviewMinorUsed: 220,
      userDailyFreePreviewCountUsed: 1,
      deviceHourlyFreePreviewCountUsed: 1,
    },
  });
  assert.equal(freeRejected.decision, "rejected_hard_cap");
  assert.ok(freeRejected.reasons.includes("FREE_PREVIEW_HARD_BUDGET_EXCEEDED"));

  // Paid request hitting soft/hard budget with compliant degraded profile -> degraded_safe_profile
  const hdEst = estimateB18GenerationCost({
    pricingProfile: profile,
    planTier: "paid_standard",
    nodeCount: 8,
    resolutionTier: "ultra_4k",
    videoDurationSeconds: 0,
    estimatedPromptTokens: 10_000,
    estimatedStorageMb: 20,
    estimatedEgressMb: 20,
    retryBudget: 1,
    channelRevenueShareBps: 0,
  });
  const stdEst = estimateB18GenerationCost({
    pricingProfile: profile,
    planTier: "paid_standard",
    nodeCount: 8,
    resolutionTier: "standard_1024",
    videoDurationSeconds: 0,
    estimatedPromptTokens: 10_000,
    estimatedStorageMb: 10,
    estimatedEgressMb: 10,
    retryBudget: 1,
    channelRevenueShareBps: 0,
  });

  const degradedDecision = evaluateB18MultiLevelQuota({
    nowMs: 1_750_000_000_000,
    planTier: "paid_standard",
    estimate: hdEst,
    degradedEstimate: stdEst,
    allowCompliantDegradation: true,
    limits: [
      {
        scopeKind: "user",
        scopeId: "user-alice",
        maxConcurrent: 4,
        maxRequestsPerMinute: 20,
        dailyBudgetMinor: 4_000,
        softDegradeThresholdBps: 8_000,
        maxQueueDepth: 8,
      },
    ],
    states: [
      {
        scopeKind: "user",
        scopeId: "user-alice",
        activeConcurrent: 1,
        queuedCount: 0,
        recentMinuteRequestTimestampsMs: [],
        consumedAndReservedDailyMinor: 1_500,
      },
    ],
  });
  assert.equal(degradedDecision.decision, "degraded_safe_profile");
  assert.equal(degradedDecision.effectiveEstimate.resolutionTier, "standard_1024");
  assert.equal(degradedDecision.degradedFromResolutionTier, "ultra_4k");

  // Concurrency full within maxQueueDepth -> queued_backpressure
  const queuedDecision = evaluateB18MultiLevelQuota({
    nowMs: 1_750_000_000_000,
    planTier: "paid_pro",
    estimate: stdEst,
    allowCompliantDegradation: false,
    limits: [
      {
        scopeKind: "model",
        scopeId: "seedream-cloud:seedream-age-v2.1",
        maxConcurrent: 2,
        maxRequestsPerMinute: 30,
        dailyBudgetMinor: 500_000,
        softDegradeThresholdBps: 9_000,
        maxQueueDepth: 10,
      },
    ],
    states: [
      {
        scopeKind: "model",
        scopeId: "seedream-cloud:seedream-age-v2.1",
        activeConcurrent: 2,
        queuedCount: 3,
        recentMinuteRequestTimestampsMs: [],
        consumedAndReservedDailyMinor: 10_000,
      },
    ],
  });
  assert.equal(queuedDecision.decision, "queued_backpressure");
  assert.equal(queuedDecision.queuePosition, 4);
  assert.ok(queuedDecision.estimatedQueueWaitMs > 0);
});

test("B18 engine 3: B18-R03, Constraint 3 & Negative Case 2 — PII-free HMAC cache keys, zero cross-user/cross-tenant face cache hits & unsafe stage rejection", () => {
  const secret = "b18-test-hmac-pepper-secret-0123456789";
  const sourceSha = b18Sha256("identical-uploaded-portrait-bytes");

  const aliceId = deriveB18SafeCacheKey({
    cachePepperSecret: secret,
    tenantId: "tenant-alpha",
    ownerActorId: "user-alice",
    participantIds: ["part-alice-1"],
    activeConsentSignatures: ["cns-alice-1:v1:age_transformation"],
    sourceSha256: sourceSha,
    artifactStage: "age_conditioning_latents",
    modelVersion: "seedream-age-v2.1",
    templateId: "tpl-classic",
    policyVersion: "ltm.b18-cost-policy.v1",
  });

  // Constraint 3: Cache key contains zero plaintext tenant, user, participant, or policy identifiers
  assert.match(aliceId.cacheKey, /^b18chk_[a-f0-9]{64}$/u);
  assert.equal(aliceId.cacheKey.includes("alice"), false);
  assert.equal(aliceId.cacheKey.includes("tenant"), false);

  // Reject final face render or plaintext email/phone in cache key parameters
  assert.throws(
    () =>
      deriveB18SafeCacheKey({
        cachePepperSecret: secret,
        tenantId: "tenant-alpha",
        ownerActorId: "user-alice",
        participantIds: ["part-alice-1"],
        activeConsentSignatures: ["cns-alice-1:v1"],
        sourceSha256: sourceSha,
        artifactStage: "final_face_render",
        modelVersion: "seedream-age-v2.1",
        templateId: "tpl-classic",
        policyVersion: "ltm.b18-cost-policy.v1",
      }),
    (err) => err?.code === "PROCESSING_RESTRICTED",
  );
  assert.throws(
    () =>
      deriveB18SafeCacheKey({
        cachePepperSecret: secret,
        tenantId: "tenant-alpha",
        ownerActorId: "user-alice",
        participantIds: ["part-alice-1"],
        activeConsentSignatures: ["cns-alice-1:v1"],
        sourceSha256: sourceSha,
        artifactStage: "age_conditioning_latents",
        modelVersion: "seedream-age-v2.1",
        templateId: "tpl-classic",
        policyVersion: "ltm.b18-cost-policy.v1",
        extraSafeParams: { leakedEmail: "alice@example.com" },
      }),
    (err) => err?.code === "VALIDATION_FAILED",
  );

  const stored = {
    cacheKey: aliceId.cacheKey,
    artifactStage: aliceId.artifactStage,
    tenantScopeHmac: aliceId.tenantScopeHmac,
    ownerScopeHmac: aliceId.ownerScopeHmac,
    participantSetHmac: aliceId.participantSetHmac,
    consentSetHmac: aliceId.consentSetHmac,
    policyDigestSha256: aliceId.policyDigestSha256,
    sourceSha256: sourceSha,
    artifactSha256: b18Sha256("cached-latent-tensor"),
    expiresAtIso: "2026-08-21T00:00:00.000Z",
    revoked: false,
  };

  // Same owner + same consent + same policy -> reusable
  const hit = validateB18SafeCacheReuse({
    stored,
    expected: aliceId,
    expectedSourceSha256: sourceSha,
    nowMs: Date.parse("2026-08-20T12:00:00.000Z"),
  });
  assert.equal(hit.reusable, true);

  // Negative Case 2a: Different user in SAME tenant with IDENTICAL sourceSha256 -> MUST MISS
  const bobSamePhoto = deriveB18SafeCacheKey({
    cachePepperSecret: secret,
    tenantId: "tenant-alpha",
    ownerActorId: "user-bob",
    participantIds: ["part-alice-1"],
    activeConsentSignatures: ["cns-alice-1:v1:age_transformation"],
    sourceSha256: sourceSha,
    artifactStage: "age_conditioning_latents",
    modelVersion: "seedream-age-v2.1",
    templateId: "tpl-classic",
    policyVersion: "ltm.b18-cost-policy.v1",
  });
  assert.notEqual(bobSamePhoto.cacheKey, aliceId.cacheKey);
  const crossUserCheck = validateB18SafeCacheReuse({
    stored,
    expected: bobSamePhoto,
    expectedSourceSha256: sourceSha,
    nowMs: Date.parse("2026-08-20T12:00:00.000Z"),
  });
  assert.equal(crossUserCheck.reusable, false);
  assert.equal(crossUserCheck.rejectReason, "CROSS_USER_SUBJECT_ISOLATION_MISMATCH");

  // Negative Case 2b: Cross-tenant lookup -> MUST MISS with CROSS_TENANT_ISOLATION_MISMATCH
  const otherTenantSameActorName = deriveB18SafeCacheKey({
    cachePepperSecret: secret,
    tenantId: "tenant-beta",
    ownerActorId: "user-alice",
    participantIds: ["part-alice-1"],
    activeConsentSignatures: ["cns-alice-1:v1:age_transformation"],
    sourceSha256: sourceSha,
    artifactStage: "age_conditioning_latents",
    modelVersion: "seedream-age-v2.1",
    templateId: "tpl-classic",
    policyVersion: "ltm.b18-cost-policy.v1",
  });
  const crossTenantCheck = validateB18SafeCacheReuse({
    stored,
    expected: otherTenantSameActorName,
    expectedSourceSha256: sourceSha,
    nowMs: Date.parse("2026-08-20T12:00:00.000Z"),
  });
  assert.equal(crossTenantCheck.reusable, false);
  assert.equal(crossTenantCheck.rejectReason, "CROSS_TENANT_ISOLATION_MISMATCH");

  // B18-P1-03: Changing containsMinor (adult -> minor) changes policyDigestSha256 & cacheKey, preventing cross-mode reuse!
  const aliceMinorChanged = deriveB18SafeCacheKey({
    cachePepperSecret: secret,
    tenantId: "tenant-alpha",
    ownerActorId: "user-alice",
    participantIds: ["part-alice-1"],
    activeConsentSignatures: ["cns-alice-1:v1:age_transformation"],
    containsMinor: true,
    sourceSha256: sourceSha,
    artifactStage: "age_conditioning_latents",
    modelVersion: "seedream-age-v2.1",
    templateId: "tpl-classic",
    policyVersion: "ltm.b18-cost-policy.v1",
  });
  assert.notEqual(aliceMinorChanged.cacheKey, aliceId.cacheKey);
  assert.equal(
    validateB18SafeCacheReuse({
      stored,
      expected: aliceMinorChanged,
      expectedSourceSha256: sourceSha,
      nowMs: Date.parse("2026-08-20T12:00:00.000Z"),
    }).rejectReason,
    "POLICY_OR_MODEL_MISMATCH",
  );

  // B18-P1-01 & B18-P2-02: Unknown policyVersion v999 fails closed (503 POLICY_VERSION_UNKNOWN), sensitive objectKey & 130-char Idempotency-Key rejected!
  assert.throws(
    () => parseB18PolicyVersion("ltm.b18-cost-policy.v999"),
    (err) => err?.code === "CONFIGURATION_INVALID" && err?.httpStatus === 503 && err?.details?.catalogCode === "POLICY_VERSION_UNKNOWN",
  );
  assert.throws(
    () => assertB18NoPlaintextSensitiveMaterial("cas/b18/+8613800138000/latent.bin", "objectKey"),
    (err) => err?.code === "VALIDATION_FAILED",
  );
  assert.throws(
    () => requireB18IdempotencyKey("k".repeat(140)),
    (err) => err?.code === "IDEMPOTENCY_CONFLICT",
  );
});

test("B18 engine 4: B18-R04 & B18-R05 — step-level actual cost reconciliation with order/refunds & P50/P95/P99 compliant route selection", () => {
  const recon = reconcileB18ActualCostAndRevenue({
    currency: "CNY",
    estimatedReservedMinor: 5_000,
    stepUsages: [
      { stepId: "step-tokens-1", category: "tokens", currency: "CNY", quantity: 18_000, unitCostMinor: 1, actualCostMinor: 45 },
      { stepId: "step-img-1", category: "image_render", currency: "CNY", quantity: 10, unitCostMinor: 180, actualCostMinor: 1_800 },
      { stepId: "step-vid-1", category: "video_transcode", currency: "CNY", quantity: 10, unitCostMinor: 210, actualCostMinor: 2_100 },
      { stepId: "step-obj-1", category: "object_storage", currency: "CNY", quantity: 25, unitCostMinor: 2, actualCostMinor: 50 },
      { stepId: "step-cdn-1", category: "egress_bandwidth", currency: "CNY", quantity: 30, unitCostMinor: 4, actualCostMinor: 120 },
      { stepId: "step-rev-1", category: "human_review", currency: "CNY", quantity: 1, unitCostMinor: 250, actualCostMinor: 250 },
    ],
    grossOrderRevenueMinor: 9_900,
    refundedAmountMinor: 1_000,
    channelRevenueShareMinor: 990,
    taxWithheldMinor: 534,
  });

  assert.equal(recon.actualTotalCostMinor, 4_365);
  assert.equal(recon.unconsumedQuotaReleaseMinor, 635);
  assert.equal(recon.overrunAdditionalDebitMinor, 0);
  assert.equal(recon.netRecognizedRevenueMinor, 7_376);
  assert.equal(recon.netContributionMarginMinor, 3_011);
  assert.equal(recon.lossMakingAlert, true); // partial refund occurred

  // Constraint 2: Currency mismatch between reservation and step usage fails closed
  assert.throws(
    () =>
      reconcileB18ActualCostAndRevenue({
        currency: "CNY",
        estimatedReservedMinor: 5_000,
        stepUsages: [
          { stepId: "step-usd", category: "tokens", currency: "USD", quantity: 1, unitCostMinor: 10, actualCostMinor: 10 },
        ],
        grossOrderRevenueMinor: 9_900,
        refundedAmountMinor: 0,
        channelRevenueShareMinor: 0,
        taxWithheldMinor: 0,
      }),
    (err) => err?.code === "VALIDATION_FAILED",
  );

  // B18-R05: P50/P95/P99 route selector automatically shifts away from slow/cost-regressed primary route
  // while strictly disqualifying out-of-region, open-B17-circuit, low-quality, or non-minor-safe routes!
  const makeSamples = (latencyMs, unitCostMinor, count = 20) =>
    Array.from({ length: count }, (_, idx) => ({
      latencyMs: latencyMs + idx * 10,
      unitCostMinor,
      succeeded: true,
      recordedAtMs: 1_750_000_000_000 + idx * 1_000,
    }));

  const pctCheck = computeB18RoutePercentiles({
    samples: makeSamples(1_200, 130, 20),
    baselineUnitCostMinor: 120,
    maxCostRegressionBps: 1_500,
  });
  assert.ok(pctCheck.p95LatencyMs >= pctCheck.p50LatencyMs);
  assert.ok(pctCheck.p99LatencyMs >= pctCheck.p95LatencyMs);

  const selection = selectB18CompliantRoute({
    requiredCurrency: "CNY",
    requestedResolutionTier: "hd_2048",
    allowSafeResolutionDowngrade: true,
    minResolutionTierFloor: "standard_1024",
    requiredQualityFloor: 0.85,
    allowedRegions: ["cn-north-1"],
    containsMinor: true,
    participantConsentVerified: true,
    sloP95LatencyMs: 4_000,
    sloP99LatencyMs: 6_000,
    maxCostRegressionBps: 1_500,
    candidates: [
      {
        routeId: "route-fast-cheap-foreign-region",
        provider: "foreign-cloud",
        modelVersion: "fast-v1",
        region: "us-east-1",
        resolutionTier: "hd_2048",
        currency: "CNY",
        baselineUnitCostMinor: 40,
        certifiedQualityScore: 0.95,
        b17SafetyCircuitOpen: false,
        b15QualityGateBlocked: false,
        pricingSpikeQuarantined: false,
        supportsMinorSafeMode: true,
        consentScopeVerified: true,
        samples: makeSamples(300, 40),
      },
      {
        routeId: "route-b17-circuit-open",
        provider: "seedream-cloud",
        modelVersion: "unsafe-v1",
        region: "cn-north-1",
        resolutionTier: "hd_2048",
        currency: "CNY",
        baselineUnitCostMinor: 60,
        certifiedQualityScore: 0.94,
        b17SafetyCircuitOpen: true,
        b15QualityGateBlocked: false,
        pricingSpikeQuarantined: false,
        supportsMinorSafeMode: true,
        consentScopeVerified: true,
        samples: makeSamples(400, 60),
      },
      {
        routeId: "route-low-quality",
        provider: "seedream-cloud",
        modelVersion: "blurry-v1",
        region: "cn-north-1",
        resolutionTier: "hd_2048",
        currency: "CNY",
        baselineUnitCostMinor: 50,
        certifiedQualityScore: 0.72,
        b17SafetyCircuitOpen: false,
        b15QualityGateBlocked: false,
        pricingSpikeQuarantined: false,
        supportsMinorSafeMode: true,
        consentScopeVerified: true,
        samples: makeSamples(400, 50),
      },
      {
        routeId: "route-primary-regressed-slow",
        provider: "seedream-cloud",
        modelVersion: "seedream-age-v2.0",
        region: "cn-north-1",
        resolutionTier: "hd_2048",
        currency: "CNY",
        baselineUnitCostMinor: 120,
        certifiedQualityScore: 0.91,
        b17SafetyCircuitOpen: false,
        b15QualityGateBlocked: false,
        pricingSpikeQuarantined: false,
        supportsMinorSafeMode: true,
        consentScopeVerified: true,
        samples: makeSamples(8_500, 220),
      },
      {
        routeId: "route-secondary-compliant-healthy",
        provider: "seedream-cloud",
        modelVersion: "seedream-age-v2.1",
        region: "cn-north-1",
        resolutionTier: "hd_2048",
        currency: "CNY",
        baselineUnitCostMinor: 125,
        certifiedQualityScore: 0.92,
        b17SafetyCircuitOpen: false,
        b15QualityGateBlocked: false,
        pricingSpikeQuarantined: false,
        supportsMinorSafeMode: true,
        consentScopeVerified: true,
        samples: makeSamples(1_800, 130),
      },
    ],
  });

  assert.equal(selection.selectedRoute.routeId, "route-secondary-compliant-healthy");
  assert.equal(selection.disqualifiedRoutes.length, 3);

  // B18-P1-01: Caller cannot pass requiredQualityFloor < 0.75 or minResolutionTierFloor: preview_512 on paid HD routes!
  assert.throws(
    () =>
      selectB18CompliantRoute({
        requiredCurrency: "CNY",
        requestedResolutionTier: "hd_2048",
        allowSafeResolutionDowngrade: true,
        minResolutionTierFloor: "standard_1024",
        requiredQualityFloor: 0,
        allowedRegions: ["cn-north-1"],
        containsMinor: false,
        participantConsentVerified: true,
        sloP95LatencyMs: 4_000,
        sloP99LatencyMs: 6_000,
        maxCostRegressionBps: 1_500,
        candidates: [],
      }),
    (err) => err?.code === "VALIDATION_FAILED",
  );
  assert.throws(
    () =>
      selectB18CompliantRoute({
        requiredCurrency: "CNY",
        requestedResolutionTier: "hd_2048",
        allowSafeResolutionDowngrade: true,
        minResolutionTierFloor: "preview_512",
        requiredQualityFloor: 0.85,
        allowedRegions: ["cn-north-1"],
        containsMinor: false,
        participantConsentVerified: true,
        sloP95LatencyMs: 4_000,
        sloP99LatencyMs: 6_000,
        maxCostRegressionBps: 1_500,
        candidates: [],
      }),
    (err) => err?.code === "VALIDATION_FAILED",
  );
});
