import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { DomainError } from "@ltm/core";

export const B18_POLICY_VERSION_PREFIX = "ltm.b18-cost-policy.v" as const;
export const B18_SUPPORTED_POLICY_VERSIONS = [
  "ltm.b18-cost-policy.v1",
  "ltm.b18-cost-policy.v2",
] as const;
export type B18PolicyVersion = (typeof B18_SUPPORTED_POLICY_VERSIONS)[number];
export const B18_MIN_CERTIFIED_QUALITY_FLOOR = 0.75 as const;
export const B18_CACHE_KEY_VERSION = "ltm.b18-cache-key.v1" as const;

export const B18_CURRENCIES = ["CNY", "USD", "EUR", "HKD", "SGD", "JPY"] as const;
export type B18Currency = (typeof B18_CURRENCIES)[number];

export const B18_RESOLUTION_TIERS = [
  "preview_512",
  "standard_1024",
  "hd_2048",
  "ultra_4k",
] as const;
export type B18ResolutionTier = (typeof B18_RESOLUTION_TIERS)[number];

export const B18_PLAN_TIERS = [
  "free_preview",
  "paid_standard",
  "paid_pro",
  "partner_sla",
] as const;
export type B18PlanTier = (typeof B18_PLAN_TIERS)[number];

export const B18_QUOTA_SCOPES = [
  "tenant",
  "user",
  "campaign",
  "provider",
  "model",
] as const;
export type B18QuotaScopeKind = (typeof B18_QUOTA_SCOPES)[number];

export const B18_ADMISSION_DECISIONS = [
  "admitted",
  "queued_backpressure",
  "degraded_safe_profile",
  "rejected_hard_cap",
] as const;
export type B18AdmissionDecision = (typeof B18_ADMISSION_DECISIONS)[number];

export const B18_SAFE_CACHE_STAGES = [
  "normalized_crop_geometry",
  "age_conditioning_latents",
  "lighting_pose_guide",
  "voice_prosody_envelope",
  "subtitle_timing_grid",
] as const;
export type B18SafeCacheStage = (typeof B18_SAFE_CACHE_STAGES)[number];

export const B18_COST_STEP_CATEGORIES = [
  "tokens",
  "image_render",
  "video_transcode",
  "object_storage",
  "egress_bandwidth",
  "human_review",
] as const;
export type B18CostStepCategory = (typeof B18_COST_STEP_CATEGORIES)[number];

const RESOLUTION_MULTIPLIER_BPS: Readonly<Record<B18ResolutionTier, number>> = Object.freeze({
  preview_512: 5_000,
  standard_1024: 10_000,
  hd_2048: 18_000,
  ultra_4k: 32_000,
});

const RESOLUTION_RANK: Readonly<Record<B18ResolutionTier, number>> = Object.freeze({
  preview_512: 0,
  standard_1024: 1,
  hd_2048: 2,
  ultra_4k: 3,
});

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/u;
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/u;
const SHA256_PATTERN = /^[a-f0-9]{64}$/u;

const SENSITIVE_PLAINTEXT_PATTERNS: readonly RegExp[] = [
  /data:image\//iu,
  /data:audio\//iu,
  /data:video\//iu,
  /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/iu,
  /(?<![A-Za-z0-9])(?:\+[1-9][0-9]{7,14}|[0-9]{3}[-.\s][0-9]{3,4}[-.\s][0-9]{4}|1[3-9][0-9]{9})(?![A-Za-z0-9])/u,
  /-----BEGIN /u,
  /\b(?:ssn|passport|id_card|face_embedding_raw)\b/iu,
];

export interface B18ProviderPricingRates {
  readonly currency: B18Currency;
  readonly nodeRenderBaseMinor: number;
  readonly tokenPerMillionMinor: number;
  readonly videoSecondBaseMinor: number;
  readonly storagePerMbMinor: number;
  readonly egressPerMbMinor: number;
  readonly qualityGatePerNodeMinor: number;
  readonly humanReviewUnitMinor: number;
  readonly retryFactorBps: number;
}

export interface B18ProviderPricingProfile {
  readonly provider: string;
  readonly modelVersion: string;
  readonly pricingVersion: string;
  readonly rates: B18ProviderPricingRates;
  readonly maxAllowedUnitDriftBps: number;
  readonly spikeStatus: "normal" | "spike_quarantined" | "approved_override";
  readonly spikeReasons: readonly string[];
}

export interface B18ProviderPricingDriftResult {
  readonly spikeDetected: boolean;
  readonly maxObservedDriftBps: number;
  readonly breachedFields: readonly string[];
  readonly spikeStatus: "normal" | "spike_quarantined" | "approved_override";
}

export interface B18CostEstimateInput {
  readonly pricingProfile: B18ProviderPricingProfile;
  readonly planTier: B18PlanTier;
  readonly nodeCount: number;
  readonly resolutionTier: B18ResolutionTier;
  readonly videoDurationSeconds: number;
  readonly estimatedPromptTokens: number;
  readonly estimatedStorageMb: number;
  readonly estimatedEgressMb: number;
  readonly retryBudget: number;
  readonly humanReviewRequired?: boolean;
  readonly channelRevenueShareBps: number;
  readonly quotedGrossOrderMinor?: number;
  readonly expectedPricingVersion?: string;
  readonly maxAcceptableDirectCostMinor?: number;
}

export interface B18CostBreakdownLine {
  readonly code:
    | "timeline_node_render"
    | "prompt_tokens"
    | "video_transcode"
    | "object_storage"
    | "egress_bandwidth"
    | "quality_and_human_review"
    | "retry_budget_reserve"
    | "channel_revenue_share";
  readonly quantity: number;
  readonly unitLabel: string;
  readonly amountMinor: number;
  readonly formula: string;
}

export interface B18CostEstimateResult {
  readonly currency: B18Currency;
  readonly unit: "minor";
  readonly provider: string;
  readonly modelVersion: string;
  readonly pricingVersion: string;
  readonly resolutionTier: B18ResolutionTier;
  readonly resolutionMultiplierBps: number;
  readonly nodeCount: number;
  readonly videoDurationSeconds: number;
  readonly retryBudget: number;
  readonly channelRevenueShareBps: number;
  readonly baseComputeMinor: number;
  readonly retryReserveMinor: number;
  readonly storageAndBandwidthMinor: number;
  readonly reviewAndGateMinor: number;
  readonly totalReservedDirectCostMinor: number;
  readonly channelRevenueShareMinor: number;
  readonly quotedGrossOrderMinor: number | null;
  readonly projectedNetContributionMinor: number | null;
  readonly lines: readonly B18CostBreakdownLine[];
  readonly explanationSha256: string;
}

export interface B18ScopeQuotaLimit {
  readonly scopeKind: B18QuotaScopeKind;
  readonly scopeId: string;
  readonly maxConcurrent: number;
  readonly maxRequestsPerMinute: number;
  readonly dailyBudgetMinor: number;
  readonly softDegradeThresholdBps: number;
  readonly maxQueueDepth: number;
}

export interface B18ScopeQuotaUsageState {
  readonly scopeKind: B18QuotaScopeKind;
  readonly scopeId: string;
  readonly activeConcurrent: number;
  readonly queuedCount: number;
  readonly recentMinuteRequestTimestampsMs: readonly number[];
  readonly consumedAndReservedDailyMinor: number;
}

export interface B18FreePreviewGuardInput {
  readonly maxFreePreviewDailyMinor: number;
  readonly maxFreePreviewDailyCount: number;
  readonly maxFreePreviewHourlyBurstCount: number;
  readonly maxFreePreviewNodesPerJob: number;
  readonly maxFreePreviewResolutionTier: B18ResolutionTier;
  readonly allowFreePreviewVideo: boolean;
  readonly userDailyFreePreviewMinorUsed: number;
  readonly userDailyFreePreviewCountUsed: number;
  readonly deviceHourlyFreePreviewCountUsed: number;
}

export interface B18MultiLevelQuotaEvaluationInput {
  readonly nowMs: number;
  readonly planTier: B18PlanTier;
  readonly estimate: B18CostEstimateResult;
  readonly degradedEstimate?: B18CostEstimateResult | null;
  readonly allowCompliantDegradation: boolean;
  readonly limits: readonly B18ScopeQuotaLimit[];
  readonly states: readonly B18ScopeQuotaUsageState[];
  readonly freePreviewGuard?: B18FreePreviewGuardInput;
}

export interface B18MultiLevelQuotaEvaluationResult {
  readonly decision: B18AdmissionDecision;
  readonly effectiveEstimate: B18CostEstimateResult;
  readonly degradedFromResolutionTier: B18ResolutionTier | null;
  readonly queuePosition: number | null;
  readonly estimatedQueueWaitMs: number | null;
  readonly limitingScopes: readonly string[];
  readonly reasons: readonly string[];
}

export interface B18SafeCacheKeyInput {
  readonly cachePepperSecret: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantIds: readonly string[];
  readonly activeConsentSignatures: readonly string[];
  readonly containsMinor?: boolean;
  readonly sourceSha256: string;
  readonly artifactStage: string;
  readonly modelVersion: string;
  readonly templateId: string;
  readonly policyVersion: string;
  readonly extraSafeParams?: Readonly<Record<string, string | number | boolean>>;
}

export interface B18DerivedSafeCacheIdentity {
  readonly cacheKey: string;
  readonly keyVersion: typeof B18_CACHE_KEY_VERSION;
  readonly artifactStage: B18SafeCacheStage;
  readonly tenantScopeHmac: string;
  readonly ownerScopeHmac: string;
  readonly participantSetHmac: string;
  readonly consentSetHmac: string;
  readonly policyDigestSha256: string;
}

export interface B18StoredCacheDescriptor {
  readonly cacheKey: string;
  readonly artifactStage: B18SafeCacheStage;
  readonly tenantScopeHmac: string;
  readonly ownerScopeHmac: string;
  readonly participantSetHmac: string;
  readonly consentSetHmac: string;
  readonly policyDigestSha256: string;
  readonly sourceSha256: string;
  readonly artifactSha256: string;
  readonly expiresAtIso: string;
  readonly revoked: boolean;
}

export interface B18StepUsageItem {
  readonly stepId: string;
  readonly category: B18CostStepCategory;
  readonly currency: B18Currency;
  readonly quantity: number;
  readonly unitCostMinor: number;
  readonly actualCostMinor: number;
}

export interface B18CostRevenueReconciliationInput {
  readonly currency: B18Currency;
  readonly estimatedReservedMinor: number;
  readonly stepUsages: readonly B18StepUsageItem[];
  readonly grossOrderRevenueMinor: number;
  readonly refundedAmountMinor: number;
  readonly channelRevenueShareMinor: number;
  readonly taxWithheldMinor: number;
}

export interface B18CostRevenueReconciliationResult {
  readonly currency: B18Currency;
  readonly unit: "minor";
  readonly estimatedReservedMinor: number;
  readonly actualTotalCostMinor: number;
  readonly costByCategoryMinor: Readonly<Record<B18CostStepCategory, number>>;
  readonly estimationVarianceMinor: number;
  readonly unconsumedQuotaReleaseMinor: number;
  readonly overrunAdditionalDebitMinor: number;
  readonly grossOrderRevenueMinor: number;
  readonly refundedAmountMinor: number;
  readonly channelRevenueShareMinor: number;
  readonly taxWithheldMinor: number;
  readonly netRecognizedRevenueMinor: number;
  readonly netContributionMarginMinor: number;
  readonly marginBps: number | null;
  readonly lossMakingAlert: boolean;
  readonly reconciliationSha256: string;
}

export interface B18LatencyCostSample {
  readonly latencyMs: number;
  readonly unitCostMinor: number;
  readonly succeeded: boolean;
  readonly recordedAtMs: number;
}

export interface B18RoutePercentiles {
  readonly sampleCount: number;
  readonly p50LatencyMs: number;
  readonly p95LatencyMs: number;
  readonly p99LatencyMs: number;
  readonly p50UnitCostMinor: number;
  readonly p95UnitCostMinor: number;
  readonly failureRateBps: number;
  readonly costRegressionBps: number;
  readonly costRegressionDetected: boolean;
}

export interface B18RouteCandidate {
  readonly routeId: string;
  readonly provider: string;
  readonly modelVersion: string;
  readonly region: string;
  readonly resolutionTier: B18ResolutionTier;
  readonly currency: B18Currency;
  readonly baselineUnitCostMinor: number;
  readonly certifiedQualityScore: number;
  readonly b17SafetyCircuitOpen: boolean;
  readonly b15QualityGateBlocked: boolean;
  readonly pricingSpikeQuarantined: boolean;
  readonly supportsMinorSafeMode: boolean;
  readonly consentScopeVerified: boolean;
  readonly samples: readonly B18LatencyCostSample[];
}

export interface B18RouteSelectionInput {
  readonly requiredCurrency: B18Currency;
  readonly requestedResolutionTier: B18ResolutionTier;
  readonly allowSafeResolutionDowngrade: boolean;
  readonly minResolutionTierFloor: B18ResolutionTier;
  readonly requiredQualityFloor: number;
  readonly allowedRegions: readonly string[];
  readonly containsMinor: boolean;
  readonly participantConsentVerified: boolean;
  readonly sloP95LatencyMs: number;
  readonly sloP99LatencyMs: number;
  readonly maxCostRegressionBps: number;
  readonly candidates: readonly B18RouteCandidate[];
}

export interface B18DisqualifiedRouteEntry {
  readonly routeId: string;
  readonly reasons: readonly string[];
}

export interface B18RouteSelectionResult {
  readonly selectedRoute: B18RouteCandidate;
  readonly selectedPercentiles: B18RoutePercentiles;
  readonly degradedRoute: boolean;
  readonly sloBreachFallbackUsed: boolean;
  readonly disqualifiedRoutes: readonly B18DisqualifiedRouteEntry[];
  readonly rankedRouteIds: readonly string[];
}

export function b18Sha256(payload: string): string {
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

export function b18HmacSha256(secret: string, payload: string): string {
  if (typeof secret !== "string" || secret.trim().length < 16) {
    throw new DomainError("CONFIGURATION_INVALID", "B18 cache HMAC secret must be at least 16 characters");
  }
  return createHmac("sha256", secret).update(payload, "utf8").digest("hex");
}

export function b18CanonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => b18CanonicalJson(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${b18CanonicalJson(v)}`).join(",")}}`;
}

function canonicalJson(value: unknown): string {
  return b18CanonicalJson(value);
}

export function assertB18ClosedObjectKeys(
  record: Record<string, unknown>,
  allowedKeys: readonly string[],
  label: string,
): void {
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

export function requireB18Identifier(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = value.trim();
  if (!IDENTIFIER_PATTERN.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must match ${IDENTIFIER_PATTERN.source}`);
  }
  return trimmed;
}

export function requireB18IdempotencyKey(value: unknown, label = "Idempotency-Key"): string {
  if (typeof value !== "string") {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      `${label} header (8..128 identifier chars) is required for B18 mutations`,
    );
  }
  const trimmed = value.trim();
  if (!IDEMPOTENCY_KEY_PATTERN.test(trimmed)) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      `${label} must be 8..128 chars matching ${IDEMPOTENCY_KEY_PATTERN.source}`,
    );
  }
  return trimmed;
}

export function requireB18Sha256(value: unknown, label: string): string {
  if (typeof value !== "string" || !SHA256_PATTERN.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a lowercase 64-hex SHA-256 digest`);
  }
  return value;
}

export function parseB18PolicyVersion(value: unknown): B18PolicyVersion {
  const trimmed = typeof value === "string" ? value.trim() : "";
  if (!(B18_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(trimmed)) {
    throw new DomainError(
      "CONFIGURATION_INVALID",
      `POLICY_VERSION_UNKNOWN: unsupported or unknown B18 policyVersion '${String(value)}'`,
      { httpStatus: 503, details: { catalogCode: "POLICY_VERSION_UNKNOWN" } },
    );
  }
  return trimmed as B18PolicyVersion;
}

export function parseB18Currency(value: unknown, label = "currency"): B18Currency {
  if (typeof value !== "string" || !B18_CURRENCIES.includes(value as B18Currency)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be one of ${B18_CURRENCIES.join(", ")}`);
  }
  return value as B18Currency;
}

export function parseB18ResolutionTier(value: unknown, label = "resolutionTier"): B18ResolutionTier {
  if (typeof value !== "string" || !B18_RESOLUTION_TIERS.includes(value as B18ResolutionTier)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be one of ${B18_RESOLUTION_TIERS.join(", ")}`,
    );
  }
  return value as B18ResolutionTier;
}

export function parseB18PlanTier(value: unknown, label = "planTier"): B18PlanTier {
  if (typeof value !== "string" || !B18_PLAN_TIERS.includes(value as B18PlanTier)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be one of ${B18_PLAN_TIERS.join(", ")}`);
  }
  return value as B18PlanTier;
}

export function parseB18SafeCacheStage(value: unknown, label = "artifactStage"): B18SafeCacheStage {
  if (typeof value !== "string" || !B18_SAFE_CACHE_STAGES.includes(value as B18SafeCacheStage)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `UNSAFE_CACHE_ARTIFACT_STAGE: ${label} '${String(value)}' cannot be cached; only subject-scoped intermediate stages (${B18_SAFE_CACHE_STAGES.join(", ")}) are eligible`,
    );
  }
  return value as B18SafeCacheStage;
}

export function parseB18CostStepCategory(value: unknown, label = "category"): B18CostStepCategory {
  if (typeof value !== "string" || !B18_COST_STEP_CATEGORIES.includes(value as B18CostStepCategory)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be one of ${B18_COST_STEP_CATEGORIES.join(", ")}`,
    );
  }
  return value as B18CostStepCategory;
}

function requireNonNegativeSafeInt(value: unknown, label: string, max = 1_000_000_000_000): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a safe integer in [0, ${max}]`);
  }
  return value;
}

function ceilBps(amount: number, bps: number): number {
  if (amount === 0 || bps === 0) {
    return 0;
  }
  return Math.ceil((amount * bps) / 10_000);
}

/**
 * Negative Case 1: Detect sudden provider unit-pricing spikes relative to the last approved baseline.
 */
export function evaluateB18ProviderPricingDrift(input: {
  readonly previousRates: B18ProviderPricingRates | null;
  readonly nextRates: B18ProviderPricingRates;
  readonly maxAllowedUnitDriftBps: number;
  readonly approvedSpikeOverride?: boolean;
}): B18ProviderPricingDriftResult {
  const maxAllowed = requireNonNegativeSafeInt(
    input.maxAllowedUnitDriftBps,
    "maxAllowedUnitDriftBps",
    100_000,
  );
  if (input.previousRates === null) {
    return Object.freeze({
      spikeDetected: false,
      maxObservedDriftBps: 0,
      breachedFields: Object.freeze([]),
      spikeStatus: "normal",
    });
  }
  if (input.previousRates.currency !== input.nextRates.currency) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Provider pricing currency cannot drift across minor-unit ledgers ('${input.previousRates.currency}' -> '${input.nextRates.currency}')`,
    );
  }

  const rateFields: readonly (keyof Omit<B18ProviderPricingRates, "currency">)[] = [
    "nodeRenderBaseMinor",
    "tokenPerMillionMinor",
    "videoSecondBaseMinor",
    "storagePerMbMinor",
    "egressPerMbMinor",
    "qualityGatePerNodeMinor",
    "humanReviewUnitMinor",
    "retryFactorBps",
  ];

  let maxObservedDriftBps = 0;
  const breachedFields: string[] = [];
  for (const field of rateFields) {
    const prev = input.previousRates[field];
    const next = input.nextRates[field];
    requireNonNegativeSafeInt(prev, `previousRates.${field}`);
    requireNonNegativeSafeInt(next, `nextRates.${field}`);
    if (next > prev) {
      const driftBps = prev === 0 ? (next > 0 ? 100_000 : 0) : Math.ceil(((next - prev) * 10_000) / prev);
      if (driftBps > maxObservedDriftBps) {
        maxObservedDriftBps = driftBps;
      }
      if (driftBps > maxAllowed) {
        breachedFields.push(`${field}:+${driftBps}bps`);
      }
    }
  }

  const spikeDetected = breachedFields.length > 0;
  const spikeStatus = !spikeDetected
    ? "normal"
    : input.approvedSpikeOverride === true
      ? "approved_override"
      : "spike_quarantined";

  return Object.freeze({
    spikeDetected,
    maxObservedDriftBps,
    breachedFields: Object.freeze(breachedFields),
    spikeStatus,
  });
}

/**
 * B18-R01 + Constraint 2 + Negative Case 1:
 * Explainable pre-generation cost estimation in strict integer minor units matching settlement currency.
 */
export function estimateB18GenerationCost(input: B18CostEstimateInput): B18CostEstimateResult {
  const profile = input.pricingProfile;
  const provider = requireB18Identifier(profile.provider, "provider");
  const modelVersion = requireB18Identifier(profile.modelVersion, "modelVersion");
  const pricingVersion = requireB18Identifier(profile.pricingVersion, "pricingVersion");
  const currency = parseB18Currency(profile.rates.currency, "pricingProfile.rates.currency");
  parseB18PlanTier(input.planTier);
  const resolutionTier = parseB18ResolutionTier(input.resolutionTier);

  if (
    input.expectedPricingVersion !== undefined &&
    input.expectedPricingVersion !== pricingVersion
  ) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `PRICE_QUOTE_EXPIRED: provider pricing version changed from expected '${input.expectedPricingVersion}' to '${pricingVersion}'`,
      { httpStatus: 409, details: { catalogCode: "PRICE_QUOTE_EXPIRED" } },
    );
  }
  if (profile.spikeStatus === "spike_quarantined") {
    throw new DomainError(
      "VERSION_CONFLICT",
      `PRICE_QUOTE_EXPIRED: '${provider}/${modelVersion}' pricing version '${pricingVersion}' is spike-quarantined (${profile.spikeReasons.join(", ")})`,
      { httpStatus: 409, details: { catalogCode: "PRICE_QUOTE_EXPIRED" } },
    );
  }

  const nodeCount = requireNonNegativeSafeInt(input.nodeCount, "nodeCount", 200);
  const videoDurationSeconds = requireNonNegativeSafeInt(
    input.videoDurationSeconds,
    "videoDurationSeconds",
    600,
  );
  if (nodeCount === 0 && videoDurationSeconds === 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "At least one of nodeCount or videoDurationSeconds must be positive",
    );
  }
  const estimatedPromptTokens = requireNonNegativeSafeInt(
    input.estimatedPromptTokens,
    "estimatedPromptTokens",
    10_000_000,
  );
  const estimatedStorageMb = requireNonNegativeSafeInt(
    input.estimatedStorageMb,
    "estimatedStorageMb",
    100_000,
  );
  const estimatedEgressMb = requireNonNegativeSafeInt(
    input.estimatedEgressMb,
    "estimatedEgressMb",
    100_000,
  );
  const retryBudget = requireNonNegativeSafeInt(input.retryBudget, "retryBudget", 3);
  const channelRevenueShareBps = requireNonNegativeSafeInt(
    input.channelRevenueShareBps,
    "channelRevenueShareBps",
    9_500,
  );
  const quotedGrossOrderMinor =
    input.quotedGrossOrderMinor === undefined
      ? null
      : requireNonNegativeSafeInt(input.quotedGrossOrderMinor, "quotedGrossOrderMinor");

  const rates = profile.rates;
  requireNonNegativeSafeInt(rates.nodeRenderBaseMinor, "nodeRenderBaseMinor");
  requireNonNegativeSafeInt(rates.tokenPerMillionMinor, "tokenPerMillionMinor");
  requireNonNegativeSafeInt(rates.videoSecondBaseMinor, "videoSecondBaseMinor");
  requireNonNegativeSafeInt(rates.storagePerMbMinor, "storagePerMbMinor");
  requireNonNegativeSafeInt(rates.egressPerMbMinor, "egressPerMbMinor");
  requireNonNegativeSafeInt(rates.qualityGatePerNodeMinor, "qualityGatePerNodeMinor");
  requireNonNegativeSafeInt(rates.humanReviewUnitMinor, "humanReviewUnitMinor");
  requireNonNegativeSafeInt(rates.retryFactorBps, "retryFactorBps", 10_000);

  const multBps = RESOLUTION_MULTIPLIER_BPS[resolutionTier];
  const nodeRenderMinor = ceilBps(nodeCount * rates.nodeRenderBaseMinor, multBps);
  const tokenMinor =
    estimatedPromptTokens === 0
      ? 0
      : Math.ceil((estimatedPromptTokens * rates.tokenPerMillionMinor) / 1_000_000);
  const videoMinor = ceilBps(videoDurationSeconds * rates.videoSecondBaseMinor, multBps);
  const storageMinor = estimatedStorageMb * rates.storagePerMbMinor;
  const egressMinor = estimatedEgressMb * rates.egressPerMbMinor;
  const reviewAndGateMinor =
    nodeCount * rates.qualityGatePerNodeMinor +
    (input.humanReviewRequired === true ? rates.humanReviewUnitMinor : 0);

  const baseComputeMinor = nodeRenderMinor + tokenMinor + videoMinor;
  const retryReserveMinor =
    retryBudget === 0 ? 0 : ceilBps(baseComputeMinor * retryBudget, rates.retryFactorBps);
  const storageAndBandwidthMinor = storageMinor + egressMinor;
  const totalReservedDirectCostMinor =
    baseComputeMinor + retryReserveMinor + storageAndBandwidthMinor + reviewAndGateMinor;

  if (
    input.maxAcceptableDirectCostMinor !== undefined &&
    totalReservedDirectCostMinor >
      requireNonNegativeSafeInt(input.maxAcceptableDirectCostMinor, "maxAcceptableDirectCostMinor")
  ) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `PRICE_QUOTE_EXPIRED: estimated direct cost ${totalReservedDirectCostMinor} ${currency} minor exceeds caller cap ${input.maxAcceptableDirectCostMinor}`,
      { httpStatus: 409, details: { catalogCode: "PRICE_QUOTE_EXPIRED" } },
    );
  }

  const shareBasisMinor = quotedGrossOrderMinor ?? totalReservedDirectCostMinor;
  const channelRevenueShareMinor = ceilBps(shareBasisMinor, channelRevenueShareBps);
  const projectedNetContributionMinor =
    quotedGrossOrderMinor === null
      ? null
      : quotedGrossOrderMinor - channelRevenueShareMinor - totalReservedDirectCostMinor;

  const lines: readonly B18CostBreakdownLine[] = Object.freeze([
    Object.freeze({
      code: "timeline_node_render",
      quantity: nodeCount,
      unitLabel: `nodes@${resolutionTier}`,
      amountMinor: nodeRenderMinor,
      formula: `ceil(${nodeCount} * ${rates.nodeRenderBaseMinor} * ${multBps} / 10000)`,
    }),
    Object.freeze({
      code: "prompt_tokens",
      quantity: estimatedPromptTokens,
      unitLabel: "tokens",
      amountMinor: tokenMinor,
      formula: `ceil(${estimatedPromptTokens} * ${rates.tokenPerMillionMinor} / 1000000)`,
    }),
    Object.freeze({
      code: "video_transcode",
      quantity: videoDurationSeconds,
      unitLabel: `seconds@${resolutionTier}`,
      amountMinor: videoMinor,
      formula: `ceil(${videoDurationSeconds} * ${rates.videoSecondBaseMinor} * ${multBps} / 10000)`,
    }),
    Object.freeze({
      code: "object_storage",
      quantity: estimatedStorageMb,
      unitLabel: "MB",
      amountMinor: storageMinor,
      formula: `${estimatedStorageMb} * ${rates.storagePerMbMinor}`,
    }),
    Object.freeze({
      code: "egress_bandwidth",
      quantity: estimatedEgressMb,
      unitLabel: "MB",
      amountMinor: egressMinor,
      formula: `${estimatedEgressMb} * ${rates.egressPerMbMinor}`,
    }),
    Object.freeze({
      code: "quality_and_human_review",
      quantity: nodeCount + (input.humanReviewRequired === true ? 1 : 0),
      unitLabel: "checks",
      amountMinor: reviewAndGateMinor,
      formula: `${nodeCount} * ${rates.qualityGatePerNodeMinor} + ${input.humanReviewRequired === true ? rates.humanReviewUnitMinor : 0}`,
    }),
    Object.freeze({
      code: "retry_budget_reserve",
      quantity: retryBudget,
      unitLabel: "retries",
      amountMinor: retryReserveMinor,
      formula: `ceil(${baseComputeMinor} * ${retryBudget} * ${rates.retryFactorBps} / 10000)`,
    }),
    Object.freeze({
      code: "channel_revenue_share",
      quantity: channelRevenueShareBps,
      unitLabel: "bps",
      amountMinor: channelRevenueShareMinor,
      formula: `ceil(${shareBasisMinor} * ${channelRevenueShareBps} / 10000)`,
    }),
  ]);

  const explanationSha256 = b18Sha256(
    canonicalJson({
      currency,
      provider,
      modelVersion,
      pricingVersion,
      totalReservedDirectCostMinor,
      channelRevenueShareMinor,
      lines,
    }),
  );

  return Object.freeze({
    currency,
    unit: "minor",
    provider,
    modelVersion,
    pricingVersion,
    resolutionTier,
    resolutionMultiplierBps: multBps,
    nodeCount,
    videoDurationSeconds,
    retryBudget,
    channelRevenueShareBps,
    baseComputeMinor,
    retryReserveMinor,
    storageAndBandwidthMinor,
    reviewAndGateMinor,
    totalReservedDirectCostMinor,
    channelRevenueShareMinor,
    quotedGrossOrderMinor,
    projectedNetContributionMinor,
    lines,
    explanationSha256,
  });
}

/**
 * B18-R02 + Constraint 1:
 * Multi-level quota/concurrency/rate/daily-budget evaluator with hard free-preview budget & anti-abuse caps,
 * returning controlled queueing or compliant profile degradation rather than runaway upstream calls.
 */
export function evaluateB18MultiLevelQuota(
  input: B18MultiLevelQuotaEvaluationInput,
): B18MultiLevelQuotaEvaluationResult {
  const reasons: string[] = [];
  const limitingScopes: string[] = [];

  // Constraint 1: Free preview MUST have hard non-bypassable budget, feature, and burst anti-abuse caps!
  if (input.planTier === "free_preview") {
    const guard = input.freePreviewGuard;
    if (guard === undefined) {
      throw new DomainError(
        "CONFIGURATION_INVALID",
        "free_preview planTier requires an explicit B18FreePreviewGuardInput hard budget policy",
      );
    }
    if (!guard.allowFreePreviewVideo && input.estimate.videoDurationSeconds > 0) {
      reasons.push("FREE_PREVIEW_VIDEO_FORBIDDEN");
    }
    if (input.estimate.nodeCount > guard.maxFreePreviewNodesPerJob) {
      reasons.push("FREE_PREVIEW_NODE_CAP_EXCEEDED");
    }
    if (
      RESOLUTION_RANK[input.estimate.resolutionTier] >
      RESOLUTION_RANK[guard.maxFreePreviewResolutionTier]
    ) {
      reasons.push("FREE_PREVIEW_RESOLUTION_CAP_EXCEEDED");
    }
    if (guard.deviceHourlyFreePreviewCountUsed >= guard.maxFreePreviewHourlyBurstCount) {
      reasons.push("FREE_PREVIEW_ANTI_ABUSE_BURST_EXCEEDED");
    }
    if (guard.userDailyFreePreviewCountUsed >= guard.maxFreePreviewDailyCount) {
      reasons.push("FREE_PREVIEW_DAILY_COUNT_EXCEEDED");
    }
    if (
      guard.userDailyFreePreviewMinorUsed + input.estimate.totalReservedDirectCostMinor >
      guard.maxFreePreviewDailyMinor
    ) {
      reasons.push("FREE_PREVIEW_HARD_BUDGET_EXCEEDED");
    }
    if (reasons.length > 0) {
      return Object.freeze({
        decision: "rejected_hard_cap",
        effectiveEstimate: input.estimate,
        degradedFromResolutionTier: null,
        queuePosition: null,
        estimatedQueueWaitMs: null,
        limitingScopes: Object.freeze(["free_preview:hard_guard"]),
        reasons: Object.freeze(reasons),
      });
    }
  }

  const stateByKey = new Map<string, B18ScopeQuotaUsageState>();
  for (const st of input.states) {
    stateByKey.set(`${st.scopeKind}:${st.scopeId}`, st);
  }

  const checkEstimateAgainstBudgets = (
    candidateEstimate: B18CostEstimateResult,
  ): {
    readonly hardBudgetExceeded: string[];
    readonly softBudgetExceeded: string[];
    readonly queueTriggered: string[];
    readonly queueOverflow: string[];
    readonly maxQueuePos: number;
  } => {
    const hardBudgetExceeded: string[] = [];
    const softBudgetExceeded: string[] = [];
    const queueTriggered: string[] = [];
    const queueOverflow: string[] = [];
    let maxQueuePos = 0;

    for (const limit of input.limits) {
      const key = `${limit.scopeKind}:${limit.scopeId}`;
      const st = stateByKey.get(key) ?? {
        scopeKind: limit.scopeKind,
        scopeId: limit.scopeId,
        activeConcurrent: 0,
        queuedCount: 0,
        recentMinuteRequestTimestampsMs: [],
        consumedAndReservedDailyMinor: 0,
      };
      const projectedDaily =
        st.consumedAndReservedDailyMinor + candidateEstimate.totalReservedDirectCostMinor;
      if (projectedDaily > limit.dailyBudgetMinor) {
        hardBudgetExceeded.push(key);
      } else {
        const softCapMinor = Math.floor(
          (limit.dailyBudgetMinor * limit.softDegradeThresholdBps) / 10_000,
        );
        if (projectedDaily > softCapMinor) {
          softBudgetExceeded.push(key);
        }
      }

      const recentMinuteCount = st.recentMinuteRequestTimestampsMs.filter(
        (ts) => input.nowMs - ts < 60_000,
      ).length;
      if (st.activeConcurrent >= limit.maxConcurrent || recentMinuteCount >= limit.maxRequestsPerMinute) {
        if (st.queuedCount >= limit.maxQueueDepth || limit.maxQueueDepth <= 0) {
          queueOverflow.push(key);
        } else {
          queueTriggered.push(key);
          if (st.queuedCount + 1 > maxQueuePos) {
            maxQueuePos = st.queuedCount + 1;
          }
        }
      }
    }
    return {
      hardBudgetExceeded,
      softBudgetExceeded,
      queueTriggered,
      queueOverflow,
      maxQueuePos,
    };
  };

  const primaryEval = checkEstimateAgainstBudgets(input.estimate);

  // If primary hits hard or soft daily budget AND compliant degradation is permitted + available, evaluate degraded profile!
  if (
    (primaryEval.hardBudgetExceeded.length > 0 || primaryEval.softBudgetExceeded.length > 0) &&
    input.allowCompliantDegradation &&
    input.degradedEstimate !== undefined &&
    input.degradedEstimate !== null &&
    input.degradedEstimate.totalReservedDirectCostMinor < input.estimate.totalReservedDirectCostMinor
  ) {
    const degradedEval = checkEstimateAgainstBudgets(input.degradedEstimate);
    if (degradedEval.hardBudgetExceeded.length === 0 && degradedEval.queueOverflow.length === 0) {
      for (const s of [...primaryEval.hardBudgetExceeded, ...primaryEval.softBudgetExceeded]) {
        if (!limitingScopes.includes(s)) {
          limitingScopes.push(s);
        }
      }
      reasons.push("BUDGET_PRESSURE_COMPLIANT_PROFILE_DEGRADED");
      if (degradedEval.queueTriggered.length > 0) {
        reasons.push("CONCURRENCY_OR_RATE_QUEUED_AFTER_DEGRADE");
      }
      return Object.freeze({
        decision: "degraded_safe_profile",
        effectiveEstimate: input.degradedEstimate,
        degradedFromResolutionTier: input.estimate.resolutionTier,
        queuePosition: degradedEval.queueTriggered.length > 0 ? degradedEval.maxQueuePos : null,
        estimatedQueueWaitMs:
          degradedEval.queueTriggered.length > 0 ? degradedEval.maxQueuePos * 1_500 : null,
        limitingScopes: Object.freeze(limitingScopes),
        reasons: Object.freeze(reasons),
      });
    }
  }

  if (primaryEval.hardBudgetExceeded.length > 0) {
    return Object.freeze({
      decision: "rejected_hard_cap",
      effectiveEstimate: input.estimate,
      degradedFromResolutionTier: null,
      queuePosition: null,
      estimatedQueueWaitMs: null,
      limitingScopes: Object.freeze(primaryEval.hardBudgetExceeded),
      reasons: Object.freeze(["DAILY_BUDGET_HARD_CAP_EXCEEDED"]),
    });
  }

  if (primaryEval.queueOverflow.length > 0) {
    return Object.freeze({
      decision: "rejected_hard_cap",
      effectiveEstimate: input.estimate,
      degradedFromResolutionTier: null,
      queuePosition: null,
      estimatedQueueWaitMs: null,
      limitingScopes: Object.freeze(primaryEval.queueOverflow),
      reasons: Object.freeze(["QUEUE_BACKPRESSURE_DEPTH_EXCEEDED"]),
    });
  }

  if (primaryEval.queueTriggered.length > 0) {
    return Object.freeze({
      decision: "queued_backpressure",
      effectiveEstimate: input.estimate,
      degradedFromResolutionTier: null,
      queuePosition: primaryEval.maxQueuePos,
      estimatedQueueWaitMs: primaryEval.maxQueuePos * 1_500,
      limitingScopes: Object.freeze(primaryEval.queueTriggered),
      reasons: Object.freeze(["CONCURRENCY_OR_RATE_BACKPRESSURE_QUEUED"]),
    });
  }

  return Object.freeze({
    decision: "admitted",
    effectiveEstimate: input.estimate,
    degradedFromResolutionTier: null,
    queuePosition: null,
    estimatedQueueWaitMs: null,
    limitingScopes: Object.freeze([]),
    reasons: Object.freeze([]),
  });
}

export function assertB18NoPlaintextSensitiveMaterial(value: string, label: string): void {
  for (const rx of SENSITIVE_PLAINTEXT_PATTERNS) {
    if (rx.test(value)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `CACHE_KEY_SENSITIVE_PLAINTEXT_REJECTED: ${label} must not embed raw media, email, phone, or PII`,
      );
    }
  }
}

function assertNoPlaintextSensitiveMaterial(value: string, label: string): void {
  assertB18NoPlaintextSensitiveMaterial(value, label);
}

/**
 * B18-R03 + Constraint 3 + Negative Case 2:
 * Derive an opaque HMAC-SHA256 subject-scoped intermediate cache identity with zero plaintext PII.
 */
export function deriveB18SafeCacheKey(input: B18SafeCacheKeyInput): B18DerivedSafeCacheIdentity {
  const tenantId = requireB18Identifier(input.tenantId, "tenantId");
  const ownerActorId = requireB18Identifier(input.ownerActorId, "ownerActorId");
  assertNoPlaintextSensitiveMaterial(ownerActorId, "ownerActorId");

  const artifactStage = parseB18SafeCacheStage(input.artifactStage);
  const sourceSha256 = requireB18Sha256(input.sourceSha256, "sourceSha256");
  const modelVersion = requireB18Identifier(input.modelVersion, "modelVersion");
  const templateId = requireB18Identifier(input.templateId, "templateId");
  const policyVersion = parseB18PolicyVersion(input.policyVersion);

  if (!Array.isArray(input.participantIds) || input.participantIds.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "participantIds must be a non-empty array");
  }
  const normalizedParticipants = [
    ...new Set(
      input.participantIds.map((id, idx) => {
        const clean = requireB18Identifier(id, `participantIds[${idx}]`);
        assertNoPlaintextSensitiveMaterial(clean, `participantIds[${idx}]`);
        return clean;
      }),
    ),
  ].sort();

  if (!Array.isArray(input.activeConsentSignatures) || input.activeConsentSignatures.length === 0) {
    throw new DomainError("CONSENT_REQUIRED", "activeConsentSignatures must be non-empty for safe cache derivation");
  }
  const normalizedConsents = [
    ...new Set(
      input.activeConsentSignatures.map((sig, idx) => {
        if (typeof sig !== "string" || sig.trim().length < 4 || sig.trim().length > 256) {
          throw new DomainError("VALIDATION_FAILED", `activeConsentSignatures[${idx}] is invalid`);
        }
        assertNoPlaintextSensitiveMaterial(sig.trim(), `activeConsentSignatures[${idx}]`);
        return sig.trim();
      }),
    ),
  ].sort();

  const safeExtra: Record<string, string | number | boolean> = {};
  if (input.extraSafeParams !== undefined) {
    for (const [k, v] of Object.entries(input.extraSafeParams)) {
      const cleanKey = requireB18Identifier(k, "extraSafeParams.key");
      assertNoPlaintextSensitiveMaterial(cleanKey, `extraSafeParams.${cleanKey}`);
      if (typeof v === "string") {
        if (v.length > 128) {
          throw new DomainError("VALIDATION_FAILED", `extraSafeParams.${cleanKey} exceeds 128 chars`);
        }
        assertNoPlaintextSensitiveMaterial(v, `extraSafeParams.${cleanKey}`);
      } else if (typeof v !== "number" && typeof v !== "boolean") {
        throw new DomainError("VALIDATION_FAILED", `extraSafeParams.${cleanKey} must be scalar`);
      }
      safeExtra[cleanKey] = v;
    }
  }

  const containsMinor = input.containsMinor === true;
  const tenantScopeHmac = b18HmacSha256(input.cachePepperSecret, `b18:tenant:${tenantId}`);
  const ownerScopeHmac = b18HmacSha256(
    input.cachePepperSecret,
    `b18:owner:${tenantId}:${ownerActorId}`,
  );
  const participantSetHmac = b18HmacSha256(
    input.cachePepperSecret,
    `b18:participants:${tenantId}:${ownerActorId}:${normalizedParticipants.join(",")}`,
  );
  const consentSetHmac = b18HmacSha256(
    input.cachePepperSecret,
    `b18:consents:${tenantId}:${normalizedConsents.join(",")}`,
  );
  const policyDigestSha256 = b18Sha256(
    canonicalJson({
      policyVersion,
      artifactStage,
      modelVersion,
      templateId,
      containsMinor,
      extraSafeParams: safeExtra,
    }),
  );

  const rawHmac = b18HmacSha256(
    input.cachePepperSecret,
    canonicalJson({
      version: B18_CACHE_KEY_VERSION,
      tenantScopeHmac,
      ownerScopeHmac,
      participantSetHmac,
      consentSetHmac,
      containsMinor,
      sourceSha256,
      policyDigestSha256,
    }),
  );

  return Object.freeze({
    cacheKey: `b18chk_${rawHmac}`,
    keyVersion: B18_CACHE_KEY_VERSION,
    artifactStage,
    tenantScopeHmac,
    ownerScopeHmac,
    participantSetHmac,
    consentSetHmac,
    policyDigestSha256,
  });
}

function constantTimeHexEquals(a: string, b: string): boolean {
  if (!SHA256_PATTERN.test(a) || !SHA256_PATTERN.test(b)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/**
 * B18-R03 + Negative Case 2:
 * Defense-in-depth subject, tenant, consent, and policy verifier for cached intermediate entries.
 */
export function validateB18SafeCacheReuse(input: {
  readonly stored: B18StoredCacheDescriptor;
  readonly expected: B18DerivedSafeCacheIdentity;
  readonly expectedSourceSha256: string;
  readonly nowMs: number;
}): {
  readonly reusable: boolean;
  readonly rejectReason: string | null;
} {
  if (input.stored.revoked) {
    return Object.freeze({ reusable: false, rejectReason: "CACHE_ENTRY_REVOKED" });
  }
  const expiresMs = Date.parse(input.stored.expiresAtIso);
  if (!Number.isFinite(expiresMs) || input.nowMs >= expiresMs) {
    return Object.freeze({ reusable: false, rejectReason: "CACHE_ENTRY_EXPIRED" });
  }
  if (!constantTimeHexEquals(input.stored.tenantScopeHmac, input.expected.tenantScopeHmac)) {
    return Object.freeze({ reusable: false, rejectReason: "CROSS_TENANT_ISOLATION_MISMATCH" });
  }
  if (!constantTimeHexEquals(input.stored.ownerScopeHmac, input.expected.ownerScopeHmac)) {
    return Object.freeze({ reusable: false, rejectReason: "CROSS_USER_SUBJECT_ISOLATION_MISMATCH" });
  }
  if (!constantTimeHexEquals(input.stored.participantSetHmac, input.expected.participantSetHmac)) {
    return Object.freeze({ reusable: false, rejectReason: "PARTICIPANT_SET_MISMATCH" });
  }
  if (!constantTimeHexEquals(input.stored.consentSetHmac, input.expected.consentSetHmac)) {
    return Object.freeze({ reusable: false, rejectReason: "CONSENT_STATE_CHANGED" });
  }
  if (!constantTimeHexEquals(input.stored.policyDigestSha256, input.expected.policyDigestSha256)) {
    return Object.freeze({ reusable: false, rejectReason: "POLICY_OR_MODEL_MISMATCH" });
  }
  if (!constantTimeHexEquals(input.stored.sourceSha256, input.expectedSourceSha256)) {
    return Object.freeze({ reusable: false, rejectReason: "SOURCE_SHA256_MISMATCH" });
  }
  if (
    input.stored.cacheKey !== input.expected.cacheKey ||
    input.stored.artifactStage !== input.expected.artifactStage
  ) {
    return Object.freeze({ reusable: false, rejectReason: "CACHE_KEY_OR_STAGE_MISMATCH" });
  }
  return Object.freeze({ reusable: true, rejectReason: null });
}

/**
 * B18-R04 + Constraint 2:
 * Reconcile step-level actual costs (tokens, image, video, storage, bandwidth, human review)
 * with pre-generation reserved minor units, order revenue, channel share, and refunds.
 */
export function reconcileB18ActualCostAndRevenue(
  input: B18CostRevenueReconciliationInput,
): B18CostRevenueReconciliationResult {
  const currency = parseB18Currency(input.currency);
  const estimatedReservedMinor = requireNonNegativeSafeInt(
    input.estimatedReservedMinor,
    "estimatedReservedMinor",
  );
  const grossOrderRevenueMinor = requireNonNegativeSafeInt(
    input.grossOrderRevenueMinor,
    "grossOrderRevenueMinor",
  );
  const refundedAmountMinor = requireNonNegativeSafeInt(
    input.refundedAmountMinor,
    "refundedAmountMinor",
  );
  if (refundedAmountMinor > grossOrderRevenueMinor) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `refundedAmountMinor (${refundedAmountMinor}) cannot exceed grossOrderRevenueMinor (${grossOrderRevenueMinor})`,
    );
  }
  const channelRevenueShareMinor = requireNonNegativeSafeInt(
    input.channelRevenueShareMinor,
    "channelRevenueShareMinor",
  );
  const taxWithheldMinor = requireNonNegativeSafeInt(input.taxWithheldMinor, "taxWithheldMinor");

  const byCat: Record<B18CostStepCategory, number> = {
    tokens: 0,
    image_render: 0,
    video_transcode: 0,
    object_storage: 0,
    egress_bandwidth: 0,
    human_review: 0,
  };

  let actualTotalCostMinor = 0;
  const seenStepIds = new Set<string>();
  for (let i = 0; i < input.stepUsages.length; i += 1) {
    const step = input.stepUsages[i]!;
    const stepId = requireB18Identifier(step.stepId, `stepUsages[${i}].stepId`);
    if (seenStepIds.has(stepId)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate stepId '${stepId}' in reconciliation`);
    }
    seenStepIds.add(stepId);
    if (step.currency !== currency) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `CURRENCY_UNIT_MISMATCH: step '${stepId}' currency '${step.currency}' does not match reservation/settlement currency '${currency}'`,
      );
    }
    const cat = parseB18CostStepCategory(step.category, `stepUsages[${i}].category`);
    requireNonNegativeSafeInt(step.quantity, `stepUsages[${i}].quantity`);
    requireNonNegativeSafeInt(step.unitCostMinor, `stepUsages[${i}].unitCostMinor`);
    const actual = requireNonNegativeSafeInt(step.actualCostMinor, `stepUsages[${i}].actualCostMinor`);
    byCat[cat] += actual;
    actualTotalCostMinor += actual;
  }

  const estimationVarianceMinor = actualTotalCostMinor - estimatedReservedMinor;
  const unconsumedQuotaReleaseMinor = Math.max(0, estimatedReservedMinor - actualTotalCostMinor);
  const overrunAdditionalDebitMinor = Math.max(0, actualTotalCostMinor - estimatedReservedMinor);

  const netRecognizedRevenueMinor =
    grossOrderRevenueMinor - refundedAmountMinor - channelRevenueShareMinor - taxWithheldMinor;
  const netContributionMarginMinor = netRecognizedRevenueMinor - actualTotalCostMinor;
  const marginBps =
    grossOrderRevenueMinor === 0
      ? null
      : Math.round((netContributionMarginMinor * 10_000) / grossOrderRevenueMinor);
  const lossMakingAlert = netContributionMarginMinor < 0 || refundedAmountMinor > 0;

  const reconciliationSha256 = b18Sha256(
    canonicalJson({
      currency,
      estimatedReservedMinor,
      actualTotalCostMinor,
      byCat,
      grossOrderRevenueMinor,
      refundedAmountMinor,
      channelRevenueShareMinor,
      taxWithheldMinor,
      netContributionMarginMinor,
    }),
  );

  return Object.freeze({
    currency,
    unit: "minor",
    estimatedReservedMinor,
    actualTotalCostMinor,
    costByCategoryMinor: Object.freeze(byCat),
    estimationVarianceMinor,
    unconsumedQuotaReleaseMinor,
    overrunAdditionalDebitMinor,
    grossOrderRevenueMinor,
    refundedAmountMinor,
    channelRevenueShareMinor,
    taxWithheldMinor,
    netRecognizedRevenueMinor,
    netContributionMarginMinor,
    marginBps,
    lossMakingAlert,
    reconciliationSha256,
  });
}

function nearestRankPercentile(sortedAsc: readonly number[], percentile: number): number {
  if (sortedAsc.length === 0) {
    return 0;
  }
  const idx = Math.min(
    sortedAsc.length - 1,
    Math.max(0, Math.ceil((percentile / 100) * sortedAsc.length) - 1),
  );
  return sortedAsc[idx]!;
}

/**
 * B18-R05: Compute exact P50/P95/P99 latency and P50/P95 unit-cost regression telemetry.
 */
export function computeB18RoutePercentiles(input: {
  readonly samples: readonly B18LatencyCostSample[];
  readonly baselineUnitCostMinor: number;
  readonly maxCostRegressionBps: number;
}): B18RoutePercentiles {
  const baseline = requireNonNegativeSafeInt(input.baselineUnitCostMinor, "baselineUnitCostMinor");
  const maxRegBps = requireNonNegativeSafeInt(input.maxCostRegressionBps, "maxCostRegressionBps", 100_000);
  if (input.samples.length === 0) {
    return Object.freeze({
      sampleCount: 0,
      p50LatencyMs: 0,
      p95LatencyMs: 0,
      p99LatencyMs: 0,
      p50UnitCostMinor: baseline,
      p95UnitCostMinor: baseline,
      failureRateBps: 0,
      costRegressionBps: 0,
      costRegressionDetected: false,
    });
  }

  const latencies = input.samples.map((s) => Math.max(0, Math.round(s.latencyMs))).sort((a, b) => a - b);
  const costs = input.samples.map((s) => Math.max(0, Math.round(s.unitCostMinor))).sort((a, b) => a - b);
  const failures = input.samples.filter((s) => !s.succeeded).length;
  const failureRateBps = Math.round((failures * 10_000) / input.samples.length);

  const p50LatencyMs = nearestRankPercentile(latencies, 50);
  const p95LatencyMs = nearestRankPercentile(latencies, 95);
  const p99LatencyMs = nearestRankPercentile(latencies, 99);
  const p50UnitCostMinor = nearestRankPercentile(costs, 50);
  const p95UnitCostMinor = nearestRankPercentile(costs, 95);

  const costRegressionBps =
    baseline === 0
      ? p95UnitCostMinor > 0
        ? 100_000
        : 0
      : p95UnitCostMinor > baseline
        ? Math.ceil(((p95UnitCostMinor - baseline) * 10_000) / baseline)
        : 0;
  const costRegressionDetected = costRegressionBps > maxRegBps;

  return Object.freeze({
    sampleCount: input.samples.length,
    p50LatencyMs,
    p95LatencyMs,
    p99LatencyMs,
    p50UnitCostMinor,
    p95UnitCostMinor,
    failureRateBps,
    costRegressionBps,
    costRegressionDetected,
  });
}

/**
 * B18-R05: Automatic P50/P95/P99 latency & cost-regression route selector.
 * INVARIANT: No route selection or fallback may EVER violate quality floor, B17 safety circuits,
 * B15 quality gate status, regional residency, minor protection, or B04 consent!
 */
export function selectB18CompliantRoute(input: B18RouteSelectionInput): B18RouteSelectionResult {
  if (!input.participantConsentVerified) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "B18 route selection requires verified live B04 participant consent",
    );
  }
  const currency = parseB18Currency(input.requiredCurrency, "requiredCurrency");
  const requestedTier = parseB18ResolutionTier(input.requestedResolutionTier, "requestedResolutionTier");
  const floorTier = parseB18ResolutionTier(input.minResolutionTierFloor, "minResolutionTierFloor");
  if (requestedTier !== "preview_512" && floorTier === "preview_512") {
    throw new DomainError(
      "VALIDATION_FAILED",
      "minResolutionTierFloor cannot degrade paid non-preview generations down to preview_512",
    );
  }
  if (
    typeof input.requiredQualityFloor !== "number" ||
    !Number.isFinite(input.requiredQualityFloor) ||
    input.requiredQualityFloor < B18_MIN_CERTIFIED_QUALITY_FLOOR ||
    input.requiredQualityFloor > 1
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `requiredQualityFloor must be in [${B18_MIN_CERTIFIED_QUALITY_FLOOR}, 1]`,
    );
  }
  if (!Array.isArray(input.allowedRegions) || input.allowedRegions.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "allowedRegions must be a non-empty array");
  }
  const allowedRegionSet = new Set(input.allowedRegions.map((r, i) => requireB18Identifier(r, `allowedRegions[${i}]`)));

  const disqualifiedRoutes: B18DisqualifiedRouteEntry[] = [];
  const eligible: Array<{
    readonly candidate: B18RouteCandidate;
    readonly percentiles: B18RoutePercentiles;
    readonly sloClean: boolean;
    readonly exactResolution: boolean;
    readonly score: number;
  }> = [];

  for (const candidate of input.candidates) {
    const dqReasons: string[] = [];
    if (!candidate.consentScopeVerified) {
      dqReasons.push("CONSENT_SCOPE_UNVERIFIED");
    }
    if (!allowedRegionSet.has(candidate.region)) {
      dqReasons.push(`REGION_RESIDENCY_VIOLATION:${candidate.region}`);
    }
    if (candidate.b17SafetyCircuitOpen) {
      dqReasons.push("B17_SAFETY_CIRCUIT_OPEN");
    }
    if (candidate.b15QualityGateBlocked) {
      dqReasons.push("B15_QUALITY_GATE_BLOCKED");
    }
    if (candidate.pricingSpikeQuarantined) {
      dqReasons.push("PROVIDER_PRICING_SPIKE_QUARANTINED");
    }
    if (input.containsMinor && !candidate.supportsMinorSafeMode) {
      dqReasons.push("MINOR_SAFE_MODE_UNSUPPORTED");
    }
    if (candidate.certifiedQualityScore < input.requiredQualityFloor) {
      dqReasons.push(
        `QUALITY_FLOOR_VIOLATION:${candidate.certifiedQualityScore.toFixed(3)}<${input.requiredQualityFloor.toFixed(3)}`,
      );
    }
    if (candidate.currency !== currency) {
      dqReasons.push(`CURRENCY_MISMATCH:${candidate.currency}`);
    }

    const candRank = RESOLUTION_RANK[candidate.resolutionTier];
    const reqRank = RESOLUTION_RANK[requestedTier];
    const minRank = RESOLUTION_RANK[floorTier];
    if (candRank > reqRank) {
      dqReasons.push("RESOLUTION_EXCEEDS_REQUESTED_TIER");
    } else if (candRank < reqRank) {
      if (!input.allowSafeResolutionDowngrade || candRank < minRank) {
        dqReasons.push("RESOLUTION_BELOW_ALLOWED_FLOOR");
      }
    }

    if (dqReasons.length > 0) {
      disqualifiedRoutes.push(
        Object.freeze({
          routeId: candidate.routeId,
          reasons: Object.freeze(dqReasons),
        }),
      );
      continue;
    }

    const percentiles = computeB18RoutePercentiles({
      samples: candidate.samples,
      baselineUnitCostMinor: candidate.baselineUnitCostMinor,
      maxCostRegressionBps: input.maxCostRegressionBps,
    });

    const latencySloClean =
      percentiles.sampleCount === 0 ||
      (percentiles.p95LatencyMs <= input.sloP95LatencyMs &&
        percentiles.p99LatencyMs <= input.sloP99LatencyMs);
    const sloClean =
      latencySloClean &&
      !percentiles.costRegressionDetected &&
      percentiles.failureRateBps <= 1_500;
    const exactResolution = candidate.resolutionTier === requestedTier;

    // Lower composite cost+latency penalty wins among equal SLO/resolution buckets, tie-broken by higher quality
    const penaltyScore =
      (sloClean ? 0 : 1_000_000_000) +
      (exactResolution ? 0 : 10_000_000) +
      (percentiles.costRegressionDetected ? 50_000_000 : 0) +
      percentiles.p95UnitCostMinor * 1_000 +
      percentiles.p95LatencyMs +
      Math.round(percentiles.p99LatencyMs * 0.25) +
      percentiles.failureRateBps * 100 -
      Math.round(candidate.certifiedQualityScore * 1_000);

    eligible.push({
      candidate,
      percentiles,
      sloClean,
      exactResolution,
      score: penaltyScore,
    });
  }

  if (eligible.length === 0) {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      "NO_COMPLIANT_B18_ROUTE_AVAILABLE: all candidate routes failed hard quality, safety, region, pricing-spike, or consent gates",
      {
        httpStatus: 503,
        retryable: true,
        details: {
          catalogCode: "JOB_TRANSIENT_PROVIDER",
          disqualifiedCount: disqualifiedRoutes.length,
          disqualifiedRoutes: disqualifiedRoutes.map((d) => ({
            routeId: d.routeId,
            reasons: [...d.reasons],
          })),
        },
      },
    );
  }

  eligible.sort((a, b) => a.score - b.score || a.candidate.routeId.localeCompare(b.candidate.routeId));
  const winner = eligible[0]!;

  return Object.freeze({
    selectedRoute: winner.candidate,
    selectedPercentiles: winner.percentiles,
    degradedRoute: !winner.exactResolution,
    sloBreachFallbackUsed: !winner.sloClean,
    disqualifiedRoutes: Object.freeze(disqualifiedRoutes),
    rankedRouteIds: Object.freeze(eligible.map((e) => e.candidate.routeId)),
  });
}
