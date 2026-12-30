import { createHash } from "node:crypto";
import { DomainError, canonicalJson } from "@ltm/core";

export const B45_SUPPORTED_POLICY_VERSIONS = Object.freeze(["ltm.b45.ops.v1"] as const);
export type B45PolicyVersion = (typeof B45_SUPPORTED_POLICY_VERSIONS)[number];

export const B45_SERVICE_JOURNEYS = Object.freeze([
  "upload",
  "generation",
  "payment",
  "download",
  "partner_api",
  "deletion",
  "printing",
  "dialogue",
] as const);
export type B45ServiceJourney = (typeof B45_SERVICE_JOURNEYS)[number];

export const B45_SIGNAL_KINDS = Object.freeze(["trace", "metric", "log"] as const);
export type B45SignalKind = (typeof B45_SIGNAL_KINDS)[number];

export const B45_USER_IMPACT_LEVELS = Object.freeze([
  "none",
  "sev3_low",
  "sev2_medium",
  "sev1_high",
  "sev0_critical",
] as const);
export type B45UserImpactLevel = (typeof B45_USER_IMPACT_LEVELS)[number];

export const B45_DEGRADATION_TIERS = Object.freeze([
  "normal",
  "tier1_gentle_shaping",
  "tier2_protective_shedding",
  "tier3_emergency_brownout",
] as const);
export type B45DegradationTier = (typeof B45_DEGRADATION_TIERS)[number];

export const B45_ALLOWED_METRIC_TAG_KEYS = Object.freeze([
  "journey",
  "signal_kind",
  "environment",
  "region",
  "provider_id",
  "model_tier",
  "status_class",
  "error_code",
  "degradation_tier",
  "surface",
  "channel",
  "partner_tier",
] as const);
export type B45AllowedMetricTagKey = (typeof B45_ALLOWED_METRIC_TAG_KEYS)[number];

export const B45_OVERFLOW_TAG_BUCKET = "__overflow_other__";
export const B45_MAX_TAGS_PER_EVENT = 12;
export const B45_DEFAULT_MAX_DISTINCT_TAG_VALUES = 24;

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/;
const STRICT_UTC_ISO_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const LOW_CARDINALITY_VALUE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$/;

// High-entropy dynamic values (UUIDs, long hex digests, long numeric IDs) that would explode TSDB cardinality if smuggled into an allowlisted dimension value
const HIGH_ENTROPY_TAG_VALUE_PATTERNS: readonly RegExp[] = Object.freeze([
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
  /^[0-9a-f]{20,}$/i,
  /^\d{7,}$/,
  /^(?:req|trace|job|ord|usr|sess|tok|ev)[-_:.][A-Za-z0-9._:-]{6,}$/i,
]);

// Constraint 1: Prohibited sensitive keys across raw photos/biometrics, complete prompts, B23/B22 private dialogues/letters, and payment/auth secrets
const PROHIBITED_SENSITIVE_FIELD_NORMALIZED = new Set<string>([
  "rawimage",
  "rawimagebytes",
  "rawimagebase64",
  "rawphoto",
  "rawphotobytes",
  "rawphotobase64",
  "originalimage",
  "originalphoto",
  "originalfaceimage",
  "rawface",
  "rawfacebytes",
  "rawfaceimage",
  "portraitbytes",
  "portraitbase64",
  "photobuffer",
  "imagebuffer",
  "mediadatauri",
  "faceembedding",
  "biometricembedding",
  "voicetemplate",
  "rawaudio",
  "prompt",
  "rawprompt",
  "fullprompt",
  "userprompt",
  "systemprompt",
  "negativeprompt",
  "prompttext",
  "completeprompt",
  "dialoguetranscript",
  "dialoguetext",
  "dialoguebody",
  "conversationhistory",
  "conversationtranscript",
  "chattranscript",
  "b23turntext",
  "encryptedturn",
  "usermessage",
  "assistantreply",
  "futureletterbody",
  "letterbody",
  "privatejournal",
  "cardnumber",
  "primaryaccountnumber",
  "pan",
  "cvv",
  "cvc",
  "cvv2",
  "cardsecuritycode",
  "expirydate",
  "trackdata",
  "paymentsecret",
  "paymenttokenraw",
  "bankaccount",
  "bankaccountnumber",
  "bankaccountsecret",
  "routingnumber",
  "iban",
  "stripesecret",
  "webhooksecret",
  "privatekey",
  "privatekeypem",
  "bearertoken",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "apikey",
  "clientsecret",
  "authorization",
  "cookie",
  "setcookie",
  "password",
  "passcode",
  "transcript",
]);

// Compound sensitive stems/substrings checked across camelCase / snake_case / kebab-case keys (P0-3)
const PROHIBITED_SENSITIVE_KEY_SUBSTRINGS: readonly string[] = Object.freeze([
  "prompt",
  "dialogue",
  "transcript",
  "conversation",
  "futureletter",
  "letterbody",
  "futureselfmessage",
  "privatejournal",
  "rawimage",
  "rawphoto",
  "rawface",
  "faceimage",
  "originalimage",
  "originalphoto",
  "portrait",
  "photobuffer",
  "imagebuffer",
  "base64",
  "datauri",
  "embedding",
  "biometric",
  "voicetemplate",
  "rawaudio",
  "cardnumber",
  "primaryaccount",
  "cardcvv",
  "cardcvc",
  "cardexpiry",
  "securitycode",
  "paymentsecret",
  "paymenttoken",
  "bankaccount",
  "routingnumber",
  "privatekey",
  "stripesecret",
  "webhooksecret",
  "clientsecret",
  "apikey",
  "bearertoken",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "password",
  "passcode",
]);

const PROHIBITED_SENSITIVE_EXACT_TOKENS = new Set<string>([
  "pan",
  "cvv",
  "cvc",
  "cvv2",
  "pin",
  "iban",
  "secret",
  "authorization",
  "cookie",
  "turntext",
  "dialogueturn",
  "b23turn",
]);

function isProhibitedSensitiveKeyName(rawKey: string): boolean {
  const norm = rawKey.replace(/[^a-zA-Z0-9]/g, "").toLowerCase();
  if (PROHIBITED_SENSITIVE_FIELD_NORMALIZED.has(norm)) return true;
  for (const sub of PROHIBITED_SENSITIVE_KEY_SUBSTRINGS) {
    if (norm.includes(sub)) return true;
  }
  const tokens = rawKey
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .split(/[^a-zA-Z0-9]+/)
    .filter((t) => t.length > 0)
    .map((t) => t.toLowerCase());
  if (tokens.some((t) => PROHIBITED_SENSITIVE_EXACT_TOKENS.has(t))) {
    return true;
  }
  if (
    tokens.includes("turn") &&
    (tokens.includes("dialogue") || tokens.includes("b23") || tokens.includes("chat") || tokens.includes("text"))
  ) {
    return true;
  }
  return false;
}

// RFC 2397 media/binary data URIs (with or without ;charset=..., ;name=..., ;utf8, or ;base64,) + media magic-byte & unanchored base64/base64url binary chunks (P0-3)
const INLINE_MEDIA_DATA_URI_RE =
  /data:\s*(?:(?:image|video|audio|application\/octet-stream|multipart)\/[a-z0-9.+-]+(?:\s*;\s*[a-z0-9._+-]+(?:=[^;,\s]+)?)*\s*,|[^,\s]{0,120};\s*base64\s*,)/i;
const BINARY_MEDIA_BASE64_MAGIC_RE =
  /(?:iVBORw0KGgo|\/9j\/4AA|_9j_4AA|R0lGOD(?:dh|lh)|UklGR[A-Za-z0-9+/_-]{4,16}WEB|AAAA[A-Za-z0-9+/_-]{2,8}ftyp)[A-Za-z0-9+/_-]{12,}={0,2}/;
const PADDED_BASE64_CHUNK_RE =
  /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{64,}={1,2}(?![A-Za-z0-9+/=])/;
const PEM_KEY_BLOCK_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i;
const SECRET_TOKEN_VALUE_RE =
  /\b(?:sk_live_[A-Za-z0-9]{12,}|sk_test_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,}|ltm_at_[A-Za-z0-9_-]{20,}|Bearer\s+[A-Za-z0-9._~+/-]{16,})\b/i;
const UNANCHORED_BASE64_BLOB_RE = /[A-Za-z0-9+/_-]{120,}={0,2}/;
const CANDIDATE_CARD_DIGITS_RE = /(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])/g;

const FORBIDDEN_UNSAFE_DEGRADATION_KEYS = new Set<string>([
  "disableSafetyModeration",
  "bypassSafetyModeration",
  "skipModeration",
  "disableParticipantConsent",
  "bypassConsent",
  "skipConsentCheck",
  "disableAiSyntheticLabels",
  "stripAiWatermark",
  "skipProvenance",
  "disableChildSafeguards",
  "bypassGuardianVerification",
  "disableAuditTrail",
]);

const JOURNEY_ONCALL_TEAM: Readonly<Record<B45ServiceJourney, string>> = Object.freeze({
  upload: "sre-media-edge",
  generation: "sre-ai-media-pipeline",
  payment: "sre-commerce-payments",
  download: "sre-delivery-storage",
  partner_api: "sre-partner-platform",
  deletion: "sre-privacy-trust",
  printing: "sre-fulfillment-supply",
  dialogue: "sre-family-safety-ai",
});

export interface B45UnifiedCorrelationContext {
  readonly trace_id: string;
  readonly workflow_id: string | null;
  readonly job_id: string | null;
  readonly order_id: string | null;
  readonly tenant_id: string;
  readonly provider_call_id: string | null;
  readonly partner_id: string | null;
  readonly contract_id: string | null;
}

export interface B45TelemetryEventInput {
  readonly eventId?: string;
  readonly signalKind: B45SignalKind;
  readonly journey: B45ServiceJourney;
  readonly operationName: string;
  readonly occurredAtIso: string;
  readonly correlation: {
    readonly trace_id: string;
    readonly workflow_id?: string | null;
    readonly job_id?: string | null;
    readonly order_id?: string | null;
    readonly tenant_id: string;
    readonly provider_call_id?: string | null;
    readonly partner_id?: string | null;
    readonly contract_id?: string | null;
  };
  readonly outcome: "ok" | "error" | "degraded";
  readonly httpStatus?: number;
  readonly durationMs: number;
  readonly qualityEvaluated?: boolean;
  readonly qualityPassed?: boolean;
  readonly qualityScoreBps?: number;
  readonly providerError?: boolean;
  readonly costMinor?: number;
  readonly summaryMessage?: string | null;
  readonly tags?: Readonly<Record<string, unknown>>;
  readonly attributes?: Readonly<Record<string, unknown>>;
  readonly maxDistinctValuesPerTagKey?: number;
  readonly existingDimensionValueSets?: Readonly<Record<string, ReadonlySet<string>>>;
}

export interface B45ValidatedTelemetryEnvelope {
  readonly eventId: string;
  readonly signalKind: B45SignalKind;
  readonly journey: B45ServiceJourney;
  readonly operationName: string;
  readonly occurredAtIso: string;
  readonly correlation: B45UnifiedCorrelationContext;
  readonly outcome: "ok" | "error" | "degraded";
  readonly httpStatus: number;
  readonly durationMs: number;
  readonly qualityEvaluated: boolean;
  readonly qualityPassed: boolean;
  readonly qualityScoreBps: number | null;
  readonly providerError: boolean;
  readonly costMinor: number;
  readonly summaryMessage: string;
  readonly metricDimensions: Readonly<Record<string, string>>;
  readonly safeAttributes: Readonly<Record<string, string | number | boolean | null>>;
  readonly droppedHighCardinalityTagKeys: readonly string[];
  readonly overflowBucketedTagKeys: readonly string[];
  readonly cardinalityOverflowTriggered: boolean;
  readonly containsSensitivePayload: false;
  readonly payloadDigestSha256: string;
}

export interface B45ServiceSloSpec {
  readonly objectiveId: string;
  readonly journey: B45ServiceJourney;
  readonly partnerId: string | null;
  readonly contractId: string | null;
  readonly targetAvailabilityRatio: number;
  readonly targetLatencyP95Ms: number;
  readonly targetQualityPassRatio: number;
  readonly evaluationWindowMinutes: number;
  readonly fastBurnThreshold: number;
  readonly slowBurnThreshold: number;
  readonly minSampleCount: number;
  readonly runbookId: string;
  readonly policyVersion: B45PolicyVersion;
}

export interface B45SloWindowSampleInput {
  readonly totalRequests: number;
  readonly successfulRequests: number;
  readonly latencyGoodRequests: number;
  readonly latencySamplesMs: readonly number[];
  readonly qualityEvaluatedCount: number;
  readonly qualityPassedCount: number;
  readonly shortWindowTotalRequests?: number;
  readonly shortWindowEffectiveGoodRequests?: number;
}

export interface B45SloEvaluationResult {
  readonly objectiveId: string;
  readonly journey: B45ServiceJourney;
  readonly partnerId: string | null;
  readonly contractId: string | null;
  readonly totalRequests: number;
  readonly availabilitySli: number;
  readonly latencyP50Ms: number;
  readonly latencyP95Ms: number;
  readonly latencyP99Ms: number;
  readonly latencyAttainmentSli: number;
  readonly qualityPassSli: number;
  readonly effectiveCompositeSli: number;
  readonly targetSloRatio: number;
  readonly allowedErrorBudgetRatio: number;
  readonly errorBudgetConsumedRatio: number;
  readonly errorBudgetRemainingRatio: number;
  readonly windowBurnRate: number;
  readonly shortWindowBurnRate: number;
  readonly silentQualityDegradationDetected: boolean;
  readonly sloBreached: boolean;
  readonly budgetStatus: "healthy" | "warning_burn" | "critical_fast_burn" | "exhausted" | "insufficient_traffic";
  readonly userImpactLevel: B45UserImpactLevel;
  readonly breachReasons: readonly string[];
}

export interface B45DashboardInput {
  readonly generatedAtIso: string;
  readonly tenantId: string;
  readonly partnerScopeId: string | null;
  readonly sloEvaluations: readonly B45SloEvaluationResult[];
  readonly providerCallStats: readonly {
    readonly providerId: string;
    readonly totalCalls: number;
    readonly errorCalls: number;
    readonly avgLatencyMs: number;
  }[];
  readonly openB15QualityRemediationsCount: number;
  readonly openB17SafetyCircuitsCount: number;
  readonly queueStats: {
    readonly queuedJobsCount: number;
    readonly oldestQueuedAgeSeconds: number;
    readonly deadLetterCount: number;
    readonly maxSafeQueueDepth: number;
  };
  readonly commerceRefundStats: {
    readonly totalPaidOrdersCount: number;
    readonly refundCount: number;
    readonly refundAmountMinor: number;
    readonly grossRevenueMinor: number;
  };
  readonly generationCostStats: {
    readonly completedGenerationsCount: number;
    readonly totalGenerationCostMinor: number;
    readonly dailyBudgetMinor: number;
  };
  readonly settlementAnomalyStats: {
    readonly unreconciledSettlementsCount: number;
    readonly totalCostDriftMinor: number;
    readonly partnerAnomalyCount: number;
  };
}

export interface B45UnifiedOperationsDashboard {
  readonly generatedAtIso: string;
  readonly tenantId: string;
  readonly partnerScopeId: string | null;
  readonly overallHealth: "healthy" | "degraded" | "critical";
  readonly availability: {
    readonly overallAvailabilityRatio: number;
    readonly byJourney: Readonly<Record<string, number>>;
    readonly breachedJourneys: readonly B45ServiceJourney[];
  };
  readonly latency: {
    readonly maxP95Ms: number;
    readonly maxP99Ms: number;
    readonly p95ByJourneyMs: Readonly<Record<string, number>>;
    readonly latencyBreachedJourneys: readonly B45ServiceJourney[];
  };
  readonly qualityFailures: {
    readonly totalEvaluated: number;
    readonly failedCount: number;
    readonly failureRateBps: number;
    readonly silentQualityDropJourneys: readonly B45ServiceJourney[];
    readonly openB15RemediationsCount: number;
  };
  readonly providerErrors: {
    readonly totalProviderCalls: number;
    readonly providerErrorCount: number;
    readonly errorRateBps: number;
    readonly openB17SafetyCircuitsCount: number;
    readonly byProvider: readonly {
      readonly providerId: string;
      readonly totalCalls: number;
      readonly errorCalls: number;
      readonly errorRateBps: number;
      readonly avgLatencyMs: number;
    }[];
  };
  readonly queueBacklog: {
    readonly queuedJobsCount: number;
    readonly oldestQueuedAgeSeconds: number;
    readonly deadLetterCount: number;
    readonly utilizationBps: number;
    readonly backpressureActive: boolean;
  };
  readonly refunds: {
    readonly totalPaidOrdersCount: number;
    readonly refundCount: number;
    readonly refundAmountMinor: number;
    readonly refundRateBps: number;
  };
  readonly costPerGeneration: {
    readonly completedGenerationsCount: number;
    readonly totalGenerationCostMinor: number;
    readonly avgCostPerGenerationMinor: number;
    readonly grossRevenueMinor: number;
    readonly estimatedGrossMarginBps: number;
    readonly budgetUtilizationBps: number;
  };
  readonly settlementAnomalies: {
    readonly unreconciledSettlementsCount: number;
    readonly totalCostDriftMinor: number;
    readonly partnerAnomalyCount: number;
    readonly totalAnomalyCount: number;
    readonly anomalyStatus: "clean" | "attention_required" | "critical_drift";
  };
}

export interface B45RunbookDescriptor {
  readonly runbookId: string;
  readonly journey: B45ServiceJourney;
  readonly title: string;
  readonly runbookUrl: string;
  readonly onCallTeam: string;
}

export interface B45RecentDeploymentDescriptor {
  readonly deploymentId: string;
  readonly commitSha: string;
  readonly serviceComponent: string;
  readonly deployedAtIso: string;
  readonly summary: string;
}

export interface B45AlertCandidateInput {
  readonly candidateId: string;
  readonly journey: B45ServiceJourney;
  readonly alertCode: string;
  readonly severity: Exclude<B45UserImpactLevel, "none">;
  readonly sampleCount: number;
  readonly minActionableSamples?: number;
  readonly partnerId?: string | null;
  readonly summary: string;
  readonly runbookId?: string | null;
  readonly parentIncidentCode?: string | null;
  readonly unacknowledgedMinutes?: number;
}

export interface B45RoutedAlertDecision {
  readonly candidateId: string;
  readonly journey: B45ServiceJourney;
  readonly alertCode: string;
  readonly severity: Exclude<B45UserImpactLevel, "none">;
  readonly partnerId: string | null;
  readonly actionable: boolean;
  readonly disposition:
    | "fired"
    | "escalated"
    | "deduplicated"
    | "suppressed_by_parent_incident"
    | "suppressed_maintenance_window"
    | "suppressed_non_actionable";
  readonly dedupFingerprintSha256: string;
  readonly occurrenceCount: number;
  readonly onCallTeam: string;
  readonly pagingChannel: "pager_immediate" | "chatops_ticket" | "none";
  readonly escalationTier: 0 | 1 | 2 | 3;
  readonly runbookId: string | null;
  readonly runbookUrl: string | null;
  readonly linkedRecentDeployment: B45RecentDeploymentDescriptor | null;
  readonly summary: string;
}

export interface B45CapacityModelInput {
  readonly evaluatedAtIso: string;
  readonly campaignPeak: {
    readonly currentRps: number;
    readonly projectedCampaignPeakRps: number;
    readonly maxProvisionedRps: number;
  };
  readonly videoGpuAndProviderQuota: {
    readonly gpuUtilizationBps: number;
    readonly providerQuotaUsedBps: number;
    readonly videoQueueWaitSeconds: number;
  };
  readonly objectStorage: {
    readonly usedBytes: number;
    readonly capacityBytes: number;
    readonly writeIopsUtilizationBps: number;
  };
  readonly database: {
    readonly poolUtilizationBps: number;
    readonly cpuUtilizationBps: number;
    readonly replicationLagMs: number;
  };
  readonly queue: {
    readonly depth: number;
    readonly maxSafeDepth: number;
    readonly consumerLagSeconds: number;
  };
  readonly partnerBulkOrders: {
    readonly inflightBulkItems: number;
    readonly maxConcurrentBulkItems: number;
    readonly activeBurstPartnersCount: number;
  };
  readonly targetGrossMarginFloorBps?: number;
  readonly currentEstimatedGrossMarginBps?: number;
  readonly requestedOverrides?: Readonly<Record<string, unknown>>;
}

export interface B45CapacityDomainScore {
  readonly domain:
    | "campaign_peak"
    | "video_gpu_provider_quota"
    | "object_storage"
    | "database"
    | "queue"
    | "partner_bulk_orders";
  readonly utilizationBps: number;
  readonly headroomBps: number;
  readonly status: "healthy" | "elevated" | "saturated";
  readonly detail: string;
}

export interface B45CapacityAndDegradationPlan {
  readonly evaluatedAtIso: string;
  readonly degradationTier: B45DegradationTier;
  readonly maxUtilizationBps: number;
  readonly bottleneckDomains: readonly B45CapacityDomainScore["domain"][];
  readonly domainScores: readonly B45CapacityDomainScore[];
  readonly activeDegradationActions: readonly string[];
  readonly partnerBulkOrderAdmission: "accept_immediate" | "queue_off_peak_batch" | "throttle_new_bulk_batches";
  readonly videoPreviewMode: "full_hd_video_enabled" | "standard_res_async_queue" | "still_keyframes_only_queue_video";
  readonly mandatoryTrustInvariants: {
    readonly safetyModerationEnabled: true;
    readonly participantConsentEnforced: true;
    readonly aiSyntheticLabelsEnforced: true;
    readonly childSafeguardsEnforced: true;
    readonly auditTrailEnforced: true;
  };
}

export function b45Sha256(value: unknown): string {
  const raw = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

export function assertB45ClosedObjectKeys(
  raw: unknown,
  allowedKeys: readonly string[],
  contextLabel: string,
): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${contextLabel} must be a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const allowedSet = new Set(allowedKeys);
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_UNSAFE_DEGRADATION_KEYS.has(key)) {
      if (obj[key] === true) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B45 Constraint 3 violation in ${contextLabel}: degradation or ops config must NEVER disable safety moderation, participant consent, child safeguards, or AI synthetic labels ('${key}')`,
          {
            httpStatus: 422,
            details: { reasonCode: "UNSAFE_DEGRADATION_BYPASS_FORBIDDEN", field: key },
          },
        );
      }
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Forbidden safety/consent/AI-label override field '${key}' in ${contextLabel}`,
        { details: { reasonCode: "UNSAFE_DEGRADATION_FIELD_FORBIDDEN", field: key } },
      );
    }
    if (isProhibitedSensitiveKeyName(key)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B45 Constraint 1 violation in ${contextLabel}: prohibited sensitive payload field '${key}' (raw photos, prompts, dialogues, or payment secrets cannot be logged)`,
        {
          httpStatus: 422,
          details: { reasonCode: "SENSITIVE_TELEMETRY_PAYLOAD_FORBIDDEN", field: key },
        },
      );
    }
    if (!allowedSet.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${contextLabel}`, {
        details: { field: key },
      });
    }
  }
  return obj;
}

export function requireB45Identifier(raw: unknown, field: string): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a string`);
  }
  const trimmed = raw.trim();
  if (!IDENTIFIER_PATTERN.test(trimmed)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${field} must match ${IDENTIFIER_PATTERN.source}`,
    );
  }
  return trimmed;
}

export function optionalB45Identifier(raw: unknown, field: string): string | null {
  if (raw === undefined || raw === null) return null;
  return requireB45Identifier(raw, field);
}

export function requireB45IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key header is required");
  }
  const trimmed = raw.trim();
  if (trimmed.length < 8 || trimmed.length > 128 || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key must be 8..128 printable chars");
  }
  return trimmed;
}

export function requireB45StrictBoolean(raw: unknown, field: string): boolean {
  if (typeof raw !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a boolean`);
  }
  return raw;
}

export function requireB45Sha256(raw: unknown, field: string): string {
  if (typeof raw !== "string" || !SHA256_HEX_PATTERN.test(raw.trim())) {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a lowercase 64-char SHA-256 hex`);
  }
  return raw.trim();
}

export function requireB45UtcIso(raw: unknown, field: string): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be an ISO-8601 UTC string`);
  }
  const trimmed = raw.trim();
  if (!STRICT_UTC_ISO_PATTERN.test(trimmed)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${field} must be a strict UTC ISO-8601 timestamp ending in 'Z'`,
    );
  }
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) {
    throw new DomainError("VALIDATION_FAILED", `${field} is not a valid calendar date`);
  }
  const [datePart] = trimmed.split("T");
  const [y, m, d] = datePart!.split("-").map((n) => Number(n));
  const roundTrip = new Date(ms);
  if (
    roundTrip.getUTCFullYear() !== y ||
    roundTrip.getUTCMonth() + 1 !== m ||
    roundTrip.getUTCDate() !== d
  ) {
    throw new DomainError("VALIDATION_FAILED", `${field} contains an impossible calendar date`);
  }
  return roundTrip.toISOString();
}

export function parseB45PolicyVersion(raw: unknown): B45PolicyVersion {
  if (raw === undefined || raw === null) return "ltm.b45.ops.v1";
  if (
    typeof raw !== "string" ||
    !(B45_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(raw)
  ) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported B45 policyVersion '${String(raw)}'`);
  }
  return raw as B45PolicyVersion;
}

export function parseB45ServiceJourney(raw: unknown, field = "journey"): B45ServiceJourney {
  if (typeof raw !== "string" || !(B45_SERVICE_JOURNEYS as readonly string[]).includes(raw)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${field} must be one of: ${B45_SERVICE_JOURNEYS.join(", ")}`,
    );
  }
  return raw as B45ServiceJourney;
}

function passesLuhnCheck(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (doubleDigit) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

function containsLuhnPaymentPan(text: string): boolean {
  const matches = text.match(CANDIDATE_CARD_DIGITS_RE);
  if (!matches) return false;
  for (const m of matches) {
    const digits = m.replace(/\D/g, "");
    if (passesLuhnCheck(digits)) {
      return true;
    }
  }
  return false;
}

export function assertB45NoSensitiveTelemetryContent(
  value: unknown,
  contextLabel: string,
  depth = 0,
): void {
  if (depth > 16) {
    throw new DomainError("VALIDATION_FAILED", `${contextLabel} exceeds max nesting depth`);
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (
      INLINE_MEDIA_DATA_URI_RE.test(trimmed) ||
      BINARY_MEDIA_BASE64_MAGIC_RE.test(trimmed) ||
      PADDED_BASE64_CHUNK_RE.test(trimmed) ||
      UNANCHORED_BASE64_BLOB_RE.test(trimmed)
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B45 Constraint 1: ${contextLabel} embeds inline media data URI or base64 binary payload`,
        {
          httpStatus: 422,
          details: { reasonCode: "SENSITIVE_TELEMETRY_MEDIA_FORBIDDEN" },
        },
      );
    }
    if (PEM_KEY_BLOCK_RE.test(trimmed) || SECRET_TOKEN_VALUE_RE.test(trimmed)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B45 Constraint 1: ${contextLabel} embeds raw credential, private key, or bearer secret`,
        {
          httpStatus: 422,
          details: { reasonCode: "SENSITIVE_TELEMETRY_CREDENTIAL_FORBIDDEN" },
        },
      );
    }
    if (containsLuhnPaymentPan(trimmed)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B45 Constraint 1: ${contextLabel} embeds a payment card primary account number (PAN)`,
        {
          httpStatus: 422,
          details: { reasonCode: "SENSITIVE_TELEMETRY_PAYMENT_PAN_FORBIDDEN" },
        },
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertB45NoSensitiveTelemetryContent(value[i], `${contextLabel}[${i}]`, depth + 1);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (isProhibitedSensitiveKeyName(k)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B45 Constraint 1: ${contextLabel} contains prohibited sensitive field '${k}'`,
          {
            httpStatus: 422,
            details: { reasonCode: "SENSITIVE_TELEMETRY_PAYLOAD_FORBIDDEN", field: k },
          },
        );
      }
      assertB45NoSensitiveTelemetryContent(v, `${contextLabel}.${k}`, depth + 1);
    }
  }
}

export function scrubB45OperationalText(
  raw: unknown,
  field: string,
  options: { readonly minLength?: number; readonly maxLength?: number } = {},
): string {
  if (raw === undefined || raw === null) {
    if ((options.minLength ?? 0) > 0) {
      throw new DomainError("VALIDATION_FAILED", `${field} is required`);
    }
    return "";
  }
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a string`);
  }
  const trimmed = raw.trim();
  const minLen = options.minLength ?? 0;
  const maxLen = options.maxLength ?? 280;
  if (trimmed.length < minLen) {
    throw new DomainError("VALIDATION_FAILED", `${field} must be at least ${minLen} chars`);
  }
  if (trimmed.length > maxLen) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `B45 Constraint 1: ${field} exceeds ${maxLen}-char operational summary limit (never log full prompts or conversations)`,
      {
        httpStatus: 422,
        details: { reasonCode: "OVERSIZED_UNBOUNDED_TEXT_LOG_FORBIDDEN", field },
      },
    );
  }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${field} contains control characters`);
  }
  assertB45NoSensitiveTelemetryContent(trimmed, field);
  return trimmed.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[REDACTED_EMAIL]");
}

export function validateB45HttpsRunbookUrl(raw: unknown, field = "runbookUrl"): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length > 256 || !/^https:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?(?:\/[A-Za-z0-9._~:/-]*)?$/.test(trimmed)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${field} must be a clean https:// runbook URL without query strings, fragments, or embedded credentials`,
    );
  }
  assertB45NoSensitiveTelemetryContent(trimmed, field);
  return trimmed;
}

function scrubFreeTextSummary(raw: unknown, field: string): string {
  return scrubB45OperationalText(raw, field, { maxLength: 280 });
}

/**
 * B45-R01 + Constraint 1 + Negative Case 2:
 * Unifies trace_id, workflow_id, job_id, order_id, tenant_id, and provider_call_id,
 * rejects raw photos, full prompts, B23 dialogues, and payment data,
 * and contains high-cardinality metric tag explosions via strict key allowlisting,
 * high-entropy token detection, and per-dimension distinct-value overflow bucketing.
 */
export function validateAndScrubB45TelemetryEnvelope(
  input: B45TelemetryEventInput,
): B45ValidatedTelemetryEnvelope {
  if (!(B45_SIGNAL_KINDS as readonly string[]).includes(input.signalKind)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `signalKind must be one of: ${B45_SIGNAL_KINDS.join(", ")}`,
    );
  }
  const journey = parseB45ServiceJourney(input.journey);
  const operationName = requireB45Identifier(input.operationName, "operationName");
  const occurredAtIso = requireB45UtcIso(input.occurredAtIso, "occurredAtIso");

  if (!input.correlation || typeof input.correlation !== "object") {
    throw new DomainError("VALIDATION_FAILED", "correlation context object is required");
  }
  const correlation: B45UnifiedCorrelationContext = Object.freeze({
    trace_id: requireB45Identifier(input.correlation.trace_id, "correlation.trace_id"),
    workflow_id: optionalB45Identifier(input.correlation.workflow_id, "correlation.workflow_id"),
    job_id: optionalB45Identifier(input.correlation.job_id, "correlation.job_id"),
    order_id: optionalB45Identifier(input.correlation.order_id, "correlation.order_id"),
    tenant_id: requireB45Identifier(input.correlation.tenant_id, "correlation.tenant_id"),
    provider_call_id: optionalB45Identifier(
      input.correlation.provider_call_id,
      "correlation.provider_call_id",
    ),
    partner_id: optionalB45Identifier(input.correlation.partner_id, "correlation.partner_id"),
    contract_id: optionalB45Identifier(input.correlation.contract_id, "correlation.contract_id"),
  });

  if (input.outcome !== "ok" && input.outcome !== "error" && input.outcome !== "degraded") {
    throw new DomainError("VALIDATION_FAILED", "outcome must be 'ok', 'error', or 'degraded'");
  }
  const httpStatus =
    input.httpStatus === undefined
      ? input.outcome === "error"
        ? 500
        : 200
      : input.httpStatus;
  if (!Number.isSafeInteger(httpStatus) || httpStatus < 100 || httpStatus > 599) {
    throw new DomainError("VALIDATION_FAILED", "httpStatus must be an integer 100..599");
  }
  if (typeof input.durationMs !== "number" || !Number.isFinite(input.durationMs) || input.durationMs < 0 || input.durationMs > 86_400_000) {
    throw new DomainError("VALIDATION_FAILED", "durationMs must be a finite number in 0..86400000");
  }

  const qualityEvaluated = input.qualityEvaluated === undefined ? false : requireB45StrictBoolean(input.qualityEvaluated, "qualityEvaluated");
  const qualityPassed =
    input.qualityPassed === undefined
      ? true
      : requireB45StrictBoolean(input.qualityPassed, "qualityPassed");
  let qualityScoreBps: number | null = null;
  if (input.qualityScoreBps !== undefined) {
    if (
      !Number.isSafeInteger(input.qualityScoreBps) ||
      input.qualityScoreBps < 0 ||
      input.qualityScoreBps > 10_000
    ) {
      throw new DomainError("VALIDATION_FAILED", "qualityScoreBps must be 0..10000");
    }
    qualityScoreBps = input.qualityScoreBps;
  }

  const providerError =
    input.providerError === undefined
      ? false
      : requireB45StrictBoolean(input.providerError, "providerError");
  const costMinor = input.costMinor === undefined ? 0 : input.costMinor;
  if (!Number.isSafeInteger(costMinor) || costMinor < 0 || costMinor > 1_000_000_000) {
    throw new DomainError("VALIDATION_FAILED", "costMinor must be an integer >= 0");
  }

  const summaryMessage = scrubFreeTextSummary(input.summaryMessage, "summaryMessage");

  // Inspect raw tags & attributes for sensitive payloads FIRST (Constraint 1 fail-closed!)
  if (input.tags !== undefined) {
    if (input.tags === null || typeof input.tags !== "object" || Array.isArray(input.tags)) {
      throw new DomainError("VALIDATION_FAILED", "tags must be a JSON object");
    }
    assertB45NoSensitiveTelemetryContent(input.tags, "tags");
  }
  if (input.attributes !== undefined) {
    if (
      input.attributes === null ||
      typeof input.attributes !== "object" ||
      Array.isArray(input.attributes)
    ) {
      throw new DomainError("VALIDATION_FAILED", "attributes must be a JSON object");
    }
    assertB45NoSensitiveTelemetryContent(input.attributes, "attributes");
  }

  // Negative Case 2: High-cardinality tag containment
  const allowedTagSet = new Set<string>(B45_ALLOWED_METRIC_TAG_KEYS);
  const maxDistinct =
    input.maxDistinctValuesPerTagKey ?? B45_DEFAULT_MAX_DISTINCT_TAG_VALUES;
  const metricDimensions: Record<string, string> = {
    journey,
    signal_kind: input.signalKind,
    status_class: `${Math.floor(httpStatus / 100)}xx`,
  };
  const droppedHighCardinalityTagKeys: string[] = [];
  const overflowBucketedTagKeys: string[] = [];

  if (input.tags) {
    const sortedEntries = Object.entries(input.tags).sort(([a], [b]) => a.localeCompare(b));
    for (const [rawKey, rawVal] of sortedEntries) {
      const key = rawKey.trim();
      if (!allowedTagSet.has(key)) {
        droppedHighCardinalityTagKeys.push(key);
        continue;
      }
      if (
        Object.keys(metricDimensions).length >= B45_MAX_TAGS_PER_EVENT &&
        !Object.prototype.hasOwnProperty.call(metricDimensions, key)
      ) {
        droppedHighCardinalityTagKeys.push(key);
        continue;
      }
      const strVal = String(rawVal ?? "").trim();
      const isHighEntropy =
        strVal.length === 0 ||
        !LOW_CARDINALITY_VALUE_PATTERN.test(strVal) ||
        HIGH_ENTROPY_TAG_VALUE_PATTERNS.some((re) => re.test(strVal));

      const knownSet = input.existingDimensionValueSets?.[key];
      const exceedsDistinctCap =
        knownSet !== undefined && !knownSet.has(strVal) && knownSet.size >= maxDistinct;

      if (isHighEntropy || exceedsDistinctCap) {
        metricDimensions[key] = B45_OVERFLOW_TAG_BUCKET;
        overflowBucketedTagKeys.push(key);
      } else {
        metricDimensions[key] = strVal;
      }
    }
  }

  const safeAttributes: Record<string, string | number | boolean | null> = {};
  if (input.attributes) {
    const attrEntries = Object.entries(input.attributes)
      .sort(([a], [b]) => a.localeCompare(b))
      .slice(0, 24);
    for (const [k, v] of attrEntries) {
      const safeKey = requireB45Identifier(k, `attributes.${k}`);
      if (v === null || typeof v === "boolean") {
        safeAttributes[safeKey] = v;
      } else if (typeof v === "number") {
        if (!Number.isFinite(v)) {
          throw new DomainError("VALIDATION_FAILED", `attributes.${k} must be finite`);
        }
        safeAttributes[safeKey] = v;
      } else if (typeof v === "string") {
        safeAttributes[safeKey] = scrubFreeTextSummary(v, `attributes.${k}`);
      } else {
        throw new DomainError(
          "VALIDATION_FAILED",
          `attributes.${k} must be a scalar string, number, boolean, or null`,
        );
      }
    }
  }

  const eventId =
    input.eventId !== undefined
      ? requireB45Identifier(input.eventId, "eventId")
      : `b45ev_${b45Sha256({
          correlation,
          journey,
          operationName,
          occurredAtIso,
          durationMs: input.durationMs,
        }).slice(0, 24)}`;

  const payloadDigestSha256 = b45Sha256({
    eventId,
    signalKind: input.signalKind,
    journey,
    operationName,
    occurredAtIso,
    correlation,
    outcome: input.outcome,
    httpStatus,
    durationMs: Math.round(input.durationMs * 1000) / 1000,
    qualityEvaluated,
    qualityPassed,
    metricDimensions,
    safeAttributes,
  });

  return Object.freeze({
    eventId,
    signalKind: input.signalKind,
    journey,
    operationName,
    occurredAtIso,
    correlation,
    outcome: input.outcome,
    httpStatus,
    durationMs: Math.round(input.durationMs * 1000) / 1000,
    qualityEvaluated,
    qualityPassed,
    qualityScoreBps,
    providerError,
    costMinor,
    summaryMessage,
    metricDimensions: Object.freeze(metricDimensions),
    safeAttributes: Object.freeze(safeAttributes),
    droppedHighCardinalityTagKeys: Object.freeze(droppedHighCardinalityTagKeys),
    overflowBucketedTagKeys: Object.freeze(Array.from(new Set(overflowBucketedTagKeys))),
    cardinalityOverflowTriggered:
      droppedHighCardinalityTagKeys.length > 0 || overflowBucketedTagKeys.length > 0,
    containsSensitivePayload: false,
    payloadDigestSha256,
  });
}

function percentileMs(samples: readonly number[], p: number): number {
  if (samples.length === 0) return 0;
  const sorted = [...samples].filter((n) => Number.isFinite(n) && n >= 0).sort((a, b) => a - b);
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx]! * 1000) / 1000;
}

function roundRatio(n: number): number {
  return Math.round(Math.min(1, Math.max(0, n)) * 1_000_000) / 1_000_000;
}

/**
 * B45-R02 + Negative Case 3:
 * Evaluates SLI/SLO attainment, error-budget burn rate, and user-impact severity across all 8 journeys:
 * upload, generation, payment, download, partner_api, deletion, printing, and dialogue.
 * Detects silent quality drops when provider latency and HTTP availability look normal!
 */
export function evaluateB45ServiceSloAndErrorBudget(params: {
  readonly spec: B45ServiceSloSpec;
  readonly sample: B45SloWindowSampleInput;
}): B45SloEvaluationResult {
  const { spec, sample } = params;
  parseB45ServiceJourney(spec.journey);
  if (
    !Number.isFinite(spec.targetAvailabilityRatio) ||
    spec.targetAvailabilityRatio <= 0 ||
    spec.targetAvailabilityRatio >= 1
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "targetAvailabilityRatio must be strictly between 0 and 1 (e.g. 0.995)",
    );
  }
  if (
    !Number.isFinite(spec.targetQualityPassRatio) ||
    spec.targetQualityPassRatio <= 0 ||
    spec.targetQualityPassRatio > 1
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "targetQualityPassRatio must be in (0, 1]",
    );
  }
  if (!Number.isFinite(spec.targetLatencyP95Ms) || spec.targetLatencyP95Ms <= 0) {
    throw new DomainError("VALIDATION_FAILED", "targetLatencyP95Ms must be > 0");
  }

  const total = Math.max(0, Math.trunc(sample.totalRequests));
  const succ = Math.min(total, Math.max(0, Math.trunc(sample.successfulRequests)));
  const latGood = Math.min(total, Math.max(0, Math.trunc(sample.latencyGoodRequests)));
  const qEval = Math.max(0, Math.trunc(sample.qualityEvaluatedCount));
  const qPass = Math.min(qEval, Math.max(0, Math.trunc(sample.qualityPassedCount)));

  const latencyP50Ms = percentileMs(sample.latencySamplesMs, 50);
  const latencyP95Ms = percentileMs(sample.latencySamplesMs, 95);
  const latencyP99Ms = percentileMs(sample.latencySamplesMs, 99);

  if (total === 0) {
    return Object.freeze({
      objectiveId: spec.objectiveId,
      journey: spec.journey,
      partnerId: spec.partnerId,
      contractId: spec.contractId,
      totalRequests: 0,
      availabilitySli: 1,
      latencyP50Ms: 0,
      latencyP95Ms: 0,
      latencyP99Ms: 0,
      latencyAttainmentSli: 1,
      qualityPassSli: 1,
      effectiveCompositeSli: 1,
      targetSloRatio: spec.targetAvailabilityRatio,
      allowedErrorBudgetRatio: roundRatio(1 - spec.targetAvailabilityRatio),
      errorBudgetConsumedRatio: 0,
      errorBudgetRemainingRatio: 1,
      windowBurnRate: 0,
      shortWindowBurnRate: 0,
      silentQualityDegradationDetected: false,
      sloBreached: false,
      budgetStatus: "insufficient_traffic",
      userImpactLevel: "none",
      breachReasons: Object.freeze([]),
    });
  }

  const availabilitySli = roundRatio(succ / total);
  const latencyAttainmentSli = roundRatio(latGood / total);
  const qualityPassSli = qEval > 0 ? roundRatio(qPass / qEval) : 1;

  // Negative Case 3: Composite SLI reflects availability, latency, AND quality pass rate!
  // If provider latency is normal (latencyP95Ms <= targetLatencyP95Ms & availabilitySli >= target)
  // but quality drops sharply (qualityPassSli < targetQualityPassRatio), effectiveCompositeSli drops and burns error budget!
  const effectiveCompositeSli = roundRatio(
    Math.min(availabilitySli, latencyAttainmentSli, qualityPassSli),
  );

  const latencyNormal =
    availabilitySli >= spec.targetAvailabilityRatio && latencyP95Ms <= spec.targetLatencyP95Ms;
  const qualityBreached = qEval > 0 && qualityPassSli < spec.targetQualityPassRatio;
  const silentQualityDegradationDetected = latencyNormal && qualityBreached;

  const allowedErrorBudgetRatio = Math.max(1e-6, 1 - spec.targetAvailabilityRatio);
  const observedBadRatio = Math.max(0, 1 - effectiveCompositeSli);
  const windowBurnRate = Math.round((observedBadRatio / allowedErrorBudgetRatio) * 1000) / 1000;

  let shortWindowBurnRate = windowBurnRate;
  if (
    sample.shortWindowTotalRequests !== undefined &&
    sample.shortWindowTotalRequests > 0 &&
    sample.shortWindowEffectiveGoodRequests !== undefined
  ) {
    const swTotal = Math.max(1, Math.trunc(sample.shortWindowTotalRequests));
    const swGood = Math.min(
      swTotal,
      Math.max(0, Math.trunc(sample.shortWindowEffectiveGoodRequests)),
    );
    const swBadRatio = Math.max(0, 1 - swGood / swTotal);
    shortWindowBurnRate = Math.round((swBadRatio / allowedErrorBudgetRatio) * 1000) / 1000;
  }

  const errorBudgetConsumedRatio = roundRatio(Math.min(1, windowBurnRate));
  const errorBudgetRemainingRatio = roundRatio(Math.max(0, 1 - windowBurnRate));

  const breachReasons: string[] = [];
  if (availabilitySli < spec.targetAvailabilityRatio) {
    breachReasons.push("AVAILABILITY_SLI_BELOW_TARGET");
  }
  if (
    latencyP95Ms > spec.targetLatencyP95Ms ||
    latencyAttainmentSli < spec.targetAvailabilityRatio
  ) {
    breachReasons.push("LATENCY_P95_SLI_BREACHED");
  }
  if (qualityBreached) {
    breachReasons.push("QUALITY_PASS_SLI_BELOW_TARGET");
  }
  if (silentQualityDegradationDetected) {
    breachReasons.push("SILENT_PROVIDER_QUALITY_DROP_WITH_NORMAL_LATENCY");
  }

  const hasMinSamples = total >= Math.max(1, spec.minSampleCount);
  const sloBreached = hasMinSamples && breachReasons.length > 0;

  let budgetStatus: B45SloEvaluationResult["budgetStatus"] = "healthy";
  if (!hasMinSamples) {
    budgetStatus = "insufficient_traffic";
  } else if (errorBudgetRemainingRatio === 0 || windowBurnRate >= 1) {
    budgetStatus =
      shortWindowBurnRate >= spec.fastBurnThreshold ? "critical_fast_burn" : "exhausted";
  } else if (
    shortWindowBurnRate >= spec.fastBurnThreshold ||
    silentQualityDegradationDetected
  ) {
    budgetStatus = "critical_fast_burn";
  } else if (windowBurnRate >= spec.slowBurnThreshold) {
    budgetStatus = "warning_burn";
  }

  const isCriticalTrustJourney =
    spec.journey === "payment" || spec.journey === "deletion" || spec.journey === "dialogue";

  let userImpactLevel: B45UserImpactLevel = "none";
  if (hasMinSamples) {
    if (
      budgetStatus === "critical_fast_burn" ||
      (budgetStatus === "exhausted" && isCriticalTrustJourney) ||
      (silentQualityDegradationDetected && qualityPassSli < 0.8)
    ) {
      userImpactLevel = isCriticalTrustJourney ? "sev0_critical" : "sev1_high";
    } else if (budgetStatus === "exhausted" || silentQualityDegradationDetected) {
      userImpactLevel = "sev1_high";
    } else if (budgetStatus === "warning_burn" || breachReasons.length > 0) {
      userImpactLevel = isCriticalTrustJourney ? "sev2_medium" : "sev3_low";
    }
  }

  return Object.freeze({
    objectiveId: spec.objectiveId,
    journey: spec.journey,
    partnerId: spec.partnerId,
    contractId: spec.contractId,
    totalRequests: total,
    availabilitySli,
    latencyP50Ms,
    latencyP95Ms,
    latencyP99Ms,
    latencyAttainmentSli,
    qualityPassSli,
    effectiveCompositeSli,
    targetSloRatio: spec.targetAvailabilityRatio,
    allowedErrorBudgetRatio: roundRatio(allowedErrorBudgetRatio),
    errorBudgetConsumedRatio,
    errorBudgetRemainingRatio,
    windowBurnRate,
    shortWindowBurnRate,
    silentQualityDegradationDetected,
    sloBreached,
    budgetStatus,
    userImpactLevel,
    breachReasons: Object.freeze(breachReasons),
  });
}

/**
 * B45-R03:
 * Builds the unified 8-dimension operations & FinOps dashboard simultaneously surfacing:
 * 1) availability, 2) latency, 3) quality failures, 4) provider errors,
 * 5) queue backlog, 6) refunds, 7) cost per generation, and 8) settlement anomalies.
 */
export function buildB45UnifiedOperationsDashboard(
  input: B45DashboardInput,
): B45UnifiedOperationsDashboard {
  const generatedAtIso = requireB45UtcIso(input.generatedAtIso, "generatedAtIso");
  const tenantId = requireB45Identifier(input.tenantId, "tenantId");

  const availabilityByJourney: Record<string, number> = {};
  const p95ByJourneyMs: Record<string, number> = {};
  const breachedJourneys: B45ServiceJourney[] = [];
  const latencyBreachedJourneys: B45ServiceJourney[] = [];
  const silentQualityDropJourneys: B45ServiceJourney[] = [];

  let weightedReqTotal = 0;
  let weightedGoodAvail = 0;
  let maxP95Ms = 0;
  let maxP99Ms = 0;
  let totalQualityEvaluated = 0;
  let totalQualityFailed = 0;

  for (const ev of input.sloEvaluations) {
    availabilityByJourney[ev.journey] = ev.availabilitySli;
    p95ByJourneyMs[ev.journey] = ev.latencyP95Ms;
    weightedReqTotal += ev.totalRequests;
    weightedGoodAvail += ev.totalRequests * ev.availabilitySli;
    if (ev.latencyP95Ms > maxP95Ms) maxP95Ms = ev.latencyP95Ms;
    if (ev.latencyP99Ms > maxP99Ms) maxP99Ms = ev.latencyP99Ms;

    if (ev.breachReasons.includes("AVAILABILITY_SLI_BELOW_TARGET") && ev.sloBreached) {
      breachedJourneys.push(ev.journey);
    }
    if (ev.breachReasons.includes("LATENCY_P95_SLI_BREACHED") && ev.sloBreached) {
      latencyBreachedJourneys.push(ev.journey);
    }
    if (ev.silentQualityDegradationDetected) {
      silentQualityDropJourneys.push(ev.journey);
    }
    if (ev.totalRequests > 0 && ev.qualityPassSli < 1) {
      const approxFailed = Math.round(ev.totalRequests * (1 - ev.qualityPassSli));
      totalQualityEvaluated += ev.totalRequests;
      totalQualityFailed += approxFailed;
    } else if (ev.totalRequests > 0) {
      totalQualityEvaluated += ev.totalRequests;
    }
  }

  const overallAvailabilityRatio =
    weightedReqTotal > 0 ? roundRatio(weightedGoodAvail / weightedReqTotal) : 1;
  const qualityFailureRateBps =
    totalQualityEvaluated > 0
      ? Math.round((totalQualityFailed / totalQualityEvaluated) * 10_000)
      : 0;

  let totalProviderCalls = 0;
  let providerErrorCount = 0;
  const byProvider = input.providerCallStats.map((p) => {
    const calls = Math.max(0, Math.trunc(p.totalCalls));
    const errs = Math.min(calls, Math.max(0, Math.trunc(p.errorCalls)));
    totalProviderCalls += calls;
    providerErrorCount += errs;
    return Object.freeze({
      providerId: requireB45Identifier(p.providerId, "providerId"),
      totalCalls: calls,
      errorCalls: errs,
      errorRateBps: calls > 0 ? Math.round((errs / calls) * 10_000) : 0,
      avgLatencyMs: Math.max(0, Math.round(p.avgLatencyMs * 100) / 100),
    });
  });
  const providerErrorRateBps =
    totalProviderCalls > 0 ? Math.round((providerErrorCount / totalProviderCalls) * 10_000) : 0;

  const maxSafeQueue = Math.max(1, Math.trunc(input.queueStats.maxSafeQueueDepth));
  const queuedJobsCount = Math.max(0, Math.trunc(input.queueStats.queuedJobsCount));
  const queueUtilizationBps = Math.round((queuedJobsCount / maxSafeQueue) * 10_000);
  const backpressureActive =
    queueUtilizationBps >= 8_000 || input.queueStats.deadLetterCount > 0;

  const totalOrders = Math.max(0, Math.trunc(input.commerceRefundStats.totalPaidOrdersCount));
  const refundCount = Math.max(0, Math.trunc(input.commerceRefundStats.refundCount));
  const refundAmountMinor = Math.max(0, Math.trunc(input.commerceRefundStats.refundAmountMinor));
  const refundRateBps = totalOrders > 0 ? Math.round((refundCount / totalOrders) * 10_000) : 0;

  const genCount = Math.max(0, Math.trunc(input.generationCostStats.completedGenerationsCount));
  const totalGenCostMinor = Math.max(
    0,
    Math.trunc(input.generationCostStats.totalGenerationCostMinor),
  );
  const avgCostPerGenerationMinor =
    genCount > 0 ? Math.round(totalGenCostMinor / genCount) : 0;
  const grossRevenueMinor = Math.max(
    0,
    Math.trunc(input.commerceRefundStats.grossRevenueMinor),
  );
  const netRevenueMinor = Math.max(0, grossRevenueMinor - refundAmountMinor);
  const estimatedGrossMarginBps =
    netRevenueMinor > 0
      ? Math.max(
          -10_000,
          Math.round(((netRevenueMinor - totalGenCostMinor) / netRevenueMinor) * 10_000),
        )
      : totalGenCostMinor > 0
        ? -10_000
        : 0;
  const dailyBudgetMinor = Math.max(1, Math.trunc(input.generationCostStats.dailyBudgetMinor));
  const budgetUtilizationBps = Math.round((totalGenCostMinor / dailyBudgetMinor) * 10_000);

  const unrecCount = Math.max(
    0,
    Math.trunc(input.settlementAnomalyStats.unreconciledSettlementsCount),
  );
  const driftMinor = Math.max(0, Math.trunc(input.settlementAnomalyStats.totalCostDriftMinor));
  const partnerAnom = Math.max(
    0,
    Math.trunc(input.settlementAnomalyStats.partnerAnomalyCount),
  );
  const totalAnomalyCount = unrecCount + partnerAnom + (driftMinor > 0 ? 1 : 0);
  const anomalyStatus: B45UnifiedOperationsDashboard["settlementAnomalies"]["anomalyStatus"] =
    driftMinor >= 10_000 || partnerAnom >= 3
      ? "critical_drift"
      : totalAnomalyCount > 0
        ? "attention_required"
        : "clean";

  let overallHealth: B45UnifiedOperationsDashboard["overallHealth"] = "healthy";
  if (
    breachedJourneys.length > 0 ||
    silentQualityDropJourneys.length > 0 ||
    input.openB17SafetyCircuitsCount > 0 ||
    anomalyStatus === "critical_drift"
  ) {
    overallHealth = "critical";
  } else if (
    latencyBreachedJourneys.length > 0 ||
    backpressureActive ||
    providerErrorRateBps >= 500 ||
    anomalyStatus === "attention_required"
  ) {
    overallHealth = "degraded";
  }

  return Object.freeze({
    generatedAtIso,
    tenantId,
    partnerScopeId: input.partnerScopeId,
    overallHealth,
    availability: Object.freeze({
      overallAvailabilityRatio,
      byJourney: Object.freeze(availabilityByJourney),
      breachedJourneys: Object.freeze(Array.from(new Set(breachedJourneys))),
    }),
    latency: Object.freeze({
      maxP95Ms,
      maxP99Ms,
      p95ByJourneyMs: Object.freeze(p95ByJourneyMs),
      latencyBreachedJourneys: Object.freeze(Array.from(new Set(latencyBreachedJourneys))),
    }),
    qualityFailures: Object.freeze({
      totalEvaluated: totalQualityEvaluated,
      failedCount: totalQualityFailed,
      failureRateBps: qualityFailureRateBps,
      silentQualityDropJourneys: Object.freeze(Array.from(new Set(silentQualityDropJourneys))),
      openB15RemediationsCount: Math.max(0, Math.trunc(input.openB15QualityRemediationsCount)),
    }),
    providerErrors: Object.freeze({
      totalProviderCalls,
      providerErrorCount,
      errorRateBps: providerErrorRateBps,
      openB17SafetyCircuitsCount: Math.max(0, Math.trunc(input.openB17SafetyCircuitsCount)),
      byProvider: Object.freeze(byProvider),
    }),
    queueBacklog: Object.freeze({
      queuedJobsCount,
      oldestQueuedAgeSeconds: Math.max(0, Math.trunc(input.queueStats.oldestQueuedAgeSeconds)),
      deadLetterCount: Math.max(0, Math.trunc(input.queueStats.deadLetterCount)),
      utilizationBps: queueUtilizationBps,
      backpressureActive,
    }),
    refunds: Object.freeze({
      totalPaidOrdersCount: totalOrders,
      refundCount,
      refundAmountMinor,
      refundRateBps,
    }),
    costPerGeneration: Object.freeze({
      completedGenerationsCount: genCount,
      totalGenerationCostMinor: totalGenCostMinor,
      avgCostPerGenerationMinor,
      grossRevenueMinor,
      estimatedGrossMarginBps,
      budgetUtilizationBps,
    }),
    settlementAnomalies: Object.freeze({
      unreconciledSettlementsCount: unrecCount,
      totalCostDriftMinor: driftMinor,
      partnerAnomalyCount: partnerAnom,
      totalAnomalyCount,
      anomalyStatus,
    }),
  });
}

/**
 * B45-R04:
 * Routes, deduplicates, suppresses, and escalates alerts by actionability and on-call ownership.
 * Enforces mandatory runbook URL + recent deployment/change linkage on every high-priority alert (sev0/sev1)!
 */
export function evaluateB45AlertRoutingAndSuppression(params: {
  readonly tenantId: string;
  readonly evaluatedAtIso: string;
  readonly candidates: readonly B45AlertCandidateInput[];
  readonly runbooksById: Readonly<Record<string, B45RunbookDescriptor>>;
  readonly recentDeployments: readonly B45RecentDeploymentDescriptor[];
  readonly activeParentIncidentCodes?: readonly string[];
  readonly activeMaintenanceJourneys?: readonly B45ServiceJourney[];
  readonly existingOpenAlertOccurrencesByFingerprint?: Readonly<Record<string, number>>;
}): readonly B45RoutedAlertDecision[] {
  const tenantId = requireB45Identifier(params.tenantId, "tenantId");
  requireB45UtcIso(params.evaluatedAtIso, "evaluatedAtIso");

  const activeParentSet = new Set(params.activeParentIncidentCodes ?? []);
  const maintenanceSet = new Set(params.activeMaintenanceJourneys ?? []);
  const sortedDeployments = [...params.recentDeployments].sort((a, b) =>
    b.deployedAtIso.localeCompare(a.deployedAtIso),
  );
  const latestDeployment = sortedDeployments[0] ?? null;

  const seenInBatch = new Map<string, number>();
  const decisions: B45RoutedAlertDecision[] = [];

  for (const cand of params.candidates) {
    const candidateId = requireB45Identifier(cand.candidateId, "candidateId");
    const journey = parseB45ServiceJourney(cand.journey);
    const alertCode = requireB45Identifier(cand.alertCode, "alertCode");
    const partnerId = optionalB45Identifier(cand.partnerId, "partnerId");
    const summary = scrubFreeTextSummary(cand.summary, "alert.summary");

    if (
      cand.severity !== "sev0_critical" &&
      cand.severity !== "sev1_high" &&
      cand.severity !== "sev2_medium" &&
      cand.severity !== "sev3_low"
    ) {
      throw new DomainError("VALIDATION_FAILED", `Invalid alert severity '${String(cand.severity)}'`);
    }

    const isHighPriority =
      cand.severity === "sev0_critical" || cand.severity === "sev1_high";

    let resolvedRunbook: B45RunbookDescriptor | null = null;
    if (cand.runbookId !== undefined && cand.runbookId !== null) {
      const explicitRb = params.runbooksById[cand.runbookId] ?? null;
      if (explicitRb !== null && explicitRb.journey !== journey) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B45-R04 violation: runbook '${explicitRb.runbookId}' belongs to journey '${explicitRb.journey}', not alert journey '${journey}'`,
          {
            httpStatus: 422,
            details: {
              reasonCode: "RUNBOOK_JOURNEY_MISMATCH",
              runbookId: explicitRb.runbookId,
              runbookJourney: explicitRb.journey,
              alertJourney: journey,
            },
          },
        );
      }
      resolvedRunbook = explicitRb;
    } else {
      resolvedRunbook =
        Object.values(params.runbooksById).find((rb) => rb.journey === journey) ?? null;
    }

    if (isHighPriority) {
      if (
        !resolvedRunbook ||
        resolvedRunbook.journey !== journey ||
        !resolvedRunbook.runbookUrl.startsWith("https://") ||
        latestDeployment === null
      ) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B45-R04 violation: high-priority alert '${alertCode}' (${cand.severity}) on journey '${journey}' MUST link a registered https:// runbook and a recent deployment/change record`,
          {
            httpStatus: 422,
            details: {
              reasonCode: "HIGH_PRIORITY_ALERT_MISSING_RUNBOOK_OR_RECENT_CHANGE",
              alertCode,
              journey,
            },
          },
        );
      }
    }

    const onCallTeam = resolvedRunbook?.onCallTeam ?? JOURNEY_ONCALL_TEAM[journey];
    const dedupFingerprintSha256 = b45Sha256({
      tenantId,
      journey,
      alertCode,
      partnerId: partnerId ?? "__platform__",
    });

    const minSamples = Math.max(1, cand.minActionableSamples ?? 5);
    if (cand.sampleCount < minSamples) {
      decisions.push(
        Object.freeze({
          candidateId,
          journey,
          alertCode,
          severity: cand.severity,
          partnerId,
          actionable: false,
          disposition: "suppressed_non_actionable",
          dedupFingerprintSha256,
          occurrenceCount: 1,
          onCallTeam,
          pagingChannel: "none",
          escalationTier: 0,
          runbookId: resolvedRunbook?.runbookId ?? null,
          runbookUrl: resolvedRunbook?.runbookUrl ?? null,
          linkedRecentDeployment: latestDeployment,
          summary,
        }),
      );
      continue;
    }

    if (cand.parentIncidentCode && activeParentSet.has(cand.parentIncidentCode)) {
      decisions.push(
        Object.freeze({
          candidateId,
          journey,
          alertCode,
          severity: cand.severity,
          partnerId,
          actionable: false,
          disposition: "suppressed_by_parent_incident",
          dedupFingerprintSha256,
          occurrenceCount: 1,
          onCallTeam,
          pagingChannel: "none",
          escalationTier: 0,
          runbookId: resolvedRunbook?.runbookId ?? null,
          runbookUrl: resolvedRunbook?.runbookUrl ?? null,
          linkedRecentDeployment: latestDeployment,
          summary,
        }),
      );
      continue;
    }

    if (maintenanceSet.has(journey) && cand.severity !== "sev0_critical") {
      decisions.push(
        Object.freeze({
          candidateId,
          journey,
          alertCode,
          severity: cand.severity,
          partnerId,
          actionable: false,
          disposition: "suppressed_maintenance_window",
          dedupFingerprintSha256,
          occurrenceCount: 1,
          onCallTeam,
          pagingChannel: "none",
          escalationTier: 0,
          runbookId: resolvedRunbook?.runbookId ?? null,
          runbookUrl: resolvedRunbook?.runbookUrl ?? null,
          linkedRecentDeployment: latestDeployment,
          summary,
        }),
      );
      continue;
    }

    const priorCount =
      (params.existingOpenAlertOccurrencesByFingerprint?.[dedupFingerprintSha256] ?? 0) +
      (seenInBatch.get(dedupFingerprintSha256) ?? 0);
    seenInBatch.set(dedupFingerprintSha256, (seenInBatch.get(dedupFingerprintSha256) ?? 0) + 1);

    const unackMin = Math.max(0, Math.trunc(cand.unacknowledgedMinutes ?? 0));
    const escalationTier: 1 | 2 | 3 =
      unackMin >= 30 ? 3 : unackMin >= 15 ? 2 : 1;

    if (priorCount > 0 && escalationTier === 1) {
      decisions.push(
        Object.freeze({
          candidateId,
          journey,
          alertCode,
          severity: cand.severity,
          partnerId,
          actionable: true,
          disposition: "deduplicated",
          dedupFingerprintSha256,
          occurrenceCount: priorCount + 1,
          onCallTeam,
          pagingChannel: "none",
          escalationTier: 1,
          runbookId: resolvedRunbook?.runbookId ?? null,
          runbookUrl: resolvedRunbook?.runbookUrl ?? null,
          linkedRecentDeployment: latestDeployment,
          summary,
        }),
      );
      continue;
    }

    const pagingChannel: B45RoutedAlertDecision["pagingChannel"] = isHighPriority
      ? "pager_immediate"
      : "chatops_ticket";

    decisions.push(
      Object.freeze({
        candidateId,
        journey,
        alertCode,
        severity: cand.severity,
        partnerId,
        actionable: true,
        disposition: escalationTier > 1 ? "escalated" : "fired",
        dedupFingerprintSha256,
        occurrenceCount: priorCount + 1,
        onCallTeam,
        pagingChannel,
        escalationTier,
        runbookId: resolvedRunbook?.runbookId ?? null,
        runbookUrl: resolvedRunbook?.runbookUrl ?? null,
        linkedRecentDeployment: latestDeployment,
        summary,
      }),
    );
  }

  return Object.freeze(decisions);
}

function clampBps(v: number): number {
  if (!Number.isFinite(v)) return 10_000;
  return Math.max(0, Math.min(20_000, Math.round(v)));
}

function scoreCapacityDomain(
  domain: B45CapacityDomainScore["domain"],
  utilizationBps: number,
  detail: string,
): B45CapacityDomainScore {
  const u = clampBps(utilizationBps);
  const headroomBps = Math.max(0, 10_000 - u);
  const status: B45CapacityDomainScore["status"] =
    u >= 9_000 ? "saturated" : u >= 7_500 ? "elevated" : "healthy";
  return Object.freeze({ domain, utilizationBps: u, headroomBps, status, detail });
}

/**
 * B45-R05 + Constraint 3:
 * Evaluates capacity across all 6 operational domains (campaign peak, video GPU/provider quota,
 * object storage, database, queue, and partner bulk orders) and synthesizes a margin- & SLO-aware
 * degradation plan that NEVER disables safety moderation, participant consent, child safeguards, or AI labels.
 */
export function evaluateB45CapacityAndSafeDegradationPlan(
  input: B45CapacityModelInput,
): B45CapacityAndDegradationPlan {
  const evaluatedAtIso = requireB45UtcIso(input.evaluatedAtIso, "evaluatedAtIso");

  // Constraint 3 fail-closed guard on any requested override object!
  if (input.requestedOverrides !== undefined) {
    assertB45ClosedObjectKeys(
      input.requestedOverrides,
      ["preferAsyncBatching", "maxPreviewResolutionTier"],
      "capacityPlan.requestedOverrides",
    );
  }

  const maxRps = Math.max(1, input.campaignPeak.maxProvisionedRps);
  const effectivePeakRps = Math.max(
    input.campaignPeak.currentRps,
    input.campaignPeak.projectedCampaignPeakRps,
  );
  const campaignBps = (effectivePeakRps / maxRps) * 10_000;

  const videoBps = Math.max(
    input.videoGpuAndProviderQuota.gpuUtilizationBps,
    input.videoGpuAndProviderQuota.providerQuotaUsedBps,
    input.videoGpuAndProviderQuota.videoQueueWaitSeconds >= 120 ? 9_200 : 0,
  );

  const storageCap = Math.max(1, input.objectStorage.capacityBytes);
  const storageSpaceBps = (input.objectStorage.usedBytes / storageCap) * 10_000;
  const storageBps = Math.max(storageSpaceBps, input.objectStorage.writeIopsUtilizationBps);

  const dbBps = Math.max(
    input.database.poolUtilizationBps,
    input.database.cpuUtilizationBps,
    input.database.replicationLagMs >= 5_000 ? 9_300 : 0,
  );

  const maxQueue = Math.max(1, input.queue.maxSafeDepth);
  const queueBps = Math.max(
    (input.queue.depth / maxQueue) * 10_000,
    input.queue.consumerLagSeconds >= 180 ? 9_100 : 0,
  );

  const maxBulk = Math.max(1, input.partnerBulkOrders.maxConcurrentBulkItems);
  const bulkBps = (input.partnerBulkOrders.inflightBulkItems / maxBulk) * 10_000;

  const domainScores: readonly B45CapacityDomainScore[] = Object.freeze([
    scoreCapacityDomain(
      "campaign_peak",
      campaignBps,
      `effectivePeakRps=${effectivePeakRps}/${maxRps}`,
    ),
    scoreCapacityDomain(
      "video_gpu_provider_quota",
      videoBps,
      `gpuBps=${input.videoGpuAndProviderQuota.gpuUtilizationBps},quotaBps=${input.videoGpuAndProviderQuota.providerQuotaUsedBps}`,
    ),
    scoreCapacityDomain(
      "object_storage",
      storageBps,
      `usedBytes=${input.objectStorage.usedBytes}/${storageCap}`,
    ),
    scoreCapacityDomain(
      "database",
      dbBps,
      `poolBps=${input.database.poolUtilizationBps},cpuBps=${input.database.cpuUtilizationBps},lagMs=${input.database.replicationLagMs}`,
    ),
    scoreCapacityDomain(
      "queue",
      queueBps,
      `depth=${input.queue.depth}/${maxQueue},lagSec=${input.queue.consumerLagSeconds}`,
    ),
    scoreCapacityDomain(
      "partner_bulk_orders",
      bulkBps,
      `inflight=${input.partnerBulkOrders.inflightBulkItems}/${maxBulk},partners=${input.partnerBulkOrders.activeBurstPartnersCount}`,
    ),
  ]);

  const maxUtilizationBps = Math.max(...domainScores.map((d) => d.utilizationBps));
  const bottleneckDomains = domainScores
    .filter((d) => d.status !== "healthy")
    .map((d) => d.domain);

  const marginFloor = input.targetGrossMarginFloorBps ?? 3_000;
  const currentMargin = input.currentEstimatedGrossMarginBps ?? 5_000;
  const marginUnderPressure = currentMargin < marginFloor;

  let degradationTier: B45DegradationTier = "normal";
  if (maxUtilizationBps >= 9_500 || domainScores.filter((d) => d.status === "saturated").length >= 2) {
    degradationTier = "tier3_emergency_brownout";
  } else if (maxUtilizationBps >= 8_800 || (maxUtilizationBps >= 7_800 && marginUnderPressure)) {
    degradationTier = "tier2_protective_shedding";
  } else if (maxUtilizationBps >= 7_500 || marginUnderPressure) {
    degradationTier = "tier1_gentle_shaping";
  }

  const actions: string[] = [];
  let partnerBulkOrderAdmission: B45CapacityAndDegradationPlan["partnerBulkOrderAdmission"] =
    "accept_immediate";
  let videoPreviewMode: B45CapacityAndDegradationPlan["videoPreviewMode"] =
    "full_hd_video_enabled";

  if (degradationTier === "tier1_gentle_shaping") {
    actions.push(
      "route_free_previews_to_standard_resolution_async_queue",
      "defer_partner_bulk_orders_to_off_peak_worker_pool",
      "preserve_100pct_safety_moderation_consent_and_ai_labels",
    );
    partnerBulkOrderAdmission = "queue_off_peak_batch";
    videoPreviewMode = "standard_res_async_queue";
  } else if (degradationTier === "tier2_protective_shedding") {
    actions.push(
      "pause_instant_hd_video_previews_and_serve_verified_still_keyframes",
      "throttle_new_partner_bulk_batches_with_retry_after_contract_headers",
      "shift_secondary_compliant_model_provider_weights_for_cost_headroom",
      "preserve_100pct_safety_moderation_consent_and_ai_labels",
    );
    partnerBulkOrderAdmission = "throttle_new_bulk_batches";
    videoPreviewMode = "still_keyframes_only_queue_video";
  } else if (degradationTier === "tier3_emergency_brownout") {
    actions.push(
      "prioritize_paid_inflight_checkouts_deletions_and_crisis_dialogue_safety",
      "shed_anonymous_marketing_campaign_preview_bursts",
      "throttle_new_partner_bulk_batches_with_retry_after_contract_headers",
      "defer_non_critical_background_archival_compaction",
      "preserve_100pct_safety_moderation_consent_and_ai_labels",
    );
    partnerBulkOrderAdmission = "throttle_new_bulk_batches";
    videoPreviewMode = "still_keyframes_only_queue_video";
  }

  return Object.freeze({
    evaluatedAtIso,
    degradationTier,
    maxUtilizationBps,
    bottleneckDomains: Object.freeze(bottleneckDomains),
    domainScores,
    activeDegradationActions: Object.freeze(actions),
    partnerBulkOrderAdmission,
    videoPreviewMode,
    mandatoryTrustInvariants: Object.freeze({
      safetyModerationEnabled: true,
      participantConsentEnforced: true,
      aiSyntheticLabelsEnforced: true,
      childSafeguardsEnforced: true,
      auditTrailEnforced: true,
    }),
  });
}
