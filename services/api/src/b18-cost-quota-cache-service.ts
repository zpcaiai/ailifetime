import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MAX_STEP_UP_TTL_MS,
  assertQualityTrafficAllowed,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import { B17_RISK_CIRCUITS_COLLECTION } from "./b17-safety-provenance-service.js";
import {
  B18_MIN_CERTIFIED_QUALITY_FLOOR,
  B18_QUOTA_SCOPES,
  assertB18ClosedObjectKeys,
  assertB18NoPlaintextSensitiveMaterial,
  b18CanonicalJson,
  b18HmacSha256,
  b18Sha256,
  computeB18RoutePercentiles,
  deriveB18SafeCacheKey,
  estimateB18GenerationCost,
  evaluateB18MultiLevelQuota,
  evaluateB18ProviderPricingDrift,
  parseB18CostStepCategory,
  parseB18Currency,
  parseB18PlanTier,
  parseB18PolicyVersion,
  parseB18ResolutionTier,
  parseB18SafeCacheStage,
  reconcileB18ActualCostAndRevenue,
  requireB18IdempotencyKey,
  requireB18Identifier,
  requireB18Sha256,
  selectB18CompliantRoute,
  validateB18SafeCacheReuse,
  type B18AdmissionDecision,
  type B18CostEstimateResult,
  type B18CostRevenueReconciliationResult,
  type B18CostStepCategory,
  type B18Currency,
  type B18FreePreviewGuardInput,
  type B18LatencyCostSample,
  type B18PlanTier,
  type B18PolicyVersion,
  type B18ProviderPricingDriftResult,
  type B18ProviderPricingProfile,
  type B18ProviderPricingRates,
  type B18QuotaScopeKind,
  type B18ResolutionTier,
  type B18RouteCandidate,
  type B18RoutePercentiles,
  type B18RouteSelectionResult,
  type B18SafeCacheStage,
  type B18ScopeQuotaLimit,
  type B18ScopeQuotaUsageState,
  type B18StepUsageItem,
  type B18StoredCacheDescriptor,
} from "./b18-cost-quota-cache-engine.js";

export const B18_PRICING_PROFILES_COLLECTION = "media.b18-pricing-profiles";
export const B18_QUOTA_POLICIES_COLLECTION = "media.b18-quota-policies";
export const B18_QUOTA_COUNTERS_COLLECTION = "media.b18-quota-counters";
export const B18_FREE_PREVIEW_USAGE_COLLECTION = "media.b18-free-preview-usage";
export const B18_CACHE_SECRETS_COLLECTION = "media.b18-cache-secrets";
export const B18_RESERVATIONS_COLLECTION = "media.b18-reservations";
export const B18_STEP_USAGES_COLLECTION = "media.b18-step-usages";
export const B18_SETTLEMENTS_COLLECTION = "media.b18-settlements";
export const B18_SAFE_CACHE_COLLECTION = "media.b18-safe-cache";
export const B18_ROUTE_PROFILES_COLLECTION = "media.b18-route-profiles";
export const B18_ACTIONS_COLLECTION = "media.b18-actions";

export const ALLOWED_B18_PURPOSES = new Set([
  "age_transformation",
  "product_operation",
  "partner_contract_execution",
  "compliance_audit",
  "finance_operations",
]);

const SUBJECT_OWNER_ROLES = new Set([
  "consumer",
  "guardian",
  "household_admin",
  "studio_operator",
  "partner_employee",
  "partner_admin",
]);

export interface B18PersistedPricingProfile extends B18ProviderPricingProfile {
  readonly profileId: string;
  readonly tenantId: string;
  readonly baselinePricingVersion: string;
  readonly driftEvaluation: B18ProviderPricingDriftResult;
  readonly updatedByActorId: string;
  readonly caseTicketId: string;
  readonly reason: string;
  readonly updatedAt: string;
}

export interface B18QuotaPolicyRecord {
  readonly policyRecordId: string;
  readonly tenantId: string;
  readonly scopeKind: B18QuotaScopeKind | "free_preview_guard";
  readonly scopeId: string;
  readonly policyVersion: B18PolicyVersion;
  readonly maxConcurrent: number;
  readonly maxRequestsPerMinute: number;
  readonly dailyBudgetMinor: number;
  readonly softDegradeThresholdBps: number;
  readonly maxQueueDepth: number;
  readonly freePreviewConfig: {
    readonly maxFreePreviewDailyMinor: number;
    readonly maxFreePreviewDailyCount: number;
    readonly maxFreePreviewHourlyBurstCount: number;
    readonly maxFreePreviewNodesPerJob: number;
    readonly maxFreePreviewResolutionTier: B18ResolutionTier;
    readonly allowFreePreviewVideo: boolean;
  } | null;
  readonly updatedByActorId: string;
  readonly caseTicketId: string;
  readonly reason: string;
  readonly updatedAt: string;
}

export interface B18ScopeDebitReceipt {
  readonly counterId: string;
  readonly scopeKind: B18QuotaScopeKind;
  readonly scopeId: string;
  readonly maxConcurrent: number;
  readonly maxQueueDepth: number;
  readonly reservedMinor: number;
  readonly concurrencyDebited: number;
  readonly queuedDebited: number;
  readonly windowToken: string;
}

export interface B18ReservationRecord {
  readonly reservationId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly sourceAssetId: string;
  readonly sourceSha256: string;
  readonly participantIds: readonly string[];
  readonly containsMinor: boolean;
  readonly campaignId: string | null;
  readonly channel: string;
  readonly templateId: string;
  readonly planTier: B18PlanTier;
  readonly policyVersion: B18PolicyVersion;
  readonly status:
    | "active_reserved"
    | "queued_backpressure"
    | "cancelled_released"
    | "settled";
  readonly admissionDecision: B18AdmissionDecision;
  readonly requestedResolutionTier: B18ResolutionTier;
  readonly degradedFromResolutionTier: B18ResolutionTier | null;
  readonly queuePosition: number | null;
  readonly estimatedQueueWaitMs: number | null;
  readonly limitingScopes: readonly string[];
  readonly admissionReasons: readonly string[];
  readonly estimate: B18CostEstimateResult;
  readonly currency: B18Currency;
  readonly reservedDirectCostMinor: number;
  readonly actualConsumedMinor: number;
  readonly releasedMinorOnCancelOrSettle: number;
  readonly stepRecordIds: readonly string[];
  readonly debitedScopes: readonly B18ScopeDebitReceipt[];
  readonly freePreviewUserCounterId: string | null;
  readonly freePreviewDeviceCounterId: string | null;
  readonly settlementId: string | null;
  readonly cancellationReason: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B18StepUsageRecord extends B18StepUsageItem {
  readonly stepRecordId: string;
  readonly reservationId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly provider: string;
  readonly modelVersion: string;
  readonly recordedByActorId: string;
  readonly recordedAt: string;
}

export interface B18SettlementRecord {
  readonly settlementId: string;
  readonly reservationId: string;
  readonly orderId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly policyVersion: B18PolicyVersion;
  readonly reconciliation: B18CostRevenueReconciliationResult;
  readonly refundAdjustments: readonly {
    readonly refundEventId: string;
    readonly addedRefundMinor: number;
    readonly reason: string;
    readonly recordedByActorId: string;
    readonly recordedAt: string;
  }[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B18SafeCacheRecord extends B18StoredCacheDescriptor {
  readonly tenantId: string;
  readonly sourceAssetId: string;
  readonly containsMinor: boolean;
  readonly provider: string;
  readonly modelVersion: string;
  readonly templateId: string;
  readonly channel: string;
  readonly policyVersion: B18PolicyVersion;
  readonly objectKey: string;
  readonly byteLength: number;
  readonly savedComputeMinor: number;
  readonly hitCount: number;
  readonly createdAt: string;
  readonly lastHitAt: string | null;
}

export interface B18PersistedRouteProfile {
  readonly routeId: string;
  readonly tenantId: string;
  readonly provider: string;
  readonly modelVersion: string;
  readonly region: string;
  readonly resolutionTier: B18ResolutionTier;
  readonly currency: B18Currency;
  readonly baselineUnitCostMinor: number;
  readonly certifiedQualityScore: number;
  readonly supportsMinorSafeMode: boolean;
  readonly enabled: boolean;
  readonly samples: readonly B18LatencyCostSample[];
  readonly updatedAt: string;
}

function b18SystemActor(
  tenantId: string,
  requestId: string,
  purpose: ActorContext["purpose"] = "age_transformation",
): ActorContext {
  return {
    actorId: "b18-cost-quota-cache-authority",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*"],
    purpose,
    requestId,
    stepUp: true,
  };
}

function assertAllowedB18Purpose(actor: ActorContext): void {
  if (!actor || typeof actor.purpose !== "string" || !ALLOWED_B18_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `B18 cost/quota/cache operations require an authorized purpose (${[...ALLOWED_B18_PURPOSES].join(", ")})`,
    );
  }
}

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function requireSafeText(value: unknown, label: string, minLen: number, maxLen: number): string {
  if (typeof value !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = value.trim();
  if (trimmed.length < minLen || trimmed.length > maxLen || /[\u0000-\u001f\u007f]/u.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be ${minLen}..${maxLen} printable chars`);
  }
  return trimmed;
}

function requireSafeInt(value: unknown, label: string, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

/**
 * B18-P0-04: Enforce fresh human step-up independently across stepUpExpiresAt and stepUpIssuedAt;
 * service_account principals can NEVER satisfy human step-up governance!
 */
function assertFreshHumanStepUp(actor: ActorContext, now: Date, actionLabel: string): void {
  if (actor.identityKind === "service_account" || actor.roles.includes("service_account")) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${actionLabel} requires a human operator with fresh step-up authentication; service_account is forbidden`,
    );
  }
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} requires fresh step-up authentication`);
  }
  const nowMs = now.getTime();
  if (actor.stepUpExpiresAt !== undefined) {
    const expiresMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expiresMs) || nowMs > expiresMs || expiresMs - nowMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} step-up authentication has expired or exceeds max TTL`);
    }
  }
  if (actor.stepUpIssuedAt !== undefined) {
    const issuedMs = Date.parse(actor.stepUpIssuedAt);
    if (!Number.isFinite(issuedMs) || nowMs < issuedMs || nowMs - issuedMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} step-up issued timestamp is expired or invalid`);
    }
  }
  if (actor.stepUpIssuedAt !== undefined && actor.stepUpExpiresAt !== undefined) {
    const issuedMs = Date.parse(actor.stepUpIssuedAt);
    const expiresMs = Date.parse(actor.stepUpExpiresAt);
    if (expiresMs < issuedMs || expiresMs - issuedMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} step-up window exceeds maximum allowed TTL`);
    }
  }
}

/**
 * B18-P0-03 & B18-P0-04: Human cost/quota/routing governance requires platform_admin or canonical finance_operator + fresh step-up.
 */
function assertHumanCostAdminGovernance(actor: ActorContext, now: Date, actionLabel: string): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", `Anonymous guests cannot perform ${actionLabel}`);
  }
  const allowed = actor.roles.some((r) => r === "platform_admin" || r === "finance_operator");
  if (!allowed) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${actionLabel} requires platform_admin or finance_operator authority`,
    );
  }
  assertFreshHumanStepUp(actor, now, actionLabel);
}

/**
 * B18-P0-02 & B18-P0-03: Pipeline execution & financial settlement/refund/cache-write operations are strictly
 * restricted to trusted service_account workers or human step-up platform_admin / finance_operator — NEVER end-user consumers!
 */
function assertPipelineWorkerOrCostAdmin(actor: ActorContext, now: Date, actionLabel: string): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", `Anonymous guests cannot perform ${actionLabel}`);
  }
  if (actor.roles.includes("service_account")) {
    return;
  }
  if (actor.roles.some((r) => r === "platform_admin" || r === "finance_operator")) {
    assertFreshHumanStepUp(actor, now, actionLabel);
    return;
  }
  throw new DomainError(
    "AUTH_FORBIDDEN",
    `${actionLabel} requires trusted service_account worker or step-up platform_admin/finance_operator authority`,
  );
}

/**
 * B18-P0-03 & B18-P1-02: Resolve the exact expected subject owner BEFORE inspecting any asset/consent/deletion state.
 * - Non-subject callers (service_account, platform_admin, finance_operator) MUST pass explicit subjectOwnerActorId.
 * - Subject callers (consumer, guardian, household_admin, studio_operator, partner_employee, partner_admin) may ONLY act on actor.actorId.
 */
function resolveRequiredSubjectOwner(
  actor: ActorContext,
  rawSubjectOwnerActorId: unknown,
  now: Date,
  actionLabel: string,
): string {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", `Anonymous guests cannot perform ${actionLabel}`);
  }
  const explicitSubject =
    rawSubjectOwnerActorId === undefined || rawSubjectOwnerActorId === null
      ? undefined
      : requireB18Identifier(rawSubjectOwnerActorId, "subjectOwnerActorId");

  const isServiceWorker = actor.roles.includes("service_account");
  const isCostAdmin =
    !isServiceWorker && actor.roles.some((r) => r === "platform_admin" || r === "finance_operator");
  const hasSubjectRole = actor.roles.some((r) => SUBJECT_OWNER_ROLES.has(r));

  if (isServiceWorker) {
    if (explicitSubject === undefined) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `subjectOwnerActorId is required when service_account invokes ${actionLabel}`,
      );
    }
    return explicitSubject;
  }

  if (isCostAdmin && (!hasSubjectRole || (explicitSubject !== undefined && explicitSubject !== actor.actorId))) {
    assertFreshHumanStepUp(actor, now, actionLabel);
    if (explicitSubject === undefined) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `subjectOwnerActorId is required when admin/finance operator invokes ${actionLabel}`,
      );
    }
    return explicitSubject;
  }

  if (!hasSubjectRole) {
    throw new DomainError("AUTH_FORBIDDEN", `Caller role is not authorized for ${actionLabel}`);
  }

  if (explicitSubject !== undefined && explicitSubject !== actor.actorId) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "SOURCE_ASSET_ACCESS_DENIED: caller is not authorized for sourceAssetId",
    );
  }
  return actor.actorId;
}

function assertReservationCancelAuthority(
  actor: ActorContext,
  ownerActorId: string,
  now: Date,
  actionLabel: string,
): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", `Anonymous guests cannot perform ${actionLabel}`);
  }
  if (actor.actorId === ownerActorId && actor.roles.some((r) => SUBJECT_OWNER_ROLES.has(r))) {
    return;
  }
  if (actor.roles.includes("service_account")) {
    return;
  }
  if (actor.roles.some((r) => r === "platform_admin" || r === "finance_operator")) {
    assertFreshHumanStepUp(actor, now, actionLabel);
    return;
  }
  throw new DomainError("AUTH_FORBIDDEN", `Caller is not authorized for ${actionLabel}`);
}

function assertReservationReader(actor: ActorContext, ownerActorId: string): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot read B18 cost/reservation records");
  }
  if (actor.actorId === ownerActorId && actor.roles.some((r) => SUBJECT_OWNER_ROLES.has(r))) {
    return;
  }
  if (
    actor.roles.some((r) =>
      ["platform_admin", "finance_operator", "auditor", "privacy_officer", "service_account"].includes(r),
    )
  ) {
    return;
  }
  throw new DomainError("AUTH_FORBIDDEN", "Caller is not authorized to read another user's B18 record");
}

/**
 * B18-P2-01: Restrict raw internal vendor pricing profiles & governance ticket metadata to authorized operators/workers.
 */
function assertPricingProfileReader(actor: ActorContext): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot read B18 pricing profiles");
  }
  const allowed = actor.roles.some((r) =>
    ["platform_admin", "finance_operator", "auditor", "service_account"].includes(r),
  );
  if (!allowed) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Reading raw B18 vendor pricing profiles requires platform_admin, finance_operator, auditor, or service_account",
    );
  }
}

/**
 * B18-P0-01: Fail closed whenever a B17 risk circuit exists and its status is anything other than "closed"
 * (covering B17's authoritative "open_tripped" state as well as any future non-closed state).
 */
function isB17CircuitTripped(env: RecordEnvelope<JsonObject> | undefined): boolean {
  return env !== undefined && env.data.status !== "closed";
}

async function tryGetRecord(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope<JsonObject> | undefined> {
  try {
    return await runtime.getRecord<JsonObject>(actor, collection, id);
  } catch (error) {
    if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") {
      return undefined;
    }
    throw error;
  }
}

function utcDayKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function utcHourKey(date: Date): string {
  return date.toISOString().slice(0, 13);
}

const DEFAULT_FREE_PREVIEW_CONFIG: NonNullable<B18QuotaPolicyRecord["freePreviewConfig"]> = Object.freeze({
  maxFreePreviewDailyMinor: 600,
  maxFreePreviewDailyCount: 3,
  maxFreePreviewHourlyBurstCount: 2,
  maxFreePreviewNodesPerJob: 3,
  maxFreePreviewResolutionTier: "preview_512",
  allowFreePreviewVideo: false,
});

function defaultQuotaLimitForScope(scopeKind: B18QuotaScopeKind, scopeId: string): B18ScopeQuotaLimit {
  switch (scopeKind) {
    case "tenant":
      return {
        scopeKind,
        scopeId,
        maxConcurrent: 64,
        maxRequestsPerMinute: 600,
        dailyBudgetMinor: 50_000_000,
        softDegradeThresholdBps: 8_500,
        maxQueueDepth: 128,
      };
    case "user":
      return {
        scopeKind,
        scopeId,
        maxConcurrent: 4,
        maxRequestsPerMinute: 30,
        dailyBudgetMinor: 500_000,
        softDegradeThresholdBps: 8_000,
        maxQueueDepth: 8,
      };
    case "campaign":
      return {
        scopeKind,
        scopeId,
        maxConcurrent: 24,
        maxRequestsPerMinute: 240,
        dailyBudgetMinor: 10_000_000,
        softDegradeThresholdBps: 8_500,
        maxQueueDepth: 64,
      };
    case "provider":
      return {
        scopeKind,
        scopeId,
        maxConcurrent: 48,
        maxRequestsPerMinute: 480,
        dailyBudgetMinor: 40_000_000,
        softDegradeThresholdBps: 8_500,
        maxQueueDepth: 96,
      };
    case "model":
      return {
        scopeKind,
        scopeId,
        maxConcurrent: 32,
        maxRequestsPerMinute: 320,
        dailyBudgetMinor: 25_000_000,
        softDegradeThresholdBps: 8_500,
        maxQueueDepth: 64,
      };
  }
}

interface WindowEntry {
  readonly ts: number;
  readonly token: string;
}

function readWindowEntries(cur: Record<string, unknown> | null, nowMs: number): WindowEntry[] {
  if (Array.isArray(cur?.recentMinuteEntries)) {
    return (cur!.recentMinuteEntries as WindowEntry[]).filter(
      (e) =>
        e !== null &&
        typeof e === "object" &&
        typeof e.ts === "number" &&
        typeof e.token === "string" &&
        nowMs - e.ts < 60_000,
    );
  }
  if (Array.isArray(cur?.recentMinuteRequestTimestampsMs)) {
    return (cur!.recentMinuteRequestTimestampsMs as number[])
      .filter((ts) => typeof ts === "number" && nowMs - ts < 60_000)
      .map((ts, idx) => ({ ts, token: `legacy-${ts}-${idx}` }));
  }
  return [];
}

export class B18CostQuotaCacheService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly clock: () => Date;

  constructor(runtime: LifeTimeMachineRuntimePort, clock: () => Date = () => new Date()) {
    this.runtime = runtime;
    this.clock = clock;
  }

  /**
   * B18-P0-06 & B18-P2-02: Race-free claimNonce + failed_rolled_back updateRecord idempotency state machine.
   * Never calls deleteRecord on B18_ACTIONS_COLLECTION (avoiding soft-delete tombstones) and never freezes
   * retryable transient errors (such as 429 QUOTA_EXCEEDED) into permanent rejections.
   */
  private async runIdempotentAction<T>(
    sys: ActorContext,
    actorId: string,
    operation: string,
    idempotencyKeyValue: string,
    requestPayload: unknown,
    compute: () => Promise<T>,
    onReplayVerify?: (cachedResult: T) => Promise<void>,
  ): Promise<T> {
    const idempotencyKey = requireB18IdempotencyKey(idempotencyKeyValue);
    const actionId = `b18act_${b18Sha256(`${sys.tenantId}:${actorId}:${idempotencyKey}`).slice(0, 40)}`;
    const payloadSha256 = b18Sha256(b18CanonicalJson({ operation, payload: requestPayload }));

    const assertPayloadMatches = (env: RecordEnvelope<JsonObject>): void => {
      if (env.data.payloadSha256 !== payloadSha256 || env.data.operation !== operation) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          `Idempotency-Key '${idempotencyKey}' was already used with a different B18 operation or payload`,
        );
      }
    };

    const waitForInFlight = async (): Promise<RecordEnvelope<JsonObject>> => {
      for (let poll = 0; poll < 16; poll += 1) {
        await delay(Math.min(120, 10 * (poll + 1)));
        const polled = await tryGetRecord(this.runtime, sys, B18_ACTIONS_COLLECTION, actionId);
        if (polled !== undefined && polled.data.status !== "in_progress") {
          return polled;
        }
      }
      throw new DomainError("IDEMPOTENCY_CONFLICT", `Operation '${operation}' is currently in progress`);
    };

    let claimEnv: RecordEnvelope<JsonObject> | null = null;
    for (let claimAttempt = 0; claimAttempt < 6; claimAttempt += 1) {
      let existing = await tryGetRecord(this.runtime, sys, B18_ACTIONS_COLLECTION, actionId);
      if (existing !== undefined) {
        assertPayloadMatches(existing);
        if (existing.data.status === "in_progress") {
          existing = await waitForInFlight();
          assertPayloadMatches(existing);
        }
        if (existing.data.status === "completed") {
          const result = existing.data.result as unknown as T;
          if (onReplayVerify !== undefined) {
            await onReplayVerify(result);
          }
          return result;
        }
        // existing.data.status === "failed_rolled_back": atomically reclaim via expectedVersion + fresh claimNonce!
        const claimNonce = randomUUID();
        try {
          const updated = await this.runtime.updateRecord<JsonObject>(sys, {
            collection: B18_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            ownerActorId: null,
            participantIds: [],
            data: {
              actionId,
              operation,
              actorId,
              payloadSha256,
              claimNonce,
              status: "in_progress",
              claimedAt: this.clock().toISOString(),
            },
            idempotencyKey: `b18-reclaim:${actionId}:${claimNonce}`,
          });
          if (!updated.replayed && updated.value.data.claimNonce === claimNonce) {
            claimEnv = updated.value;
            break;
          }
        } catch (error) {
          if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
            continue;
          }
          throw error;
        }
        continue;
      }

      const claimNonce = randomUUID();
      try {
        const created = await this.runtime.createRecord<JsonObject>(sys, {
          collection: B18_ACTIONS_COLLECTION,
          id: actionId,
          processingPurpose: "age_transformation",
          ownerActorId: null,
          participantIds: [],
          data: {
            actionId,
            operation,
            actorId,
            payloadSha256,
            claimNonce,
            status: "in_progress",
            claimedAt: this.clock().toISOString(),
          },
          idempotencyKey: `b18-claim:${actionId}:${claimNonce}`,
        });
        if (!created.replayed && created.value.data.claimNonce === claimNonce) {
          claimEnv = created.value;
          break;
        }
      } catch (error) {
        if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
          continue;
        }
        throw error;
      }
    }

    if (claimEnv === null) {
      throw new DomainError("IDEMPOTENCY_CONFLICT", `Unable to acquire idempotency claim for '${idempotencyKey}'`);
    }

    try {
      const result = await compute();
      await this.runtime.updateRecord(sys, {
        collection: B18_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimEnv.version,
        ownerActorId: null,
        participantIds: [],
        data: {
          actionId,
          operation,
          actorId,
          payloadSha256,
          claimNonce: claimEnv.data.claimNonce ?? null,
          status: "completed",
          result: result as unknown as JsonObject,
          completedAt: this.clock().toISOString(),
        },
        idempotencyKey: `b18-complete:${actionId}:v${claimEnv.version}`,
      });
      return result;
    } catch (error) {
      try {
        await this.runtime.updateRecord(sys, {
          collection: B18_ACTIONS_COLLECTION,
          id: actionId,
          expectedVersion: claimEnv.version,
          ownerActorId: null,
          participantIds: [],
          data: {
            actionId,
            operation,
            actorId,
            payloadSha256,
            claimNonce: claimEnv.data.claimNonce ?? null,
            status: "failed_rolled_back",
            failedAt: this.clock().toISOString(),
          },
          idempotencyKey: `b18-fail-rb:${actionId}:v${claimEnv.version}`,
        });
      } catch {
        // Ignore cleanup races
      }
      throw error;
    }
  }

  private async ensureTenantCacheSecret(sys: ActorContext): Promise<string> {
    const secretId = `tenant-pepper:${sys.tenantId}`;
    const existing = await tryGetRecord(this.runtime, sys, B18_CACHE_SECRETS_COLLECTION, secretId);
    if (existing !== undefined && typeof existing.data.pepperHex === "string") {
      return existing.data.pepperHex;
    }
    const generated = randomBytes(32).toString("hex");
    try {
      await this.runtime.createRecord(sys, {
        collection: B18_CACHE_SECRETS_COLLECTION,
        id: secretId,
        processingPurpose: "age_transformation",
        ownerActorId: null,
        participantIds: [],
        data: {
          secretId,
          pepperHex: generated,
          createdAt: this.clock().toISOString(),
        },
        idempotencyKey: `b18-pepper:${sys.tenantId}`,
      });
      return generated;
    } catch (error) {
      if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
        const after = await tryGetRecord(this.runtime, sys, B18_CACHE_SECRETS_COLLECTION, secretId);
        if (after !== undefined && typeof after.data.pepperHex === "string") {
          return after.data.pepperHex;
        }
      }
      throw error;
    }
  }

  private async assertB17CircuitsClosed(
    sys: ActorContext,
    scopes: readonly { readonly scopeKind: "model" | "template" | "channel"; readonly scopeId: string }[],
  ): Promise<void> {
    for (const s of scopes) {
      const circuitEnv = await tryGetRecord(
        this.runtime,
        sys,
        B17_RISK_CIRCUITS_COLLECTION,
        `${s.scopeKind}:${s.scopeId}`,
      );
      if (isB17CircuitTripped(circuitEnv)) {
        throw new DomainError(
          "DEPENDENCY_UNAVAILABLE",
          `B17_RISK_CIRCUIT_OPEN: '${s.scopeKind}:${s.scopeId}' is circuit-broken by B17 content safety (status=${String(circuitEnv?.data.status)})`,
          { httpStatus: 503, retryable: true },
        );
      }
    }
  }

  /**
   * B18-P1-02 & B18-P1-03:
   * 1. Enforces intake existence + exact expectedOwnerActorId match FIRST before touching deletion-receipts,
   *    participantIds, or B04 consent (eliminating cross-user deletion/consent metadata oracles).
   * 2. Binds consent policyVersion, grantorCapacity, and containsMinor into activeConsentSignatures.
   */
  private async verifyLiveIntakeAndConsents(input: {
    readonly sys: ActorContext;
    readonly sourceAssetId: string;
    readonly participantIds: readonly string[];
    readonly expectedOwnerActorId: string;
    readonly checkQualityGate?: {
      readonly templateId: string;
      readonly provider: string;
      readonly modelVersion: string;
    };
  }): Promise<{
    readonly ownerActorId: string;
    readonly containsMinor: boolean;
    readonly sourceSha256: string;
    readonly activeConsentSignatures: readonly string[];
  }> {
    const intake = await tryGetRecord(this.runtime, input.sys, "media.intake-results", input.sourceAssetId);
    if (intake === undefined || intake.ownerActorId === null || intake.ownerActorId !== input.expectedOwnerActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "SOURCE_ASSET_ACCESS_DENIED: caller is not authorized for sourceAssetId",
      );
    }
    if (
      intake.data.executionState !== "persisted" ||
      intake.data.malwareState !== "clean" ||
      intake.data.magicVerified !== true
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `sourceAssetId '${input.sourceAssetId}' must reference a clean, persisted B07 intake record`,
      );
    }

    const prodSys = b18SystemActor(input.sys.tenantId, input.sys.requestId, "product_operation");
    const deleted = await tryGetRecord(this.runtime, prodSys, "media.deletion-receipts", input.sourceAssetId);
    if (deleted !== undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `SOURCE_ASSET_DELETED: sourceAssetId '${input.sourceAssetId}' has been deleted under B05`,
      );
    }

    const intakeParticipants = Array.isArray(intake.data.participantIds)
      ? (intake.data.participantIds as string[])
      : [...intake.participantIds];
    const sortedIntake = [...intakeParticipants].sort();
    const sortedExpected = [...input.participantIds].sort();
    if (
      sortedIntake.length === 0 ||
      sortedIntake.length !== sortedExpected.length ||
      sortedIntake.some((id, idx) => id !== sortedExpected[idx])
    ) {
      throw new DomainError(
        "TENANT_SCOPE_MISMATCH",
        "participantIds must match the authorized B07 photo intake participants",
      );
    }

    const consents = await this.runtime.requireConsent(input.sys, {
      participantIds: input.participantIds,
      purpose: "age_transformation",
      scope: { resource: `media.asset:${input.sourceAssetId}`, action: "transform" },
      at: this.clock().toISOString(),
    });

    if (input.checkQualityGate !== undefined) {
      await assertQualityTrafficAllowed(this.runtime, input.sys, {
        templateId: input.checkQualityGate.templateId,
        participantIds: [...input.participantIds],
        provider: input.checkQualityGate.provider,
        modelVersion: input.checkQualityGate.modelVersion,
      });
    }

    const containsMinor =
      intake.containsMinor === true ||
      intake.data.containsMinor === true ||
      consents.some(
        (c) =>
          (c as unknown as Record<string, unknown>).isMinor === true || c.grantorCapacity === "guardian",
      );

    const sourceSha256 =
      typeof intake.data.canonicalSha256 === "string" && /^[a-f0-9]{64}$/u.test(intake.data.canonicalSha256)
        ? intake.data.canonicalSha256
        : typeof intake.data.sourceSha256 === "string" && /^[a-f0-9]{64}$/u.test(intake.data.sourceSha256)
          ? intake.data.sourceSha256
          : b18Sha256(input.sourceAssetId);

    const activeConsentSignatures = consents
      .map((c) => {
        const rec = c as unknown as Record<string, unknown>;
        const cPol = typeof rec.policyVersion === "string" ? rec.policyVersion : "legacy";
        const cCap = typeof c.grantorCapacity === "string" ? c.grantorCapacity : "self";
        return `${c.id}:v${c.version}:${c.purpose}:${cPol}:${cCap}`;
      })
      .sort();

    return Object.freeze({
      ownerActorId: intake.ownerActorId,
      containsMinor,
      sourceSha256,
      activeConsentSignatures: Object.freeze(activeConsentSignatures),
    });
  }

  // =========================================================================
  // 1. Provider Pricing Catalog & Sudden Pricing-Spike Quarantine (B18-R01, Negative Case 1)
  // =========================================================================
  async upsertProviderPricingProfile(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B18PersistedPricingProfile> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    assertHumanCostAdminGovernance(actor, now, "B18 provider pricing profile update");

    const body = asPlainObject(rawBody, "pricingProfileInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "provider",
        "modelVersion",
        "pricingVersion",
        "rates",
        "maxAllowedUnitDriftBps",
        "approvedSpikeOverride",
        "caseTicketId",
        "reason",
      ],
      "pricingProfileInput",
    );

    const provider = requireB18Identifier(body.provider, "provider");
    const modelVersion = requireB18Identifier(body.modelVersion, "modelVersion");
    const pricingVersion = requireB18Identifier(body.pricingVersion, "pricingVersion");
    const rawRates = asPlainObject(body.rates, "rates");
    assertB18ClosedObjectKeys(
      rawRates,
      [
        "currency",
        "nodeRenderBaseMinor",
        "tokenPerMillionMinor",
        "videoSecondBaseMinor",
        "storagePerMbMinor",
        "egressPerMbMinor",
        "qualityGatePerNodeMinor",
        "humanReviewUnitMinor",
        "retryFactorBps",
      ],
      "rates",
    );

    const rates: B18ProviderPricingRates = {
      currency: parseB18Currency(rawRates.currency, "rates.currency"),
      nodeRenderBaseMinor: requireSafeInt(rawRates.nodeRenderBaseMinor, "rates.nodeRenderBaseMinor", 0, 10_000_000),
      tokenPerMillionMinor: requireSafeInt(rawRates.tokenPerMillionMinor, "rates.tokenPerMillionMinor", 0, 10_000_000),
      videoSecondBaseMinor: requireSafeInt(rawRates.videoSecondBaseMinor, "rates.videoSecondBaseMinor", 0, 10_000_000),
      storagePerMbMinor: requireSafeInt(rawRates.storagePerMbMinor, "rates.storagePerMbMinor", 0, 10_000_000),
      egressPerMbMinor: requireSafeInt(rawRates.egressPerMbMinor, "rates.egressPerMbMinor", 0, 10_000_000),
      qualityGatePerNodeMinor: requireSafeInt(rawRates.qualityGatePerNodeMinor, "rates.qualityGatePerNodeMinor", 0, 10_000_000),
      humanReviewUnitMinor: requireSafeInt(rawRates.humanReviewUnitMinor, "rates.humanReviewUnitMinor", 0, 10_000_000),
      retryFactorBps: requireSafeInt(rawRates.retryFactorBps, "rates.retryFactorBps", 0, 10_000),
    };
    const maxAllowedUnitDriftBps =
      body.maxAllowedUnitDriftBps === undefined
        ? 2_000
        : requireSafeInt(body.maxAllowedUnitDriftBps, "maxAllowedUnitDriftBps", 100, 100_000);
    const approvedSpikeOverride = body.approvedSpikeOverride === true;
    const caseTicketId = requireB18Identifier(body.caseTicketId, "caseTicketId");
    const reason = requireSafeText(body.reason, "reason", 6, 500);

    const profileId = `${provider}::${modelVersion}`;
    const sys = b18SystemActor(actor.tenantId, actor.requestId);

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `upsertPricing:${profileId}`,
      idempotencyKey,
      body,
      async () => {
        const existingEnv = await tryGetRecord(
          this.runtime,
          sys,
          B18_PRICING_PROFILES_COLLECTION,
          profileId,
        );
        const existing = existingEnv?.data as unknown as B18PersistedPricingProfile | undefined;

        const baselineRates =
          existing === undefined
            ? null
            : existing.spikeStatus === "spike_quarantined" &&
                (existingEnv?.data as Record<string, unknown>).lastApprovedRates !== undefined
              ? ((existingEnv!.data as Record<string, unknown>).lastApprovedRates as B18ProviderPricingRates)
              : existing.rates;

        const preDrift = evaluateB18ProviderPricingDrift({
          previousRates: baselineRates,
          nextRates: rates,
          maxAllowedUnitDriftBps,
          approvedSpikeOverride: false,
        });

        // B18-P0-04: Two-person SoD — overriding a provider pricing spike requires an existing quarantined record
        // submitted by a DISTINCT human finance/admin actor!
        if (approvedSpikeOverride && preDrift.spikeDetected) {
          if (
            existing === undefined ||
            existing.spikeStatus !== "spike_quarantined" ||
            existing.updatedByActorId === actor.actorId
          ) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "PRICING_SPIKE_SOD_VIOLATION: overriding a provider pricing spike requires prior quarantine and two-person approval by a distinct human admin/finance_operator",
            );
          }
        }

        const driftEvaluation = evaluateB18ProviderPricingDrift({
          previousRates: baselineRates,
          nextRates: rates,
          maxAllowedUnitDriftBps,
          approvedSpikeOverride,
        });

        const nowIso = now.toISOString();
        const baselinePricingVersion =
          driftEvaluation.spikeStatus === "spike_quarantined" && existing !== undefined
            ? existing.baselinePricingVersion
            : pricingVersion;

        const lastApprovedRates =
          driftEvaluation.spikeStatus === "spike_quarantined" && baselineRates !== null
            ? baselineRates
            : rates;

        const record: B18PersistedPricingProfile & { readonly lastApprovedRates: B18ProviderPricingRates } = {
          profileId,
          tenantId: actor.tenantId,
          provider,
          modelVersion,
          pricingVersion,
          baselinePricingVersion,
          rates,
          lastApprovedRates,
          maxAllowedUnitDriftBps,
          spikeStatus: driftEvaluation.spikeStatus,
          spikeReasons: driftEvaluation.breachedFields,
          driftEvaluation,
          updatedByActorId: actor.actorId,
          caseTicketId,
          reason,
          updatedAt: nowIso,
        };

        if (existingEnv === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B18_PRICING_PROFILES_COLLECTION,
            id: profileId,
            processingPurpose: "age_transformation",
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-price-create:${profileId}:${randomUUID().slice(0, 12)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B18_PRICING_PROFILES_COLLECTION,
            id: profileId,
            expectedVersion: existingEnv.version,
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-price-upd:${profileId}:v${existingEnv.version}:${randomUUID().slice(0, 12)}`,
          });
        }

        await this.runtime.appendAudit(sys, {
          action:
            driftEvaluation.spikeStatus === "spike_quarantined"
              ? "cost.b18.pricing_spike_quarantined"
              : "cost.b18.pricing_profile_updated",
          resourceType: "b18_pricing_profile",
          resourceId: profileId,
          details: {
            updatedByActorId: actor.actorId,
            pricingVersion,
            spikeStatus: driftEvaluation.spikeStatus,
            maxObservedDriftBps: driftEvaluation.maxObservedDriftBps,
            breachedFields: [...driftEvaluation.breachedFields],
            caseTicketId,
          },
        });

        return record;
      },
    );
  }

  async getProviderPricingProfile(
    actor: ActorContext,
    providerValue: unknown,
    modelVersionValue: unknown,
  ): Promise<B18PersistedPricingProfile> {
    assertAllowedB18Purpose(actor);
    assertPricingProfileReader(actor);
    const provider = requireB18Identifier(providerValue, "provider");
    const modelVersion = requireB18Identifier(modelVersionValue, "modelVersion");
    const profileId = `${provider}::${modelVersion}`;
    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B18_PRICING_PROFILES_COLLECTION, profileId);
    if (env === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `B18 pricing profile '${provider}/${modelVersion}' was not found`,
      );
    }
    return env.data as unknown as B18PersistedPricingProfile;
  }

  // =========================================================================
  // 2. Multi-Level Quota Policy Configuration (B18-R02, Constraint 1)
  // =========================================================================
  async configureQuotaPolicy(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B18QuotaPolicyRecord> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    assertHumanCostAdminGovernance(actor, now, "B18 quota policy configuration");

    const body = asPlainObject(rawBody, "quotaPolicyInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "scopeKind",
        "scopeId",
        "policyVersion",
        "maxConcurrent",
        "maxRequestsPerMinute",
        "dailyBudgetMinor",
        "softDegradeThresholdBps",
        "maxQueueDepth",
        "freePreviewConfig",
        "caseTicketId",
        "reason",
      ],
      "quotaPolicyInput",
    );

    const rawScopeKind = body.scopeKind;
    if (
      typeof rawScopeKind !== "string" ||
      (rawScopeKind !== "free_preview_guard" &&
        !(B18_QUOTA_SCOPES as readonly string[]).includes(rawScopeKind))
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `scopeKind must be one of ${[...B18_QUOTA_SCOPES, "free_preview_guard"].join(", ")}`,
      );
    }
    const scopeKind = rawScopeKind as B18QuotaScopeKind | "free_preview_guard";
    const scopeId = requireB18Identifier(body.scopeId, "scopeId");
    const policyVersion = parseB18PolicyVersion(body.policyVersion);
    const maxConcurrent = requireSafeInt(body.maxConcurrent ?? 16, "maxConcurrent", 1, 10_000);
    const maxRequestsPerMinute = requireSafeInt(
      body.maxRequestsPerMinute ?? 120,
      "maxRequestsPerMinute",
      1,
      100_000,
    );
    const dailyBudgetMinor = requireSafeInt(
      body.dailyBudgetMinor ?? 1_000_000,
      "dailyBudgetMinor",
      1,
      1_000_000_000_000,
    );
    const softDegradeThresholdBps = requireSafeInt(
      body.softDegradeThresholdBps ?? 8_000,
      "softDegradeThresholdBps",
      1_000,
      10_000,
    );
    const maxQueueDepth = requireSafeInt(body.maxQueueDepth ?? 16, "maxQueueDepth", 0, 10_000);
    const caseTicketId = requireB18Identifier(body.caseTicketId, "caseTicketId");
    const reason = requireSafeText(body.reason, "reason", 6, 500);

    let freePreviewConfig: B18QuotaPolicyRecord["freePreviewConfig"] = null;
    if (scopeKind === "free_preview_guard") {
      const fpObj = asPlainObject(body.freePreviewConfig, "freePreviewConfig");
      assertB18ClosedObjectKeys(
        fpObj,
        [
          "maxFreePreviewDailyMinor",
          "maxFreePreviewDailyCount",
          "maxFreePreviewHourlyBurstCount",
          "maxFreePreviewNodesPerJob",
          "maxFreePreviewResolutionTier",
          "allowFreePreviewVideo",
        ],
        "freePreviewConfig",
      );
      if (fpObj.allowFreePreviewVideo === true) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "Constraint 1: free_preview cannot enable unbounded video synthesis",
        );
      }
      freePreviewConfig = {
        maxFreePreviewDailyMinor: requireSafeInt(
          fpObj.maxFreePreviewDailyMinor,
          "maxFreePreviewDailyMinor",
          1,
          50_000,
        ),
        maxFreePreviewDailyCount: requireSafeInt(
          fpObj.maxFreePreviewDailyCount,
          "maxFreePreviewDailyCount",
          1,
          20,
        ),
        maxFreePreviewHourlyBurstCount: requireSafeInt(
          fpObj.maxFreePreviewHourlyBurstCount,
          "maxFreePreviewHourlyBurstCount",
          1,
          10,
        ),
        maxFreePreviewNodesPerJob: requireSafeInt(
          fpObj.maxFreePreviewNodesPerJob,
          "maxFreePreviewNodesPerJob",
          1,
          5,
        ),
        maxFreePreviewResolutionTier: parseB18ResolutionTier(
          fpObj.maxFreePreviewResolutionTier,
          "maxFreePreviewResolutionTier",
        ),
        allowFreePreviewVideo: false,
      };
    }

    const policyRecordId = `${scopeKind}::${scopeId}`;
    const sys = b18SystemActor(actor.tenantId, actor.requestId);

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `quotaPolicy:${policyRecordId}`,
      idempotencyKey,
      body,
      async () => {
        const existingEnv = await tryGetRecord(
          this.runtime,
          sys,
          B18_QUOTA_POLICIES_COLLECTION,
          policyRecordId,
        );
        const nowIso = now.toISOString();
        const record: B18QuotaPolicyRecord = {
          policyRecordId,
          tenantId: actor.tenantId,
          scopeKind,
          scopeId,
          policyVersion,
          maxConcurrent,
          maxRequestsPerMinute,
          dailyBudgetMinor,
          softDegradeThresholdBps,
          maxQueueDepth,
          freePreviewConfig,
          updatedByActorId: actor.actorId,
          caseTicketId,
          reason,
          updatedAt: nowIso,
        };

        if (existingEnv === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B18_QUOTA_POLICIES_COLLECTION,
            id: policyRecordId,
            processingPurpose: "age_transformation",
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-qpol-create:${policyRecordId}:${randomUUID().slice(0, 12)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B18_QUOTA_POLICIES_COLLECTION,
            id: policyRecordId,
            expectedVersion: existingEnv.version,
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-qpol-upd:${policyRecordId}:v${existingEnv.version}:${randomUUID().slice(0, 12)}`,
          });
        }

        await this.runtime.appendAudit(sys, {
          action: "cost.b18.quota_policy_configured",
          resourceType: "b18_quota_policy",
          resourceId: policyRecordId,
          details: {
            updatedByActorId: actor.actorId,
            scopeKind,
            scopeId,
            dailyBudgetMinor,
            maxConcurrent,
            caseTicketId,
          },
        });
        return record;
      },
    );
  }

  private async mutateCounterCas<TMeta = void>(
    sys: ActorContext,
    collection: string,
    counterId: string,
    mutate: (current: Record<string, unknown> | null) => {
      readonly next: Record<string, unknown>;
      readonly meta: TMeta;
    },
  ): Promise<{ readonly next: Record<string, unknown>; readonly meta: TMeta }> {
    for (let attempt = 0; attempt < 12; attempt += 1) {
      const existing = await tryGetRecord(this.runtime, sys, collection, counterId);
      const { next, meta } = mutate(
        existing === undefined ? null : (existing.data as Record<string, unknown>),
      );
      try {
        if (existing === undefined) {
          const created = await this.runtime.createRecord(sys, {
            collection,
            id: counterId,
            processingPurpose: "age_transformation",
            ownerActorId: null,
            participantIds: [],
            data: next as JsonObject,
            idempotencyKey: `b18-cnt-create:${counterId}:${randomUUID()}`,
          });
          if (created.replayed) {
            continue;
          }
        } else {
          const updated = await this.runtime.updateRecord(sys, {
            collection,
            id: counterId,
            expectedVersion: existing.version,
            ownerActorId: null,
            participantIds: [],
            data: next as JsonObject,
            idempotencyKey: `b18-cnt-upd:${counterId}:v${existing.version}:${randomUUID()}`,
          });
          if (updated.replayed) {
            continue;
          }
        }
        return { next, meta };
      } catch (error) {
        if (
          attempt < 11 &&
          error instanceof DomainError &&
          ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)
        ) {
          await delay(5 * (attempt + 1));
          continue;
        }
        throw error;
      }
    }
    throw new DomainError("VERSION_CONFLICT", `CAS contention persisted on counter '${counterId}'`);
  }

  // =========================================================================
  // 3. Cost Estimation, Multi-Level Quota Reservation & Idempotent Cancellation (B18-R01, B18-R02, Negative Cases 1 & 3)
  // =========================================================================
  async createCostEstimateAndReservation(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B18ReservationRecord> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    const body = asPlainObject(rawBody, "createReservationInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "reservationId",
        "subjectOwnerActorId",
        "sourceAssetId",
        "participantIds",
        "provider",
        "modelVersion",
        "templateId",
        "channel",
        "campaignId",
        "planTier",
        "policyVersion",
        "nodeCount",
        "resolutionTier",
        "videoDurationSeconds",
        "estimatedPromptTokens",
        "estimatedStorageMb",
        "estimatedEgressMb",
        "retryBudget",
        "humanReviewRequired",
        "channelRevenueShareBps",
        "quotedGrossOrderMinor",
        "expectedPricingVersion",
        "maxAcceptableDirectCostMinor",
        "allowCompliantDegradation",
        "deviceFingerprint",
      ],
      "createReservationInput",
    );

    const expectedOwnerActorId = resolveRequiredSubjectOwner(
      actor,
      body.subjectOwnerActorId,
      now,
      "B18 cost reservation",
    );
    const reservationId = requireB18Identifier(body.reservationId, "reservationId");
    const sourceAssetId = requireB18Identifier(body.sourceAssetId, "sourceAssetId");
    if (!Array.isArray(body.participantIds) || body.participantIds.length === 0 || body.participantIds.length > 16) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must be a non-empty array of <= 16 IDs");
    }
    const participantIds = [
      ...new Set(body.participantIds.map((p, i) => requireB18Identifier(p, `participantIds[${i}]`))),
    ];
    const provider = requireB18Identifier(body.provider, "provider");
    const modelVersion = requireB18Identifier(body.modelVersion, "modelVersion");
    const templateId = requireB18Identifier(body.templateId, "templateId");
    const channel = requireB18Identifier(body.channel ?? "consumer_app", "channel");
    const campaignId =
      body.campaignId === undefined || body.campaignId === null
        ? null
        : requireB18Identifier(body.campaignId, "campaignId");
    const planTier = parseB18PlanTier(body.planTier);
    const policyVersion = parseB18PolicyVersion(body.policyVersion);
    const resolutionTier = parseB18ResolutionTier(body.resolutionTier);
    const allowCompliantDegradation = body.allowCompliantDegradation !== false;
    const rawDeviceFingerprint =
      body.deviceFingerprint === undefined
        ? expectedOwnerActorId
        : requireSafeText(body.deviceFingerprint, "deviceFingerprint", 4, 256);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const liveIntake = await this.verifyLiveIntakeAndConsents({
      sys,
      sourceAssetId,
      participantIds,
      expectedOwnerActorId,
      checkQualityGate: { templateId, provider, modelVersion },
    });

    // B18-P0-01: Enforce B17 risk circuits closed (status === "closed", blocking "open_tripped"!)
    await this.assertB17CircuitsClosed(sys, [
      { scopeKind: "model", scopeId: modelVersion },
      { scopeKind: "template", scopeId: templateId },
      { scopeKind: "channel", scopeId: channel },
    ]);

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `createReservation:${reservationId}`,
      idempotencyKey,
      body,
      async () => {
        const alreadyExists = await tryGetRecord(
          this.runtime,
          sys,
          B18_RESERVATIONS_COLLECTION,
          reservationId,
        );
        if (alreadyExists !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `B18 reservation '${reservationId}' already exists`,
          );
        }

        const profileEnv = await tryGetRecord(
          this.runtime,
          sys,
          B18_PRICING_PROFILES_COLLECTION,
          `${provider}::${modelVersion}`,
        );
        if (profileEnv === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `B18 pricing profile '${provider}/${modelVersion}' is not configured`,
          );
        }
        const pricingProfile = profileEnv.data as unknown as B18PersistedPricingProfile;

        const baseEstInput = {
          pricingProfile,
          planTier,
          nodeCount: requireSafeInt(body.nodeCount, "nodeCount", 0, 200),
          resolutionTier,
          videoDurationSeconds: requireSafeInt(body.videoDurationSeconds ?? 0, "videoDurationSeconds", 0, 600),
          estimatedPromptTokens: requireSafeInt(
            body.estimatedPromptTokens ?? 4_000,
            "estimatedPromptTokens",
            0,
            10_000_000,
          ),
          estimatedStorageMb: requireSafeInt(body.estimatedStorageMb ?? 10, "estimatedStorageMb", 0, 100_000),
          estimatedEgressMb: requireSafeInt(body.estimatedEgressMb ?? 15, "estimatedEgressMb", 0, 100_000),
          retryBudget: requireSafeInt(body.retryBudget ?? 1, "retryBudget", 0, 3),
          humanReviewRequired: body.humanReviewRequired === true,
          channelRevenueShareBps: requireSafeInt(
            body.channelRevenueShareBps ?? 0,
            "channelRevenueShareBps",
            0,
            9_500,
          ),
          ...(body.quotedGrossOrderMinor === undefined
            ? {}
            : { quotedGrossOrderMinor: requireSafeInt(body.quotedGrossOrderMinor, "quotedGrossOrderMinor", 0, 1_000_000_000) }),
          ...(body.expectedPricingVersion === undefined
            ? {}
            : { expectedPricingVersion: requireB18Identifier(body.expectedPricingVersion, "expectedPricingVersion") }),
          ...(body.maxAcceptableDirectCostMinor === undefined
            ? {}
            : {
                maxAcceptableDirectCostMinor: requireSafeInt(
                  body.maxAcceptableDirectCostMinor,
                  "maxAcceptableDirectCostMinor",
                  0,
                  1_000_000_000,
                ),
              }),
        };

        const primaryEstimate = estimateB18GenerationCost(baseEstInput);
        const degradedEstimate =
          allowCompliantDegradation &&
          (resolutionTier === "ultra_4k" || resolutionTier === "hd_2048")
            ? estimateB18GenerationCost({
                ...baseEstInput,
                resolutionTier: "standard_1024",
              })
            : null;

        const scopeTargets: readonly { readonly scopeKind: B18QuotaScopeKind; readonly scopeId: string }[] = [
          { scopeKind: "tenant", scopeId: actor.tenantId },
          { scopeKind: "user", scopeId: liveIntake.ownerActorId },
          ...(campaignId === null ? [] : [{ scopeKind: "campaign" as const, scopeId: campaignId }]),
          { scopeKind: "provider", scopeId: provider },
          { scopeKind: "model", scopeId: `${provider}:${modelVersion}` },
        ];

        const limits: B18ScopeQuotaLimit[] = [];
        for (const t of scopeTargets) {
          const polEnv = await tryGetRecord(
            this.runtime,
            sys,
            B18_QUOTA_POLICIES_COLLECTION,
            `${t.scopeKind}::${t.scopeId}`,
          );
          if (polEnv !== undefined) {
            const pol = polEnv.data as unknown as B18QuotaPolicyRecord;
            limits.push({
              scopeKind: t.scopeKind,
              scopeId: t.scopeId,
              maxConcurrent: pol.maxConcurrent,
              maxRequestsPerMinute: pol.maxRequestsPerMinute,
              dailyBudgetMinor: pol.dailyBudgetMinor,
              softDegradeThresholdBps: pol.softDegradeThresholdBps,
              maxQueueDepth: pol.maxQueueDepth,
            });
          } else {
            limits.push(defaultQuotaLimitForScope(t.scopeKind, t.scopeId));
          }
        }

        const dayKey = utcDayKey(now);
        const hourKey = utcHourKey(now);
        const nowMs = now.getTime();
        const nowIso = now.toISOString();

        let freePreviewGuard: B18FreePreviewGuardInput | undefined;
        let fpUserCounterId: string | null = null;
        let fpDeviceCounterId: string | null = null;
        let fpConfig = DEFAULT_FREE_PREVIEW_CONFIG;

        if (planTier === "free_preview") {
          const fpPolEnv = await tryGetRecord(
            this.runtime,
            sys,
            B18_QUOTA_POLICIES_COLLECTION,
            `free_preview_guard::${actor.tenantId}`,
          );
          if (fpPolEnv !== undefined) {
            const fpPol = fpPolEnv.data as unknown as B18QuotaPolicyRecord;
            if (fpPol.freePreviewConfig !== null) {
              fpConfig = fpPol.freePreviewConfig;
            }
          }
          const pepper = await this.ensureTenantCacheSecret(sys);
          const deviceHmac = b18HmacSha256(pepper, `b18:fp-device:${actor.tenantId}:${rawDeviceFingerprint}`).slice(0, 32);
          fpUserCounterId = `fp-user:${liveIntake.ownerActorId}:${dayKey}`;
          fpDeviceCounterId = `fp-dev:${deviceHmac}:${hourKey}`;

          const [fpUserEnv, fpDevEnv] = await Promise.all([
            tryGetRecord(this.runtime, sys, B18_FREE_PREVIEW_USAGE_COLLECTION, fpUserCounterId),
            tryGetRecord(this.runtime, sys, B18_FREE_PREVIEW_USAGE_COLLECTION, fpDeviceCounterId),
          ]);
          freePreviewGuard = {
            ...fpConfig,
            userDailyFreePreviewMinorUsed:
              typeof fpUserEnv?.data.minorUsed === "number" ? fpUserEnv.data.minorUsed : 0,
            userDailyFreePreviewCountUsed:
              typeof fpUserEnv?.data.countUsed === "number" ? fpUserEnv.data.countUsed : 0,
            deviceHourlyFreePreviewCountUsed:
              typeof fpDevEnv?.data.countUsed === "number" ? fpDevEnv.data.countUsed : 0,
          };
        }

        const currentStates: B18ScopeQuotaUsageState[] = [];
        for (const t of scopeTargets) {
          const cntId = `${t.scopeKind}::${t.scopeId}::${dayKey}`;
          const cntEnv = await tryGetRecord(this.runtime, sys, B18_QUOTA_COUNTERS_COLLECTION, cntId);
          const entries = readWindowEntries(
            cntEnv === undefined ? null : (cntEnv.data as Record<string, unknown>),
            nowMs,
          );
          currentStates.push({
            scopeKind: t.scopeKind,
            scopeId: t.scopeId,
            activeConcurrent:
              typeof cntEnv?.data.activeConcurrent === "number" ? cntEnv.data.activeConcurrent : 0,
            queuedCount: typeof cntEnv?.data.queuedCount === "number" ? cntEnv.data.queuedCount : 0,
            recentMinuteRequestTimestampsMs: entries.map((e) => e.ts),
            consumedAndReservedDailyMinor:
              typeof cntEnv?.data.consumedAndReservedDailyMinor === "number"
                ? cntEnv.data.consumedAndReservedDailyMinor
                : 0,
          });
        }

        const preAdmission = evaluateB18MultiLevelQuota({
          nowMs,
          planTier,
          estimate: primaryEstimate,
          degradedEstimate,
          allowCompliantDegradation,
          limits,
          states: currentStates,
          ...(freePreviewGuard === undefined ? {} : { freePreviewGuard }),
        });

        if (preAdmission.decision === "rejected_hard_cap") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `QUOTA_EXCEEDED: B18 multi-level quota rejected reservation (${preAdmission.reasons.join(", ")})`,
            {
              httpStatus: 429,
              retryable: true,
              details: {
                catalogCode: "QUOTA_EXCEEDED",
                limitingScopes: [...preAdmission.limitingScopes],
                reasons: [...preAdmission.reasons],
              },
            },
          );
        }

        const effectiveEstimate = preAdmission.effectiveEstimate;
        const appliedDebits: Array<{
          counterId: string;
          scopeKind: B18QuotaScopeKind;
          scopeId: string;
          maxConcurrent: number;
          maxQueueDepth: number;
          reservedMinor: number;
          concurrencyDebited: number;
          queuedDebited: number;
          windowToken: string;
        }> = [];
        let fpDeviceDebited = false;
        let fpUserDebited = false;
        let anyScopeQueued =
          preAdmission.decision === "queued_backpressure" || preAdmission.queuePosition !== null;
        let maxObservedQueuePosition = preAdmission.queuePosition ?? 0;
        const dynamicLimitingScopes = new Set<string>(preAdmission.limitingScopes);
        const dynamicReasons = new Set<string>(preAdmission.reasons);

        try {
          if (planTier === "free_preview" && fpUserCounterId !== null && fpDeviceCounterId !== null) {
            await this.mutateCounterCas(
              sys,
              B18_FREE_PREVIEW_USAGE_COLLECTION,
              fpDeviceCounterId,
              (cur) => {
                const countUsed = typeof cur?.countUsed === "number" ? cur.countUsed : 0;
                if (countUsed >= fpConfig.maxFreePreviewHourlyBurstCount) {
                  throw new DomainError(
                    "PROCESSING_RESTRICTED",
                    "QUOTA_EXCEEDED: FREE_PREVIEW_ANTI_ABUSE_BURST_EXCEEDED",
                    { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                  );
                }
                return { next: { countUsed: countUsed + 1, updatedAt: nowIso }, meta: undefined };
              },
            );
            fpDeviceDebited = true;

            await this.mutateCounterCas(
              sys,
              B18_FREE_PREVIEW_USAGE_COLLECTION,
              fpUserCounterId,
              (cur) => {
                const minorUsed = typeof cur?.minorUsed === "number" ? cur.minorUsed : 0;
                const countUsed = typeof cur?.countUsed === "number" ? cur.countUsed : 0;
                if (
                  countUsed >= fpConfig.maxFreePreviewDailyCount ||
                  minorUsed + effectiveEstimate.totalReservedDirectCostMinor >
                    fpConfig.maxFreePreviewDailyMinor
                ) {
                  throw new DomainError(
                    "PROCESSING_RESTRICTED",
                    "QUOTA_EXCEEDED: FREE_PREVIEW_HARD_BUDGET_EXCEEDED",
                    { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                  );
                }
                return {
                  next: {
                    minorUsed: minorUsed + effectiveEstimate.totalReservedDirectCostMinor,
                    countUsed: countUsed + 1,
                    updatedAt: nowIso,
                  },
                  meta: undefined,
                };
              },
            );
            fpUserDebited = true;
          }

          // B18-P0-05: Atomically enforce dailyBudgetMinor, maxConcurrent, AND maxRequestsPerMinute inside CAS!
          for (const limit of limits) {
            const counterId = `${limit.scopeKind}::${limit.scopeId}::${dayKey}`;
            const windowToken = `${reservationId}:${randomUUID().slice(0, 8)}`;
            const casRes = await this.mutateCounterCas<{
              readonly concurrencyDebited: number;
              readonly queuedDebited: number;
              readonly queuePosition: number | null;
            }>(sys, B18_QUOTA_COUNTERS_COLLECTION, counterId, (cur) => {
              const curActive = typeof cur?.activeConcurrent === "number" ? cur.activeConcurrent : 0;
              const curQueued = typeof cur?.queuedCount === "number" ? cur.queuedCount : 0;
              const curMinor =
                typeof cur?.consumedAndReservedDailyMinor === "number"
                  ? cur.consumedAndReservedDailyMinor
                  : 0;
              const curEntries = readWindowEntries(cur, nowMs);

              if (curMinor + effectiveEstimate.totalReservedDirectCostMinor > limit.dailyBudgetMinor) {
                throw new DomainError(
                  "PROCESSING_RESTRICTED",
                  `QUOTA_EXCEEDED: daily budget exceeded on '${limit.scopeKind}:${limit.scopeId}'`,
                  { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                );
              }

              const mustQueueHere =
                anyScopeQueued ||
                curActive + 1 > limit.maxConcurrent ||
                curEntries.length >= limit.maxRequestsPerMinute;

              let concurrencyDebited = 1;
              let queuedDebited = 0;
              let queuePosition: number | null = null;

              if (mustQueueHere) {
                if (
                  planTier === "free_preview" ||
                  limit.maxQueueDepth <= 0 ||
                  curQueued + 1 > limit.maxQueueDepth
                ) {
                  throw new DomainError(
                    "PROCESSING_RESTRICTED",
                    `QUOTA_EXCEEDED: concurrency/rate cap and queue depth exceeded on '${limit.scopeKind}:${limit.scopeId}'`,
                    { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                  );
                }
                concurrencyDebited = 0;
                queuedDebited = 1;
                queuePosition = curQueued + 1;
              }

              const nextEntries: WindowEntry[] = [...curEntries, { ts: nowMs, token: windowToken }];
              return {
                next: {
                  scopeKind: limit.scopeKind,
                  scopeId: limit.scopeId,
                  dayKey,
                  activeConcurrent: curActive + concurrencyDebited,
                  queuedCount: curQueued + queuedDebited,
                  consumedAndReservedDailyMinor:
                    curMinor + effectiveEstimate.totalReservedDirectCostMinor,
                  recentMinuteEntries: nextEntries,
                  recentMinuteRequestTimestampsMs: nextEntries.map((e) => e.ts),
                  updatedAt: nowIso,
                },
                meta: { concurrencyDebited, queuedDebited, queuePosition },
              };
            });

            appliedDebits.push({
              counterId,
              scopeKind: limit.scopeKind,
              scopeId: limit.scopeId,
              maxConcurrent: limit.maxConcurrent,
              maxQueueDepth: limit.maxQueueDepth,
              reservedMinor: effectiveEstimate.totalReservedDirectCostMinor,
              concurrencyDebited: casRes.meta.concurrencyDebited,
              queuedDebited: casRes.meta.queuedDebited,
              windowToken,
            });

            if (casRes.meta.queuedDebited > 0) {
              anyScopeQueued = true;
              dynamicLimitingScopes.add(`${limit.scopeKind}:${limit.scopeId}`);
              dynamicReasons.add("CONCURRENCY_OR_RATE_BACKPRESSURE_QUEUED");
              if (casRes.meta.queuePosition !== null && casRes.meta.queuePosition > maxObservedQueuePosition) {
                maxObservedQueuePosition = casRes.meta.queuePosition;
              }
            }
          }

          // If a later scope queued during concurrent contention, demote any earlier scope's activeConcurrent -> queuedCount
          // so queued reservations never hold active execution slots while waiting in backpressure!
          if (anyScopeQueued) {
            for (const d of appliedDebits) {
              if (d.concurrencyDebited === 1 && d.queuedDebited === 0) {
                const demoted = await this.mutateCounterCas<number>(
                  sys,
                  B18_QUOTA_COUNTERS_COLLECTION,
                  d.counterId,
                  (cur) => {
                    const curActive = typeof cur?.activeConcurrent === "number" ? cur.activeConcurrent : 0;
                    const curQueued = typeof cur?.queuedCount === "number" ? cur.queuedCount : 0;
                    if (d.maxQueueDepth <= 0 || curQueued + 1 > d.maxQueueDepth) {
                      throw new DomainError(
                        "PROCESSING_RESTRICTED",
                        `QUOTA_EXCEEDED: queue depth exceeded on '${d.scopeKind}:${d.scopeId}'`,
                        { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                      );
                    }
                    return {
                      next: {
                        ...(cur ?? {}),
                        activeConcurrent: Math.max(0, curActive - 1),
                        queuedCount: curQueued + 1,
                        updatedAt: nowIso,
                      },
                      meta: curQueued + 1,
                    };
                  },
                );
                d.concurrencyDebited = 0;
                d.queuedDebited = 1;
                if (demoted.meta > maxObservedQueuePosition) {
                  maxObservedQueuePosition = demoted.meta;
                }
              }
            }
          }

          const finalDecision: B18AdmissionDecision =
            preAdmission.degradedFromResolutionTier !== null
              ? "degraded_safe_profile"
              : anyScopeQueued
                ? "queued_backpressure"
                : "admitted";
          const finalQueuePos = anyScopeQueued ? Math.max(1, maxObservedQueuePosition) : null;

          const reservation: B18ReservationRecord = {
            reservationId,
            tenantId: actor.tenantId,
            ownerActorId: liveIntake.ownerActorId,
            sourceAssetId,
            sourceSha256: liveIntake.sourceSha256,
            participantIds,
            containsMinor: liveIntake.containsMinor,
            campaignId,
            channel,
            templateId,
            planTier,
            policyVersion,
            status: anyScopeQueued ? "queued_backpressure" : "active_reserved",
            admissionDecision: finalDecision,
            requestedResolutionTier: resolutionTier,
            degradedFromResolutionTier: preAdmission.degradedFromResolutionTier,
            queuePosition: finalQueuePos,
            estimatedQueueWaitMs: finalQueuePos === null ? null : finalQueuePos * 1_500,
            limitingScopes: Object.freeze([...dynamicLimitingScopes]),
            admissionReasons: Object.freeze([...dynamicReasons]),
            estimate: effectiveEstimate,
            currency: effectiveEstimate.currency,
            reservedDirectCostMinor: effectiveEstimate.totalReservedDirectCostMinor,
            actualConsumedMinor: 0,
            releasedMinorOnCancelOrSettle: 0,
            stepRecordIds: [],
            debitedScopes: Object.freeze(appliedDebits.map((d) => Object.freeze({ ...d }))),
            freePreviewUserCounterId: fpUserDebited ? fpUserCounterId : null,
            freePreviewDeviceCounterId: fpDeviceDebited ? fpDeviceCounterId : null,
            settlementId: null,
            cancellationReason: null,
            createdAt: nowIso,
            updatedAt: nowIso,
          };

          await this.runtime.createRecord(sys, {
            collection: B18_RESERVATIONS_COLLECTION,
            id: reservationId,
            processingPurpose: "age_transformation",
            ownerActorId: liveIntake.ownerActorId,
            participantIds: [],
            containsMinor: liveIntake.containsMinor,
            data: reservation as unknown as JsonObject,
            idempotencyKey: `b18-res-create:${reservationId}:${randomUUID().slice(0, 12)}`,
          });

          await this.runtime.appendAudit(sys, {
            action: "cost.b18.reservation_created",
            resourceType: "b18_reservation",
            resourceId: reservationId,
            details: {
              ownerActorId: liveIntake.ownerActorId,
              planTier,
              admissionDecision: finalDecision,
              status: reservation.status,
              currency: effectiveEstimate.currency,
              reservedDirectCostMinor: effectiveEstimate.totalReservedDirectCostMinor,
              provider,
              modelVersion,
            },
          });

          return reservation;
        } catch (error) {
          for (const d of appliedDebits) {
            await this.mutateCounterCas(sys, B18_QUOTA_COUNTERS_COLLECTION, d.counterId, (cur) => {
              const filteredEntries = readWindowEntries(cur, nowMs).filter(
                (e) => e.token !== d.windowToken,
              );
              return {
                next: {
                  ...(cur ?? {}),
                  activeConcurrent: Math.max(
                    0,
                    (typeof cur?.activeConcurrent === "number" ? cur.activeConcurrent : 0) -
                      d.concurrencyDebited,
                  ),
                  queuedCount: Math.max(
                    0,
                    (typeof cur?.queuedCount === "number" ? cur.queuedCount : 0) - d.queuedDebited,
                  ),
                  consumedAndReservedDailyMinor: Math.max(
                    0,
                    (typeof cur?.consumedAndReservedDailyMinor === "number"
                      ? cur.consumedAndReservedDailyMinor
                      : 0) - d.reservedMinor,
                  ),
                  recentMinuteEntries: filteredEntries,
                  recentMinuteRequestTimestampsMs: filteredEntries.map((e) => e.ts),
                  updatedAt: nowIso,
                },
                meta: undefined,
              };
            });
          }
          if (fpUserDebited && fpUserCounterId !== null) {
            await this.mutateCounterCas(
              sys,
              B18_FREE_PREVIEW_USAGE_COLLECTION,
              fpUserCounterId,
              (cur) => ({
                next: {
                  minorUsed: Math.max(
                    0,
                    (typeof cur?.minorUsed === "number" ? cur.minorUsed : 0) -
                      effectiveEstimate.totalReservedDirectCostMinor,
                  ),
                  countUsed: Math.max(0, (typeof cur?.countUsed === "number" ? cur.countUsed : 0) - 1),
                  updatedAt: nowIso,
                },
                meta: undefined,
              }),
            );
          }
          if (fpDeviceDebited && fpDeviceCounterId !== null) {
            await this.mutateCounterCas(
              sys,
              B18_FREE_PREVIEW_USAGE_COLLECTION,
              fpDeviceCounterId,
              (cur) => ({
                next: {
                  countUsed: Math.max(0, (typeof cur?.countUsed === "number" ? cur.countUsed : 0) - 1),
                  updatedAt: nowIso,
                },
                meta: undefined,
              }),
            );
          }
          throw error;
        }
      },
      async (cached) => {
        await this.verifyLiveIntakeAndConsents({
          sys,
          sourceAssetId: cached.sourceAssetId,
          participantIds: cached.participantIds,
          expectedOwnerActorId: cached.ownerActorId,
        });
      },
    );
  }

  async getReservation(actor: ActorContext, reservationIdValue: unknown): Promise<B18ReservationRecord> {
    assertAllowedB18Purpose(actor);
    const reservationId = requireB18Identifier(reservationIdValue, "reservationId");
    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B18_RESERVATIONS_COLLECTION, reservationId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B18 reservation '${reservationId}' was not found`);
    }
    const rec = env.data as unknown as B18ReservationRecord;
    assertReservationReader(actor, rec.ownerActorId);
    return rec;
  }

  /**
   * Negative Case 3: Cancel reservation idempotently and release ONLY unconsumed reserved quota & concurrency,
   * never double-releasing across repeated or concurrent cancellations and never resurrecting settled work.
   */
  async cancelReservation(
    actor: ActorContext,
    reservationIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B18ReservationRecord> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    const reservationId = requireB18Identifier(reservationIdValue, "reservationId");
    const body = asPlainObject(rawBody, "cancelReservationInput");
    assertB18ClosedObjectKeys(body, ["reason"], "cancelReservationInput");
    const reason = requireSafeText(body.reason, "reason", 4, 500);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const preEnv = await tryGetRecord(this.runtime, sys, B18_RESERVATIONS_COLLECTION, reservationId);
    if (preEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B18 reservation '${reservationId}' was not found`);
    }
    const preRec = preEnv.data as unknown as B18ReservationRecord;
    assertReservationCancelAuthority(actor, preRec.ownerActorId, now, "B18 reservation cancellation");

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `cancelReservation:${reservationId}`,
      idempotencyKey,
      body,
      async () => {
        const latestEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B18_RESERVATIONS_COLLECTION,
          reservationId,
        );
        const latest = latestEnv.data as unknown as B18ReservationRecord;
        if (latest.status === "settled") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `ORDER_STATE_CONFLICT: reservation '${reservationId}' is already settled and cannot be cancelled`,
            { httpStatus: 409, details: { catalogCode: "ORDER_STATE_CONFLICT" } },
          );
        }
        if (latest.status === "cancelled_released") {
          return latest;
        }

        const nowIso = now.toISOString();
        const unconsumedReleaseMinor = Math.max(
          0,
          latest.reservedDirectCostMinor - latest.actualConsumedMinor,
        );

        const cancelledRecord: B18ReservationRecord = {
          ...latest,
          status: "cancelled_released",
          releasedMinorOnCancelOrSettle: unconsumedReleaseMinor,
          cancellationReason: reason,
          updatedAt: nowIso,
        };

        await this.runtime.updateRecord(sys, {
          collection: B18_RESERVATIONS_COLLECTION,
          id: reservationId,
          expectedVersion: latestEnv.version,
          ownerActorId: latest.ownerActorId,
          participantIds: [],
          containsMinor: latest.containsMinor,
          data: cancelledRecord as unknown as JsonObject,
          idempotencyKey: `b18-res-cancel:${reservationId}:v${latestEnv.version}`,
        });

        for (const d of latest.debitedScopes) {
          await this.mutateCounterCas(sys, B18_QUOTA_COUNTERS_COLLECTION, d.counterId, (cur) => ({
            next: {
              ...(cur ?? {}),
              activeConcurrent: Math.max(
                0,
                (typeof cur?.activeConcurrent === "number" ? cur.activeConcurrent : 0) - d.concurrencyDebited,
              ),
              queuedCount: Math.max(
                0,
                (typeof cur?.queuedCount === "number" ? cur.queuedCount : 0) - d.queuedDebited,
              ),
              consumedAndReservedDailyMinor: Math.max(
                0,
                (typeof cur?.consumedAndReservedDailyMinor === "number"
                  ? cur.consumedAndReservedDailyMinor
                  : 0) - unconsumedReleaseMinor,
              ),
              updatedAt: nowIso,
            },
            meta: undefined,
          }));
        }

        if (latest.freePreviewUserCounterId !== null && unconsumedReleaseMinor > 0) {
          const releaseCount = latest.actualConsumedMinor === 0 ? 1 : 0;
          await this.mutateCounterCas(
            sys,
            B18_FREE_PREVIEW_USAGE_COLLECTION,
            latest.freePreviewUserCounterId,
            (cur) => ({
              next: {
                minorUsed: Math.max(
                  0,
                  (typeof cur?.minorUsed === "number" ? cur.minorUsed : 0) - unconsumedReleaseMinor,
                ),
                countUsed: Math.max(
                  0,
                  (typeof cur?.countUsed === "number" ? cur.countUsed : 0) - releaseCount,
                ),
                updatedAt: nowIso,
              },
              meta: undefined,
            }),
          );
        }

        if (latest.freePreviewDeviceCounterId !== null && latest.actualConsumedMinor === 0) {
          await this.mutateCounterCas(
            sys,
            B18_FREE_PREVIEW_USAGE_COLLECTION,
            latest.freePreviewDeviceCounterId,
            (cur) => ({
              next: {
                countUsed: Math.max(0, (typeof cur?.countUsed === "number" ? cur.countUsed : 0) - 1),
                updatedAt: nowIso,
              },
              meta: undefined,
            }),
          );
        }

        await this.runtime.appendAudit(sys, {
          action: "cost.b18.reservation_cancelled_released",
          resourceType: "b18_reservation",
          resourceId: reservationId,
          details: {
            cancelledByActorId: actor.actorId,
            unconsumedReleaseMinor,
            actualConsumedMinor: latest.actualConsumedMinor,
            reason,
          },
        });

        return cancelledRecord;
      },
    );
  }

  /**
   * B18-P0-05: Atomically promote a queued_backpressure reservation into active_reserved by acquiring
   * an activeConcurrent < maxConcurrent slot across every debited scope (rolling back if any scope is full).
   */
  private async promoteQueuedReservationToActive(
    sys: ActorContext,
    latestEnv: RecordEnvelope<JsonObject>,
    nowIso: string,
  ): Promise<RecordEnvelope<JsonObject>> {
    const latest = latestEnv.data as unknown as B18ReservationRecord;
    if (latest.status !== "queued_backpressure") {
      return latestEnv;
    }

    const promotedScopes: B18ScopeDebitReceipt[] = [];
    const revertedOnFailure: B18ScopeDebitReceipt[] = [];
    try {
      for (const d of latest.debitedScopes) {
        if (d.queuedDebited > 0) {
          const polEnv = await tryGetRecord(
            this.runtime,
            sys,
            B18_QUOTA_POLICIES_COLLECTION,
            `${d.scopeKind}::${d.scopeId}`,
          );
          const effectiveMaxConcurrent =
            polEnv !== undefined
              ? (polEnv.data as unknown as B18QuotaPolicyRecord).maxConcurrent
              : d.maxConcurrent;

          await this.mutateCounterCas(sys, B18_QUOTA_COUNTERS_COLLECTION, d.counterId, (cur) => {
            const curActive = typeof cur?.activeConcurrent === "number" ? cur.activeConcurrent : 0;
            const curQueued = typeof cur?.queuedCount === "number" ? cur.queuedCount : 0;
            if (curActive + 1 > effectiveMaxConcurrent) {
              throw new DomainError(
                "PROCESSING_RESTRICTED",
                `QUOTA_EXCEEDED: QUEUED_RESERVATION_AWAITING_CONCURRENCY_SLOT on '${d.scopeKind}:${d.scopeId}'`,
                { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
              );
            }
            return {
              next: {
                ...(cur ?? {}),
                activeConcurrent: curActive + 1,
                queuedCount: Math.max(0, curQueued - d.queuedDebited),
                updatedAt: nowIso,
              },
              meta: undefined,
            };
          });
          revertedOnFailure.push(d);
          promotedScopes.push({
            ...d,
            maxConcurrent: effectiveMaxConcurrent,
            concurrencyDebited: 1,
            queuedDebited: 0,
          });
        } else {
          promotedScopes.push(d);
        }
      }

      const promotedRes: B18ReservationRecord = {
        ...latest,
        status: "active_reserved",
        queuePosition: null,
        estimatedQueueWaitMs: null,
        debitedScopes: Object.freeze(promotedScopes),
        updatedAt: nowIso,
      };

      const updated = await this.runtime.updateRecord<JsonObject>(sys, {
        collection: B18_RESERVATIONS_COLLECTION,
        id: latest.reservationId,
        expectedVersion: latestEnv.version,
        ownerActorId: latest.ownerActorId,
        participantIds: [],
        containsMinor: latest.containsMinor,
        data: promotedRes as unknown as JsonObject,
        idempotencyKey: `b18-res-promote:${latest.reservationId}:v${latestEnv.version}`,
      });
      return updated.value;
    } catch (error) {
      for (const d of revertedOnFailure) {
        await this.mutateCounterCas(sys, B18_QUOTA_COUNTERS_COLLECTION, d.counterId, (cur) => ({
          next: {
            ...(cur ?? {}),
            activeConcurrent: Math.max(
              0,
              (typeof cur?.activeConcurrent === "number" ? cur.activeConcurrent : 0) - 1,
            ),
            queuedCount: (typeof cur?.queuedCount === "number" ? cur.queuedCount : 0) + d.queuedDebited,
            updatedAt: nowIso,
          },
          meta: undefined,
        }));
      }
      throw error;
    }
  }

  // =========================================================================
  // 4. Step-Level Actual Usage Cost Ledger & Order/Refund Reconciliation (B18-R04, Constraint 2)
  // =========================================================================
  async recordStepUsageCost(
    actor: ActorContext,
    reservationIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{
    readonly stepUsage: B18StepUsageRecord;
    readonly reservation: B18ReservationRecord;
  }> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    // B18-P0-02: End-user consumers can NEVER forge step-usage costs!
    assertPipelineWorkerOrCostAdmin(actor, now, "B18 step usage recording");

    const reservationId = requireB18Identifier(reservationIdValue, "reservationId");
    const body = asPlainObject(rawBody, "recordStepUsageInput");
    assertB18ClosedObjectKeys(
      body,
      ["stepId", "category", "currency", "quantity", "unitCostMinor", "actualCostMinor"],
      "recordStepUsageInput",
    );

    const stepId = requireB18Identifier(body.stepId, "stepId");
    const category: B18CostStepCategory = parseB18CostStepCategory(body.category, "category");
    const currency = parseB18Currency(body.currency, "currency");
    const quantity = requireSafeInt(body.quantity, "quantity", 0, 1_000_000_000);
    const unitCostMinor = requireSafeInt(body.unitCostMinor, "unitCostMinor", 0, 1_000_000_000);
    const actualCostMinor = requireSafeInt(body.actualCostMinor, "actualCostMinor", 0, 1_000_000_000);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const preEnv = await tryGetRecord(this.runtime, sys, B18_RESERVATIONS_COLLECTION, reservationId);
    if (preEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B18 reservation '${reservationId}' was not found`);
    }

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `stepUsage:${reservationId}:${stepId}`,
      idempotencyKey,
      body,
      async () => {
        const stepRecordId = `${reservationId}::${stepId}`;
        const existingStep = await tryGetRecord(this.runtime, sys, B18_STEP_USAGES_COLLECTION, stepRecordId);
        if (existingStep !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Step usage '${stepId}' is already recorded on reservation '${reservationId}'`,
          );
        }

        let updatedReservation: B18ReservationRecord | null = null;
        let createdStep: B18StepUsageRecord | null = null;

        for (let attempt = 0; attempt < 8; attempt += 1) {
          let latestEnv = await this.runtime.getRecord<JsonObject>(
            sys,
            B18_RESERVATIONS_COLLECTION,
            reservationId,
          );
          let latest = latestEnv.data as unknown as B18ReservationRecord;
          if (latest.status === "cancelled_released") {
            throw new DomainError(
              "VERSION_CONFLICT",
              `JOB_CANCELLED: cannot record step costs on cancelled reservation '${reservationId}'`,
              { httpStatus: 409, details: { catalogCode: "JOB_CANCELLED" } },
            );
          }
          if (latest.status === "settled") {
            throw new DomainError(
              "VERSION_CONFLICT",
              `ORDER_STATE_CONFLICT: cannot record step costs on settled reservation '${reservationId}'`,
              { httpStatus: 409, details: { catalogCode: "ORDER_STATE_CONFLICT" } },
            );
          }
          if (currency !== latest.currency) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `CURRENCY_UNIT_MISMATCH: step currency '${currency}' must match reservation currency '${latest.currency}'`,
            );
          }
          // B18-P0-05 & Constraint 1: Free preview reservations have a hard non-overrunable budget ceiling!
          if (
            latest.planTier === "free_preview" &&
            latest.actualConsumedMinor + actualCostMinor > latest.reservedDirectCostMinor
          ) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `QUOTA_EXCEEDED: FREE_PREVIEW_HARD_BUDGET_OVERRUN_FORBIDDEN (${latest.actualConsumedMinor + actualCostMinor} > ${latest.reservedDirectCostMinor})`,
              { httpStatus: 429, retryable: false, details: { catalogCode: "QUOTA_EXCEEDED" } },
            );
          }

          const nowIso = now.toISOString();
          // B18-P0-05: Queued reservations MUST acquire an active concurrency slot before executing steps!
          if (latest.status === "queued_backpressure") {
            latestEnv = await this.promoteQueuedReservationToActive(sys, latestEnv, nowIso);
            latest = latestEnv.data as unknown as B18ReservationRecord;
          }

          if (createdStep === null) {
            const stepRec: B18StepUsageRecord = {
              stepRecordId,
              reservationId,
              stepId,
              tenantId: actor.tenantId,
              ownerActorId: latest.ownerActorId,
              provider: latest.estimate.provider,
              modelVersion: latest.estimate.modelVersion,
              category,
              currency,
              quantity,
              unitCostMinor,
              actualCostMinor,
              recordedByActorId: actor.actorId,
              recordedAt: nowIso,
            };
            await this.runtime.createRecord(sys, {
              collection: B18_STEP_USAGES_COLLECTION,
              id: stepRecordId,
              processingPurpose: "age_transformation",
              ownerActorId: latest.ownerActorId,
              participantIds: [],
              data: stepRec as unknown as JsonObject,
              idempotencyKey: `b18-step-create:${stepRecordId}:${randomUUID().slice(0, 12)}`,
            });
            createdStep = stepRec;
          }

          const nextRes: B18ReservationRecord = {
            ...latest,
            actualConsumedMinor: latest.actualConsumedMinor + actualCostMinor,
            stepRecordIds: [...new Set([...latest.stepRecordIds, stepRecordId])],
            updatedAt: nowIso,
          };

          try {
            await this.runtime.updateRecord(sys, {
              collection: B18_RESERVATIONS_COLLECTION,
              id: reservationId,
              expectedVersion: latestEnv.version,
              ownerActorId: latest.ownerActorId,
              participantIds: [],
              containsMinor: latest.containsMinor,
              data: nextRes as unknown as JsonObject,
              idempotencyKey: `b18-res-step:${stepRecordId}:v${latestEnv.version}`,
            });
            updatedReservation = nextRes;
            break;
          } catch (error) {
            if (
              attempt < 7 &&
              error instanceof DomainError &&
              ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)
            ) {
              await delay(5 * (attempt + 1));
              continue;
            }
            throw error;
          }
        }

        if (createdStep === null || updatedReservation === null) {
          throw new DomainError("VERSION_CONFLICT", "Failed to attach step usage to reservation");
        }
        return Object.freeze({
          stepUsage: createdStep,
          reservation: updatedReservation,
        });
      },
    );
  }

  async settleReservationWithOrderLedger(
    actor: ActorContext,
    reservationIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B18SettlementRecord> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    // B18-P0-02: End-user consumers can NEVER self-settle reservations to reset quota!
    assertPipelineWorkerOrCostAdmin(actor, now, "B18 reservation settlement");

    const reservationId = requireB18Identifier(reservationIdValue, "reservationId");
    const body = asPlainObject(rawBody, "settleReservationInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "settlementId",
        "orderId",
        "currency",
        "grossOrderRevenueMinor",
        "refundedAmountMinor",
        "channelRevenueShareMinor",
        "taxWithheldMinor",
        "policyVersion",
      ],
      "settleReservationInput",
    );

    const settlementId = requireB18Identifier(body.settlementId, "settlementId");
    const orderId = requireB18Identifier(body.orderId, "orderId");
    const currency = parseB18Currency(body.currency, "currency");
    const grossOrderRevenueMinor = requireSafeInt(
      body.grossOrderRevenueMinor,
      "grossOrderRevenueMinor",
      0,
      1_000_000_000_000,
    );
    const refundedAmountMinor = requireSafeInt(
      body.refundedAmountMinor ?? 0,
      "refundedAmountMinor",
      0,
      1_000_000_000_000,
    );
    const channelRevenueShareMinor = requireSafeInt(
      body.channelRevenueShareMinor ?? 0,
      "channelRevenueShareMinor",
      0,
      1_000_000_000_000,
    );
    const taxWithheldMinor = requireSafeInt(
      body.taxWithheldMinor ?? 0,
      "taxWithheldMinor",
      0,
      1_000_000_000_000,
    );
    const policyVersion = parseB18PolicyVersion(body.policyVersion);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const preEnv = await tryGetRecord(this.runtime, sys, B18_RESERVATIONS_COLLECTION, reservationId);
    if (preEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B18 reservation '${reservationId}' was not found`);
    }

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `settleReservation:${reservationId}`,
      idempotencyKey,
      body,
      async () => {
        const existingSettle = await tryGetRecord(this.runtime, sys, B18_SETTLEMENTS_COLLECTION, settlementId);
        if (existingSettle !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `B18 settlement '${settlementId}' already exists`);
        }

        const latestEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B18_RESERVATIONS_COLLECTION,
          reservationId,
        );
        const latest = latestEnv.data as unknown as B18ReservationRecord;
        if (latest.status === "cancelled_released") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `JOB_CANCELLED: cancelled reservation '${reservationId}' cannot be settled`,
            { httpStatus: 409, details: { catalogCode: "JOB_CANCELLED" } },
          );
        }
        if (latest.status === "settled") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `ORDER_STATE_CONFLICT: reservation '${reservationId}' is already settled`,
            { httpStatus: 409, details: { catalogCode: "ORDER_STATE_CONFLICT" } },
          );
        }
        if (currency !== latest.currency) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Constraint 2 violation: settlement currency '${currency}' must match reservation currency '${latest.currency}'`,
          );
        }

        const stepItems: B18StepUsageItem[] = [];
        for (const stepRecordId of latest.stepRecordIds) {
          const sEnv = await this.runtime.getRecord<JsonObject>(
            sys,
            B18_STEP_USAGES_COLLECTION,
            stepRecordId,
          );
          stepItems.push(sEnv.data as unknown as B18StepUsageRecord);
        }

        const reconciliation = reconcileB18ActualCostAndRevenue({
          currency,
          estimatedReservedMinor: latest.reservedDirectCostMinor,
          stepUsages: stepItems,
          grossOrderRevenueMinor,
          refundedAmountMinor,
          channelRevenueShareMinor,
          taxWithheldMinor,
        });

        const nowIso = now.toISOString();
        const settledRes: B18ReservationRecord = {
          ...latest,
          status: "settled",
          releasedMinorOnCancelOrSettle: reconciliation.unconsumedQuotaReleaseMinor,
          settlementId,
          updatedAt: nowIso,
        };

        await this.runtime.updateRecord(sys, {
          collection: B18_RESERVATIONS_COLLECTION,
          id: reservationId,
          expectedVersion: latestEnv.version,
          ownerActorId: latest.ownerActorId,
          participantIds: [],
          containsMinor: latest.containsMinor,
          data: settledRes as unknown as JsonObject,
          idempotencyKey: `b18-res-settle:${reservationId}:v${latestEnv.version}`,
        });

        const netDeltaMinor =
          reconciliation.overrunAdditionalDebitMinor - reconciliation.unconsumedQuotaReleaseMinor;
        for (const d of latest.debitedScopes) {
          await this.mutateCounterCas(sys, B18_QUOTA_COUNTERS_COLLECTION, d.counterId, (cur) => ({
            next: {
              ...(cur ?? {}),
              activeConcurrent: Math.max(
                0,
                (typeof cur?.activeConcurrent === "number" ? cur.activeConcurrent : 0) - d.concurrencyDebited,
              ),
              queuedCount: Math.max(
                0,
                (typeof cur?.queuedCount === "number" ? cur.queuedCount : 0) - d.queuedDebited,
              ),
              consumedAndReservedDailyMinor: Math.max(
                0,
                (typeof cur?.consumedAndReservedDailyMinor === "number"
                  ? cur.consumedAndReservedDailyMinor
                  : 0) + netDeltaMinor,
              ),
              updatedAt: nowIso,
            },
            meta: undefined,
          }));
        }

        if (latest.freePreviewUserCounterId !== null && netDeltaMinor !== 0) {
          await this.mutateCounterCas(
            sys,
            B18_FREE_PREVIEW_USAGE_COLLECTION,
            latest.freePreviewUserCounterId,
            (cur) => ({
              next: {
                ...(cur ?? {}),
                minorUsed: Math.max(
                  0,
                  (typeof cur?.minorUsed === "number" ? cur.minorUsed : 0) + netDeltaMinor,
                ),
                countUsed: typeof cur?.countUsed === "number" ? cur.countUsed : 1,
                updatedAt: nowIso,
              },
              meta: undefined,
            }),
          );
        }

        const settlement: B18SettlementRecord = {
          settlementId,
          reservationId,
          orderId,
          tenantId: actor.tenantId,
          ownerActorId: latest.ownerActorId,
          policyVersion,
          reconciliation,
          refundAdjustments: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        };

        await this.runtime.createRecord(sys, {
          collection: B18_SETTLEMENTS_COLLECTION,
          id: settlementId,
          processingPurpose: "age_transformation",
          ownerActorId: latest.ownerActorId,
          participantIds: [],
          data: settlement as unknown as JsonObject,
          idempotencyKey: `b18-settle-create:${settlementId}:${randomUUID().slice(0, 12)}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "cost.b18.reservation_settled",
          resourceType: "b18_settlement",
          resourceId: settlementId,
          details: {
            reservationId,
            orderId,
            currency,
            estimatedReservedMinor: reconciliation.estimatedReservedMinor,
            actualTotalCostMinor: reconciliation.actualTotalCostMinor,
            netContributionMarginMinor: reconciliation.netContributionMarginMinor,
            lossMakingAlert: reconciliation.lossMakingAlert,
          },
        });

        return settlement;
      },
    );
  }

  async recordOrderRefundAttribution(
    actor: ActorContext,
    settlementIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B18SettlementRecord> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    // B18-P0-02: End-user consumers can NEVER forge order refund attributions!
    assertPipelineWorkerOrCostAdmin(actor, now, "B18 order refund attribution");

    const settlementId = requireB18Identifier(settlementIdValue, "settlementId");
    const body = asPlainObject(rawBody, "recordRefundAttributionInput");
    assertB18ClosedObjectKeys(
      body,
      ["refundEventId", "currency", "addedRefundMinor", "reason"],
      "recordRefundAttributionInput",
    );

    const refundEventId = requireB18Identifier(body.refundEventId, "refundEventId");
    const currency = parseB18Currency(body.currency, "currency");
    const addedRefundMinor = requireSafeInt(body.addedRefundMinor, "addedRefundMinor", 1, 1_000_000_000_000);
    const reason = requireSafeText(body.reason, "reason", 4, 500);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const preEnv = await tryGetRecord(this.runtime, sys, B18_SETTLEMENTS_COLLECTION, settlementId);
    if (preEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B18 settlement '${settlementId}' was not found`);
    }

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `refundAttribution:${settlementId}:${refundEventId}`,
      idempotencyKey,
      body,
      async () => {
        for (let attempt = 0; attempt < 6; attempt += 1) {
          const latestEnv = await this.runtime.getRecord<JsonObject>(
            sys,
            B18_SETTLEMENTS_COLLECTION,
            settlementId,
          );
          const latest = latestEnv.data as unknown as B18SettlementRecord;
          if (latest.refundAdjustments.some((r) => r.refundEventId === refundEventId)) {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Refund event '${refundEventId}' was already attributed to settlement '${settlementId}'`,
            );
          }
          if (currency !== latest.reconciliation.currency) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `Refund currency '${currency}' must match settlement currency '${latest.reconciliation.currency}'`,
            );
          }

          const resEnv = await this.runtime.getRecord<JsonObject>(
            sys,
            B18_RESERVATIONS_COLLECTION,
            latest.reservationId,
          );
          const resRec = resEnv.data as unknown as B18ReservationRecord;
          const stepItems: B18StepUsageItem[] = [];
          for (const stepRecordId of resRec.stepRecordIds) {
            const sEnv = await this.runtime.getRecord<JsonObject>(
              sys,
              B18_STEP_USAGES_COLLECTION,
              stepRecordId,
            );
            stepItems.push(sEnv.data as unknown as B18StepUsageRecord);
          }

          const nextRefundTotal = latest.reconciliation.refundedAmountMinor + addedRefundMinor;
          const nextRecon = reconcileB18ActualCostAndRevenue({
            currency,
            estimatedReservedMinor: latest.reconciliation.estimatedReservedMinor,
            stepUsages: stepItems,
            grossOrderRevenueMinor: latest.reconciliation.grossOrderRevenueMinor,
            refundedAmountMinor: nextRefundTotal,
            channelRevenueShareMinor: latest.reconciliation.channelRevenueShareMinor,
            taxWithheldMinor: latest.reconciliation.taxWithheldMinor,
          });

          const nowIso = now.toISOString();
          const updated: B18SettlementRecord = {
            ...latest,
            reconciliation: nextRecon,
            refundAdjustments: [
              ...latest.refundAdjustments,
              {
                refundEventId,
                addedRefundMinor,
                reason,
                recordedByActorId: actor.actorId,
                recordedAt: nowIso,
              },
            ],
            updatedAt: nowIso,
          };

          try {
            await this.runtime.updateRecord(sys, {
              collection: B18_SETTLEMENTS_COLLECTION,
              id: settlementId,
              expectedVersion: latestEnv.version,
              ownerActorId: latest.ownerActorId,
              participantIds: [],
              data: updated as unknown as JsonObject,
              idempotencyKey: `b18-settle-refund:${settlementId}:${refundEventId}:v${latestEnv.version}`,
            });
            await this.runtime.appendAudit(sys, {
              action: "cost.b18.order_refund_attributed",
              resourceType: "b18_settlement",
              resourceId: settlementId,
              details: {
                refundEventId,
                addedRefundMinor,
                cumulativeRefundedMinor: nextRefundTotal,
                netContributionMarginMinor: nextRecon.netContributionMarginMinor,
              },
            });
            return updated;
          } catch (error) {
            if (
              attempt < 5 &&
              error instanceof DomainError &&
              ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)
            ) {
              await delay(5 * (attempt + 1));
              continue;
            }
            throw error;
          }
        }
        throw new DomainError("VERSION_CONFLICT", `CAS contention updating settlement '${settlementId}'`);
      },
    );
  }

  async getSettlement(actor: ActorContext, settlementIdValue: unknown): Promise<B18SettlementRecord> {
    assertAllowedB18Purpose(actor);
    const settlementId = requireB18Identifier(settlementIdValue, "settlementId");
    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B18_SETTLEMENTS_COLLECTION, settlementId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B18 settlement '${settlementId}' was not found`);
    }
    const rec = env.data as unknown as B18SettlementRecord;
    assertReservationReader(actor, rec.ownerActorId);
    return rec;
  }

  // =========================================================================
  // 5. Subject-Scoped PII-Free Safe Intermediate Cache (B18-R03, Constraint 3, Negative Case 2)
  // =========================================================================
  async putSafeIntermediateCacheEntry(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B18SafeCacheRecord> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    // B18-P0-02: Only trusted pipeline service_account workers or step-up admins may write CAS cache objects!
    assertPipelineWorkerOrCostAdmin(actor, now, "B18 safe intermediate cache write");

    const body = asPlainObject(rawBody, "putSafeCacheInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "subjectOwnerActorId",
        "sourceAssetId",
        "participantIds",
        "artifactStage",
        "provider",
        "modelVersion",
        "templateId",
        "channel",
        "policyVersion",
        "artifactSha256",
        "objectKey",
        "byteLength",
        "savedComputeMinor",
        "ttlSeconds",
        "extraSafeParams",
      ],
      "putSafeCacheInput",
    );

    const subjectOwnerActorId = requireB18Identifier(body.subjectOwnerActorId, "subjectOwnerActorId");
    const sourceAssetId = requireB18Identifier(body.sourceAssetId, "sourceAssetId");
    if (!Array.isArray(body.participantIds) || body.participantIds.length === 0 || body.participantIds.length > 16) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must be a non-empty array of <= 16 IDs");
    }
    const participantIds = [
      ...new Set(body.participantIds.map((p, i) => requireB18Identifier(p, `participantIds[${i}]`))),
    ];
    const artifactStage: B18SafeCacheStage = parseB18SafeCacheStage(body.artifactStage, "artifactStage");
    const provider = requireB18Identifier(body.provider ?? "seedream-cloud", "provider");
    const modelVersion = requireB18Identifier(body.modelVersion, "modelVersion");
    const templateId = requireB18Identifier(body.templateId, "templateId");
    const channel = requireB18Identifier(body.channel ?? "consumer_app", "channel");
    const policyVersion = parseB18PolicyVersion(body.policyVersion);
    const artifactSha256 = requireB18Sha256(body.artifactSha256, "artifactSha256");
    const objectKey = requireSafeText(body.objectKey, "objectKey", 8, 256);
    assertB18NoPlaintextSensitiveMaterial(objectKey, "objectKey");

    const byteLength = requireSafeInt(body.byteLength, "byteLength", 1, 500_000_000);
    const savedComputeMinor = requireSafeInt(body.savedComputeMinor ?? 0, "savedComputeMinor", 0, 100_000_000);
    const ttlSeconds = requireSafeInt(body.ttlSeconds ?? 3_600, "ttlSeconds", 60, 7 * 24 * 3_600);
    const extraSafeParams =
      body.extraSafeParams === undefined
        ? undefined
        : (asPlainObject(body.extraSafeParams, "extraSafeParams") as Record<
            string,
            string | number | boolean
          >);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const liveIntake = await this.verifyLiveIntakeAndConsents({
      sys,
      sourceAssetId,
      participantIds,
      expectedOwnerActorId: subjectOwnerActorId,
      checkQualityGate: { templateId, provider, modelVersion },
    });
    // B18-P0-01: Reject cache writes when B17 safety circuits are tripped!
    await this.assertB17CircuitsClosed(sys, [
      { scopeKind: "model", scopeId: modelVersion },
      { scopeKind: "template", scopeId: templateId },
      { scopeKind: "channel", scopeId: channel },
    ]);

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `putSafeCache:${subjectOwnerActorId}:${sourceAssetId}:${artifactStage}:${modelVersion}:${templateId}`,
      idempotencyKey,
      body,
      async () => {
        const pepper = await this.ensureTenantCacheSecret(sys);
        const derived = deriveB18SafeCacheKey({
          cachePepperSecret: pepper,
          tenantId: actor.tenantId,
          ownerActorId: liveIntake.ownerActorId,
          participantIds,
          activeConsentSignatures: liveIntake.activeConsentSignatures,
          containsMinor: liveIntake.containsMinor,
          sourceSha256: liveIntake.sourceSha256,
          artifactStage,
          modelVersion,
          templateId,
          policyVersion,
          ...(extraSafeParams === undefined ? {} : { extraSafeParams }),
        });

        const nowIso = now.toISOString();
        const expiresAtIso = new Date(now.getTime() + ttlSeconds * 1_000).toISOString();

        const record: B18SafeCacheRecord = {
          cacheKey: derived.cacheKey,
          tenantId: actor.tenantId,
          sourceAssetId,
          containsMinor: liveIntake.containsMinor,
          artifactStage,
          tenantScopeHmac: derived.tenantScopeHmac,
          ownerScopeHmac: derived.ownerScopeHmac,
          participantSetHmac: derived.participantSetHmac,
          consentSetHmac: derived.consentSetHmac,
          policyDigestSha256: derived.policyDigestSha256,
          sourceSha256: liveIntake.sourceSha256,
          artifactSha256,
          provider,
          modelVersion,
          templateId,
          channel,
          policyVersion,
          objectKey,
          byteLength,
          savedComputeMinor,
          hitCount: 0,
          expiresAtIso,
          revoked: false,
          createdAt: nowIso,
          lastHitAt: null,
        };

        const existing = await tryGetRecord(
          this.runtime,
          sys,
          B18_SAFE_CACHE_COLLECTION,
          derived.cacheKey,
        );
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B18_SAFE_CACHE_COLLECTION,
            id: derived.cacheKey,
            processingPurpose: "age_transformation",
            ownerActorId: liveIntake.ownerActorId,
            participantIds: [],
            containsMinor: liveIntake.containsMinor,
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-cache-put:${derived.cacheKey}:${randomUUID().slice(0, 12)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B18_SAFE_CACHE_COLLECTION,
            id: derived.cacheKey,
            expectedVersion: existing.version,
            ownerActorId: liveIntake.ownerActorId,
            participantIds: [],
            containsMinor: liveIntake.containsMinor,
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-cache-upd:${derived.cacheKey}:v${existing.version}:${randomUUID().slice(0, 12)}`,
          });
        }

        await this.runtime.appendAudit(sys, {
          action: "cost.b18.safe_cache_stored",
          resourceType: "b18_safe_cache",
          resourceId: derived.cacheKey,
          details: {
            artifactStage,
            provider,
            modelVersion,
            templateId,
            policyVersion,
            byteLength,
            expiresAtIso,
          },
        });

        return record;
      },
      async (cached) => {
        await this.verifyLiveIntakeAndConsents({
          sys,
          sourceAssetId: cached.sourceAssetId,
          participantIds,
          expectedOwnerActorId: subjectOwnerActorId,
        });
        await this.assertB17CircuitsClosed(sys, [
          { scopeKind: "model", scopeId: cached.modelVersion },
          { scopeKind: "template", scopeId: cached.templateId },
          { scopeKind: "channel", scopeId: cached.channel },
        ]);
      },
    );
  }

  async lookupSafeIntermediateCacheEntry(
    actor: ActorContext,
    rawBody: unknown,
  ): Promise<{
    readonly cacheHit: boolean;
    readonly derivedCacheKey: string | null;
    readonly missReason: string | null;
    readonly entry: {
      readonly cacheKey: string;
      readonly artifactStage: B18SafeCacheStage;
      readonly artifactSha256: string;
      readonly objectKey: string;
      readonly byteLength: number;
      readonly savedComputeMinor: number;
      readonly expiresAtIso: string;
      readonly hitCount: number;
    } | null;
  }> {
    assertAllowedB18Purpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot query B18 safe intermediate cache");
    }
    const now = this.clock();
    const body = asPlainObject(rawBody, "lookupSafeCacheInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "subjectOwnerActorId",
        "sourceAssetId",
        "participantIds",
        "artifactStage",
        "provider",
        "modelVersion",
        "templateId",
        "channel",
        "policyVersion",
        "extraSafeParams",
        "requestedCacheKey",
      ],
      "lookupSafeCacheInput",
    );

    const expectedOwnerActorId = resolveRequiredSubjectOwner(
      actor,
      body.subjectOwnerActorId,
      now,
      "B18 safe intermediate cache lookup",
    );
    const sourceAssetId = requireB18Identifier(body.sourceAssetId, "sourceAssetId");
    if (!Array.isArray(body.participantIds) || body.participantIds.length === 0 || body.participantIds.length > 16) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must be a non-empty array of <= 16 IDs");
    }
    const participantIds = [
      ...new Set(body.participantIds.map((p, i) => requireB18Identifier(p, `participantIds[${i}]`))),
    ];
    const artifactStage = parseB18SafeCacheStage(body.artifactStage, "artifactStage");
    const provider = requireB18Identifier(body.provider ?? "seedream-cloud", "provider");
    const modelVersion = requireB18Identifier(body.modelVersion, "modelVersion");
    const templateId = requireB18Identifier(body.templateId, "templateId");
    const channel = requireB18Identifier(body.channel ?? "consumer_app", "channel");
    const policyVersion = parseB18PolicyVersion(body.policyVersion);
    const requestedCacheKey =
      body.requestedCacheKey === undefined
        ? null
        : requireB18Identifier(body.requestedCacheKey, "requestedCacheKey");
    const extraSafeParams =
      body.extraSafeParams === undefined
        ? undefined
        : (asPlainObject(body.extraSafeParams, "extraSafeParams") as Record<
            string,
            string | number | boolean
          >);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);

    // B18-P0-01: Never serve cached intermediate latents for a model/template/channel with an open B17 safety circuit!
    for (const [scopeKind, scopeId] of [
      ["model", modelVersion],
      ["template", templateId],
      ["channel", channel],
    ] as const) {
      const circuitEnv = await tryGetRecord(
        this.runtime,
        sys,
        B17_RISK_CIRCUITS_COLLECTION,
        `${scopeKind}:${scopeId}`,
      );
      if (isB17CircuitTripped(circuitEnv)) {
        return Object.freeze({
          cacheHit: false,
          derivedCacheKey: null,
          missReason: `B17_SAFETY_CIRCUIT_OPEN:${scopeKind}:${scopeId}`,
          entry: null,
        });
      }
    }

    let liveIntake: Awaited<ReturnType<typeof this.verifyLiveIntakeAndConsents>>;
    try {
      liveIntake = await this.verifyLiveIntakeAndConsents({
        sys,
        sourceAssetId,
        participantIds,
        expectedOwnerActorId,
        checkQualityGate: { templateId, provider, modelVersion },
      });
    } catch (error) {
      if (error instanceof DomainError && error.code === "AUTH_FORBIDDEN") {
        throw error;
      }
      if (
        error instanceof DomainError &&
        ["CONSENT_REQUIRED", "CONSENT_WITHDRAWN", "PROCESSING_RESTRICTED", "TENANT_SCOPE_MISMATCH", "VALIDATION_FAILED", "DEPENDENCY_UNAVAILABLE"].includes(
          error.code,
        )
      ) {
        return Object.freeze({
          cacheHit: false,
          derivedCacheKey: null,
          missReason: `LIVE_SUBJECT_AUTHORIZATION_INVALID:${error.code}`,
          entry: null,
        });
      }
      throw error;
    }

    const pepper = await this.ensureTenantCacheSecret(sys);
    const expectedIdentity = deriveB18SafeCacheKey({
      cachePepperSecret: pepper,
      tenantId: actor.tenantId,
      ownerActorId: liveIntake.ownerActorId,
      participantIds,
      activeConsentSignatures: liveIntake.activeConsentSignatures,
      containsMinor: liveIntake.containsMinor,
      sourceSha256: liveIntake.sourceSha256,
      artifactStage,
      modelVersion,
      templateId,
      policyVersion,
      ...(extraSafeParams === undefined ? {} : { extraSafeParams }),
    });

    const targetKey = requestedCacheKey ?? expectedIdentity.cacheKey;
    const storedEnv = await tryGetRecord(this.runtime, sys, B18_SAFE_CACHE_COLLECTION, targetKey);
    if (storedEnv === undefined) {
      return Object.freeze({
        cacheHit: false,
        derivedCacheKey: expectedIdentity.cacheKey,
        missReason: "CACHE_KEY_NOT_FOUND",
        entry: null,
      });
    }

    const stored = storedEnv.data as unknown as B18SafeCacheRecord;
    const check = validateB18SafeCacheReuse({
      stored,
      expected: expectedIdentity,
      expectedSourceSha256: liveIntake.sourceSha256,
      nowMs: now.getTime(),
    });
    if (!check.reusable) {
      return Object.freeze({
        cacheHit: false,
        derivedCacheKey: expectedIdentity.cacheKey,
        missReason: check.rejectReason ?? "CACHE_REUSE_DENIED",
        entry: null,
      });
    }

    const prodSys = b18SystemActor(actor.tenantId, actor.requestId, "product_operation");
    const storedAssetDeleted = await tryGetRecord(
      this.runtime,
      prodSys,
      "media.deletion-receipts",
      stored.sourceAssetId,
    );
    if (storedAssetDeleted !== undefined) {
      return Object.freeze({
        cacheHit: false,
        derivedCacheKey: expectedIdentity.cacheKey,
        missReason: "SOURCE_ASSET_DELETED",
        entry: null,
      });
    }

    const nextHitCount = stored.hitCount + 1;
    try {
      await this.runtime.updateRecord(sys, {
        collection: B18_SAFE_CACHE_COLLECTION,
        id: stored.cacheKey,
        expectedVersion: storedEnv.version,
        ownerActorId: storedEnv.ownerActorId,
        participantIds: [],
        containsMinor: stored.containsMinor,
        data: {
          ...stored,
          hitCount: nextHitCount,
          lastHitAt: now.toISOString(),
        } as unknown as JsonObject,
        idempotencyKey: `b18-cache-hit:${stored.cacheKey}:v${storedEnv.version}:${randomUUID().slice(0, 8)}`,
      });
    } catch {
      // Non-fatal metric race; cache hit remains valid
    }

    return Object.freeze({
      cacheHit: true,
      derivedCacheKey: expectedIdentity.cacheKey,
      missReason: null,
      entry: Object.freeze({
        cacheKey: stored.cacheKey,
        artifactStage: stored.artifactStage,
        artifactSha256: stored.artifactSha256,
        objectKey: stored.objectKey,
        byteLength: stored.byteLength,
        savedComputeMinor: stored.savedComputeMinor,
        expiresAtIso: stored.expiresAtIso,
        hitCount: nextHitCount,
      }),
    });
  }

  // =========================================================================
  // 6. P50/P95/P99 Latency & Cost-Regression Compliant Route Selection (B18-R05)
  // =========================================================================
  async upsertRouteProfile(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B18PersistedRouteProfile> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    assertHumanCostAdminGovernance(actor, now, "B18 route profile configuration");

    const body = asPlainObject(rawBody, "upsertRouteProfileInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "routeId",
        "provider",
        "modelVersion",
        "region",
        "resolutionTier",
        "currency",
        "baselineUnitCostMinor",
        "certifiedQualityScore",
        "supportsMinorSafeMode",
        "enabled",
        "caseTicketId",
        "reason",
      ],
      "upsertRouteProfileInput",
    );

    const routeId = requireB18Identifier(body.routeId, "routeId");
    const provider = requireB18Identifier(body.provider, "provider");
    const modelVersion = requireB18Identifier(body.modelVersion, "modelVersion");
    const region = requireB18Identifier(body.region, "region");
    const resolutionTier = parseB18ResolutionTier(body.resolutionTier, "resolutionTier");
    const currency = parseB18Currency(body.currency, "currency");
    const baselineUnitCostMinor = requireSafeInt(
      body.baselineUnitCostMinor,
      "baselineUnitCostMinor",
      1,
      100_000_000,
    );
    const certifiedQualityScore = Number(body.certifiedQualityScore);
    if (!Number.isFinite(certifiedQualityScore) || certifiedQualityScore < 0 || certifiedQualityScore > 1) {
      throw new DomainError("VALIDATION_FAILED", "certifiedQualityScore must be in [0, 1]");
    }
    const supportsMinorSafeMode = body.supportsMinorSafeMode === true;
    const enabled = body.enabled !== false;
    const caseTicketId = requireB18Identifier(body.caseTicketId, "caseTicketId");
    requireSafeText(body.reason, "reason", 6, 500);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `upsertRoute:${routeId}`,
      idempotencyKey,
      body,
      async () => {
        const existingEnv = await tryGetRecord(this.runtime, sys, B18_ROUTE_PROFILES_COLLECTION, routeId);
        const existing = existingEnv?.data as unknown as B18PersistedRouteProfile | undefined;
        const record: B18PersistedRouteProfile = {
          routeId,
          tenantId: actor.tenantId,
          provider,
          modelVersion,
          region,
          resolutionTier,
          currency,
          baselineUnitCostMinor,
          certifiedQualityScore,
          supportsMinorSafeMode,
          enabled,
          samples: existing?.samples ?? [],
          updatedAt: now.toISOString(),
        };

        if (existingEnv === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B18_ROUTE_PROFILES_COLLECTION,
            id: routeId,
            processingPurpose: "age_transformation",
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-route-create:${routeId}:${randomUUID().slice(0, 12)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B18_ROUTE_PROFILES_COLLECTION,
            id: routeId,
            expectedVersion: existingEnv.version,
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-route-upd:${routeId}:v${existingEnv.version}:${randomUUID().slice(0, 12)}`,
          });
        }

        await this.runtime.appendAudit(sys, {
          action: "cost.b18.route_profile_upserted",
          resourceType: "b18_route_profile",
          resourceId: routeId,
          details: {
            provider,
            modelVersion,
            region,
            resolutionTier,
            certifiedQualityScore,
            caseTicketId,
          },
        });
        return record;
      },
    );
  }

  async recordRouteTelemetrySample(
    actor: ActorContext,
    routeIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{
    readonly routeId: string;
    readonly percentiles: B18RoutePercentiles;
  }> {
    assertAllowedB18Purpose(actor);
    const now = this.clock();
    assertPipelineWorkerOrCostAdmin(actor, now, "B18 route telemetry recording");

    const routeId = requireB18Identifier(routeIdValue, "routeId");
    const body = asPlainObject(rawBody, "routeTelemetryInput");
    assertB18ClosedObjectKeys(
      body,
      ["latencyMs", "unitCostMinor", "succeeded", "maxCostRegressionBps"],
      "routeTelemetryInput",
    );

    const latencyMs = requireSafeInt(body.latencyMs, "latencyMs", 1, 600_000);
    const unitCostMinor = requireSafeInt(body.unitCostMinor, "unitCostMinor", 0, 100_000_000);
    if (typeof body.succeeded !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "succeeded must be a boolean");
    }
    const succeeded = body.succeeded;
    const maxCostRegressionBps = requireSafeInt(
      body.maxCostRegressionBps ?? 1_500,
      "maxCostRegressionBps",
      100,
      100_000,
    );

    const sys = b18SystemActor(actor.tenantId, actor.requestId);

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `routeTelemetry:${routeId}`,
      idempotencyKey,
      body,
      async () => {
        for (let attempt = 0; attempt < 8; attempt += 1) {
          const env = await tryGetRecord(this.runtime, sys, B18_ROUTE_PROFILES_COLLECTION, routeId);
          if (env === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `B18 route profile '${routeId}' was not found`);
          }
          const profile = env.data as unknown as B18PersistedRouteProfile;
          const sample: B18LatencyCostSample = {
            latencyMs,
            unitCostMinor,
            succeeded,
            recordedAtMs: now.getTime(),
          };
          const nextSamples = [...profile.samples, sample].slice(-200);
          const updated: B18PersistedRouteProfile = {
            ...profile,
            samples: nextSamples,
            updatedAt: now.toISOString(),
          };
          try {
            await this.runtime.updateRecord(sys, {
              collection: B18_ROUTE_PROFILES_COLLECTION,
              id: routeId,
              expectedVersion: env.version,
              ownerActorId: null,
              participantIds: [],
              data: updated as unknown as JsonObject,
              idempotencyKey: `b18-route-tel:${routeId}:v${env.version}:${randomUUID().slice(0, 12)}`,
            });
            const percentiles = computeB18RoutePercentiles({
              samples: nextSamples,
              baselineUnitCostMinor: profile.baselineUnitCostMinor,
              maxCostRegressionBps,
            });
            return Object.freeze({ routeId, percentiles });
          } catch (error) {
            if (
              attempt < 7 &&
              error instanceof DomainError &&
              ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)
            ) {
              await delay(5 * (attempt + 1));
              continue;
            }
            throw error;
          }
        }
        throw new DomainError("VERSION_CONFLICT", `CAS contention updating route '${routeId}' telemetry`);
      },
    );
  }

  async selectOptimalGenerationRoute(
    actor: ActorContext,
    rawBody: unknown,
  ): Promise<B18RouteSelectionResult> {
    assertAllowedB18Purpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot invoke B18 route selection");
    }
    const now = this.clock();
    const body = asPlainObject(rawBody, "selectRouteInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "subjectOwnerActorId",
        "sourceAssetId",
        "participantIds",
        "templateId",
        "channel",
        "requiredCurrency",
        "requestedResolutionTier",
        "allowSafeResolutionDowngrade",
        "minResolutionTierFloor",
        "requiredQualityFloor",
        "allowedRegions",
        "sloP95LatencyMs",
        "sloP99LatencyMs",
        "maxCostRegressionBps",
      ],
      "selectRouteInput",
    );

    const expectedOwnerActorId = resolveRequiredSubjectOwner(
      actor,
      body.subjectOwnerActorId,
      now,
      "B18 route selection",
    );
    const sourceAssetId = requireB18Identifier(body.sourceAssetId, "sourceAssetId");
    if (!Array.isArray(body.participantIds) || body.participantIds.length === 0 || body.participantIds.length > 16) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must be a non-empty array of <= 16 IDs");
    }
    const participantIds = [
      ...new Set(body.participantIds.map((p, i) => requireB18Identifier(p, `participantIds[${i}]`))),
    ];
    const templateId = requireB18Identifier(body.templateId, "templateId");
    const channel = requireB18Identifier(body.channel ?? "consumer_app", "channel");
    const requiredCurrency = parseB18Currency(body.requiredCurrency, "requiredCurrency");
    const requestedResolutionTier = parseB18ResolutionTier(
      body.requestedResolutionTier,
      "requestedResolutionTier",
    );
    const allowSafeResolutionDowngrade = body.allowSafeResolutionDowngrade !== false;
    const defaultFloor: B18ResolutionTier =
      requestedResolutionTier === "preview_512" ? "preview_512" : "standard_1024";
    const minResolutionTierFloor = parseB18ResolutionTier(
      body.minResolutionTierFloor ?? defaultFloor,
      "minResolutionTierFloor",
    );
    const requiredQualityFloor = Number(body.requiredQualityFloor ?? 0.85);
    if (
      !Number.isFinite(requiredQualityFloor) ||
      requiredQualityFloor < B18_MIN_CERTIFIED_QUALITY_FLOOR ||
      requiredQualityFloor > 1
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `requiredQualityFloor must be in [${B18_MIN_CERTIFIED_QUALITY_FLOOR}, 1]`,
      );
    }
    if (!Array.isArray(body.allowedRegions) || body.allowedRegions.length === 0 || body.allowedRegions.length > 16) {
      throw new DomainError("VALIDATION_FAILED", "allowedRegions must be a non-empty array");
    }
    const allowedRegions = body.allowedRegions.map((r, i) =>
      requireB18Identifier(r, `allowedRegions[${i}]`),
    );
    const sloP95LatencyMs = requireSafeInt(body.sloP95LatencyMs ?? 4_500, "sloP95LatencyMs", 50, 300_000);
    const sloP99LatencyMs = requireSafeInt(body.sloP99LatencyMs ?? 7_500, "sloP99LatencyMs", 50, 300_000);
    const maxCostRegressionBps = requireSafeInt(
      body.maxCostRegressionBps ?? 1_500,
      "maxCostRegressionBps",
      100,
      100_000,
    );

    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const liveIntake = await this.verifyLiveIntakeAndConsents({
      sys,
      sourceAssetId,
      participantIds,
      expectedOwnerActorId,
    });

    // B18-P0-01: Check template & channel B17 safety circuits using isB17CircuitTripped (status !== "closed")!
    const [tplCircuit, chCircuit] = await Promise.all([
      tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, `template:${templateId}`),
      tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, `channel:${channel}`),
    ]);
    const globalTemplateOrChannelBlocked =
      isB17CircuitTripped(tplCircuit) || isB17CircuitTripped(chCircuit);

    const routeProfiles: B18PersistedRouteProfile[] = [];
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B18_ROUTE_PROFILES_COLLECTION,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        const prof = rec.data as unknown as B18PersistedRouteProfile;
        if (prof.enabled) {
          routeProfiles.push(prof);
        }
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }

    const candidates: B18RouteCandidate[] = [];
    for (const prof of routeProfiles) {
      const [modelCircuitEnv, pricingEnv] = await Promise.all([
        tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, `model:${prof.modelVersion}`),
        tryGetRecord(
          this.runtime,
          sys,
          B18_PRICING_PROFILES_COLLECTION,
          `${prof.provider}::${prof.modelVersion}`,
        ),
      ]);
      const b17SafetyCircuitOpen =
        globalTemplateOrChannelBlocked || isB17CircuitTripped(modelCircuitEnv);
      const pricingSpikeQuarantined =
        pricingEnv !== undefined && pricingEnv.data.spikeStatus === "spike_quarantined";

      let b15QualityGateBlocked = false;
      try {
        await assertQualityTrafficAllowed(this.runtime, sys, {
          templateId,
          participantIds: [...participantIds],
          provider: prof.provider,
          modelVersion: prof.modelVersion,
        });
      } catch {
        b15QualityGateBlocked = true;
      }

      candidates.push({
        routeId: prof.routeId,
        provider: prof.provider,
        modelVersion: prof.modelVersion,
        region: prof.region,
        resolutionTier: prof.resolutionTier,
        currency: prof.currency,
        baselineUnitCostMinor: prof.baselineUnitCostMinor,
        certifiedQualityScore: prof.certifiedQualityScore,
        b17SafetyCircuitOpen,
        b15QualityGateBlocked,
        pricingSpikeQuarantined,
        supportsMinorSafeMode: prof.supportsMinorSafeMode,
        consentScopeVerified: true,
        samples: prof.samples,
      });
    }

    return selectB18CompliantRoute({
      requiredCurrency,
      requestedResolutionTier,
      allowSafeResolutionDowngrade,
      minResolutionTierFloor,
      requiredQualityFloor,
      allowedRegions,
      containsMinor: liveIntake.containsMinor,
      participantConsentVerified: true,
      sloP95LatencyMs,
      sloP99LatencyMs,
      maxCostRegressionBps,
      candidates,
    });
  }
}
