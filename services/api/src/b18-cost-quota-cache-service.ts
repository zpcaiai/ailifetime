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
  B18_QUOTA_SCOPES,
  assertB18ClosedObjectKeys,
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

const ALLOWED_B18_PURPOSES = new Set([
  "age_transformation",
  "product_operation",
  "partner_contract_execution",
  "compliance_audit",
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
  readonly policyVersion: string;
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
  readonly reservedMinor: number;
  readonly concurrencyDebited: number;
  readonly queuedDebited: number;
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
  readonly policyVersion: string;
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
  readonly policyVersion: string;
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
  readonly modelVersion: string;
  readonly templateId: string;
  readonly policyVersion: string;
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

class B18CommittedRejectionError extends Error {
  readonly domainError: DomainError;
  constructor(domainError: DomainError) {
    super(domainError.message);
    this.name = "B18CommittedRejectionError";
    this.domainError = domainError;
  }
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

function assertFreshStepUp(actor: ActorContext, now: Date, actionLabel: string): void {
  if (actor.identityKind === "service_account") {
    return;
  }
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} requires fresh step-up authentication`);
  }
  if (actor.stepUpIssuedAt !== undefined && actor.stepUpExpiresAt !== undefined) {
    const issuedMs = Date.parse(actor.stepUpIssuedAt);
    const expiresMs = Date.parse(actor.stepUpExpiresAt);
    const nowMs = now.getTime();
    if (
      !Number.isFinite(issuedMs) ||
      !Number.isFinite(expiresMs) ||
      nowMs < issuedMs ||
      nowMs > expiresMs ||
      expiresMs - issuedMs > MAX_STEP_UP_TTL_MS
    ) {
      throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} step-up window is expired or invalid`);
    }
  }
}

function assertCostAdminGovernance(actor: ActorContext, now: Date, actionLabel: string): void {
  const allowed = actor.roles.some((r) => ["platform_admin", "finance_ops"].includes(r));
  if (!allowed) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${actionLabel} requires platform_admin or finance_ops authority`,
    );
  }
  assertFreshStepUp(actor, now, actionLabel);
}

function assertReservationCreatorOrWorker(
  actor: ActorContext,
  ownerActorId: string,
  now: Date,
  actionLabel: string,
): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", `Anonymous guests cannot perform ${actionLabel}`);
  }
  if (actor.actorId === ownerActorId && actor.roles.includes("consumer")) {
    return;
  }
  if (actor.roles.some((r) => ["service_account", "media_worker"].includes(r))) {
    return;
  }
  if (actor.roles.some((r) => ["platform_admin", "finance_ops"].includes(r))) {
    assertFreshStepUp(actor, now, actionLabel);
    return;
  }
  throw new DomainError("AUTH_FORBIDDEN", `Caller is not authorized for ${actionLabel}`);
}

function assertReservationReader(actor: ActorContext, ownerActorId: string): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot read B18 cost/reservation records");
  }
  if (actor.actorId === ownerActorId) {
    return;
  }
  if (
    actor.roles.some((r) =>
      ["platform_admin", "finance_ops", "auditor", "privacy_officer", "service_account", "media_worker"].includes(r),
    )
  ) {
    return;
  }
  throw new DomainError("AUTH_FORBIDDEN", "Caller is not authorized to read another user's B18 record");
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

export class B18CostQuotaCacheService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly clock: () => Date;

  constructor(runtime: LifeTimeMachineRuntimePort, clock: () => Date = () => new Date()) {
    this.runtime = runtime;
    this.clock = clock;
  }

  private async runIdempotentAction<T>(
    sys: ActorContext,
    actorId: string,
    operation: string,
    idempotencyKeyValue: string,
    requestPayload: unknown,
    compute: () => Promise<T>,
    onReplayVerify?: (cachedResult: T) => Promise<void>,
  ): Promise<T> {
    const idempotencyKey = requireB18Identifier(idempotencyKeyValue, "Idempotency-Key");
    const actionId = `b18act_${b18Sha256(`${sys.tenantId}:${actorId}:${operation}:${idempotencyKey}`).slice(0, 40)}`;
    const payloadSha256 = b18Sha256(JSON.stringify(requestPayload));

    const replayOrThrow = async (env: RecordEnvelope<JsonObject>): Promise<T> => {
      if (env.data.payloadSha256 !== payloadSha256) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          `Idempotency-Key '${idempotencyKey}' was already used with a different ${operation} payload`,
        );
      }
      if (env.data.status === "completed") {
        const result = env.data.result as unknown as T;
        if (onReplayVerify !== undefined) {
          await onReplayVerify(result);
        }
        return result;
      }
      if (env.data.status === "completed_rejected") {
        const errObj = env.data.rejection as {
          readonly code: ConstructorParameters<typeof DomainError>[0];
          readonly message: string;
          readonly httpStatus: number;
          readonly retryable?: boolean;
          readonly details?: JsonObject;
        };
        throw new DomainError(errObj.code, errObj.message, {
          httpStatus: errObj.httpStatus,
          ...(errObj.retryable === undefined ? {} : { retryable: errObj.retryable }),
          ...(errObj.details === undefined ? {} : { details: errObj.details }),
        });
      }
      throw new DomainError("IDEMPOTENCY_CONFLICT", `Operation '${operation}' is currently in progress`);
    };

    const existing = await tryGetRecord(this.runtime, sys, B18_ACTIONS_COLLECTION, actionId);
    if (existing !== undefined) {
      if (existing.data.status === "in_progress") {
        for (let poll = 0; poll < 8; poll += 1) {
          await delay(15 * (poll + 1));
          const polled = await tryGetRecord(this.runtime, sys, B18_ACTIONS_COLLECTION, actionId);
          if (polled !== undefined && polled.data.status !== "in_progress") {
            return replayOrThrow(polled);
          }
        }
      }
      return replayOrThrow(existing);
    }

    let claimEnv: RecordEnvelope<JsonObject>;
    try {
      claimEnv = (
        await this.runtime.createRecord<JsonObject>(sys, {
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
            status: "in_progress",
            claimedAt: this.clock().toISOString(),
          },
          idempotencyKey: `b18-claim:${actionId}`,
        })
      ).value;
    } catch (error) {
      if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
        const afterRace = await tryGetRecord(this.runtime, sys, B18_ACTIONS_COLLECTION, actionId);
        if (afterRace !== undefined) {
          return replayOrThrow(afterRace);
        }
      }
      throw error;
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
          status: "completed",
          result: result as unknown as JsonObject,
          completedAt: this.clock().toISOString(),
        },
        idempotencyKey: `b18-complete:${actionId}`,
      });
      return result;
    } catch (error) {
      if (error instanceof B18CommittedRejectionError) {
        const dom = error.domainError;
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
            status: "completed_rejected",
            rejection: {
              code: dom.code,
              message: dom.message,
              httpStatus: dom.httpStatus,
              retryable: dom.retryable,
              details: dom.details,
            },
            completedAt: this.clock().toISOString(),
          },
          idempotencyKey: `b18-reject:${actionId}`,
        });
        throw dom;
      }
      try {
        await this.runtime.deleteRecord(sys, {
          collection: B18_ACTIONS_COLLECTION,
          id: actionId,
          expectedVersion: claimEnv.version,
          idempotencyKey: `b18-release:${actionId}:${randomUUID().slice(0, 8)}`,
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

  private async verifyLiveIntakeAndConsents(input: {
    readonly sys: ActorContext;
    readonly sourceAssetId: string;
    readonly participantIds: readonly string[];
    readonly expectedOwnerActorId?: string;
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
    const prodSys = b18SystemActor(input.sys.tenantId, input.sys.requestId, "product_operation");
    const deleted = await tryGetRecord(this.runtime, prodSys, "media.deletion-receipts", input.sourceAssetId);
    if (deleted !== undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `SOURCE_ASSET_DELETED: sourceAssetId '${input.sourceAssetId}' has been deleted under B05`,
      );
    }

    const intake = await tryGetRecord(this.runtime, input.sys, "media.intake-results", input.sourceAssetId);
    if (
      intake === undefined ||
      intake.ownerActorId === null ||
      (input.expectedOwnerActorId !== undefined && intake.ownerActorId !== input.expectedOwnerActorId) ||
      intake.data.executionState !== "persisted" ||
      intake.data.malwareState !== "clean" ||
      intake.data.magicVerified !== true
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `sourceAssetId '${input.sourceAssetId}' must reference a clean, persisted B07 intake record owned by subject`,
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
      .map((c) => `${c.id}:v${c.version}:${c.purpose}`)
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
    assertCostAdminGovernance(actor, now, "B18 provider pricing profile update");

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

        // Separation of duties: overriding a quarantined pricing spike requires a distinct finance/admin approver!
        if (
          approvedSpikeOverride &&
          existing !== undefined &&
          existing.spikeStatus === "spike_quarantined" &&
          existing.updatedByActorId === actor.actorId &&
          actor.identityKind !== "service_account"
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "PRICING_SPIKE_SOD_VIOLATION: overriding a quarantined provider pricing spike requires two-person approval by a distinct admin/finance actor",
          );
        }

        // Compare against last non-quarantined baseline rates so a spike cannot be normalized by double-submitting
        const baselineRates =
          existing === undefined
            ? null
            : existing.spikeStatus === "spike_quarantined" &&
                (existingEnv?.data as Record<string, unknown>).lastApprovedRates !== undefined
              ? ((existingEnv!.data as Record<string, unknown>).lastApprovedRates as B18ProviderPricingRates)
              : existing.rates;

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
            idempotencyKey: `b18-price-create:${profileId}:${idempotencyKey}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B18_PRICING_PROFILES_COLLECTION,
            id: profileId,
            expectedVersion: existingEnv.version,
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-price-upd:${profileId}:v${existingEnv.version}:${idempotencyKey}`,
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
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot read B18 pricing profiles");
    }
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
    assertCostAdminGovernance(actor, now, "B18 quota policy configuration");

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
            idempotencyKey: `b18-qpol-create:${policyRecordId}:${idempotencyKey}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B18_QUOTA_POLICIES_COLLECTION,
            id: policyRecordId,
            expectedVersion: existingEnv.version,
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-qpol-upd:${policyRecordId}:v${existingEnv.version}:${idempotencyKey}`,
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

  private async mutateCounterCas(
    sys: ActorContext,
    collection: string,
    counterId: string,
    mutate: (current: Record<string, unknown> | null) => Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    for (let attempt = 0; attempt < 10; attempt += 1) {
      const existing = await tryGetRecord(this.runtime, sys, collection, counterId);
      const next = mutate(existing === undefined ? null : (existing.data as Record<string, unknown>));
      try {
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection,
            id: counterId,
            processingPurpose: "age_transformation",
            ownerActorId: null,
            participantIds: [],
            data: next as JsonObject,
            idempotencyKey: `b18-cnt-create:${counterId}:${randomUUID().slice(0, 12)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection,
            id: counterId,
            expectedVersion: existing.version,
            ownerActorId: null,
            participantIds: [],
            data: next as JsonObject,
            idempotencyKey: `b18-cnt-upd:${counterId}:v${existing.version}:${randomUUID().slice(0, 12)}`,
          });
        }
        return next;
      } catch (error) {
        if (
          attempt < 9 &&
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
        ? actor.actorId
        : requireSafeText(body.deviceFingerprint, "deviceFingerprint", 4, 256);

    const sys = b18SystemActor(actor.tenantId, actor.requestId);
    const liveIntake = await this.verifyLiveIntakeAndConsents({
      sys,
      sourceAssetId,
      participantIds,
      checkQualityGate: { templateId, provider, modelVersion },
    });
    assertReservationCreatorOrWorker(actor, liveIntake.ownerActorId, now, "B18 cost reservation");

    // Enforce B17 risk circuits closed before reserving compute!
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
      if (circuitEnv !== undefined && circuitEnv.data.status === "open") {
        throw new DomainError(
          "DEPENDENCY_UNAVAILABLE",
          `B17_RISK_CIRCUIT_OPEN: '${scopeKind}:${scopeId}' is circuit-broken by B17 content safety`,
          { httpStatus: 503 },
        );
      }
    }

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

        // Snapshot current scope counters, evaluate decision, and apply atomic CAS debits with rollback on concurrent breach!
        const currentStates: B18ScopeQuotaUsageState[] = [];
        for (const t of scopeTargets) {
          const cntId = `${t.scopeKind}::${t.scopeId}::${dayKey}`;
          const cntEnv = await tryGetRecord(this.runtime, sys, B18_QUOTA_COUNTERS_COLLECTION, cntId);
          currentStates.push({
            scopeKind: t.scopeKind,
            scopeId: t.scopeId,
            activeConcurrent:
              typeof cntEnv?.data.activeConcurrent === "number" ? cntEnv.data.activeConcurrent : 0,
            queuedCount: typeof cntEnv?.data.queuedCount === "number" ? cntEnv.data.queuedCount : 0,
            recentMinuteRequestTimestampsMs: Array.isArray(cntEnv?.data.recentMinuteRequestTimestampsMs)
              ? (cntEnv!.data.recentMinuteRequestTimestampsMs as number[])
              : [],
            consumedAndReservedDailyMinor:
              typeof cntEnv?.data.consumedAndReservedDailyMinor === "number"
                ? cntEnv.data.consumedAndReservedDailyMinor
                : 0,
          });
        }

        const admission = evaluateB18MultiLevelQuota({
          nowMs,
          planTier,
          estimate: primaryEstimate,
          degradedEstimate,
          allowCompliantDegradation,
          limits,
          states: currentStates,
          ...(freePreviewGuard === undefined ? {} : { freePreviewGuard }),
        });

        if (admission.decision === "rejected_hard_cap") {
          throw new B18CommittedRejectionError(
            new DomainError(
              "PROCESSING_RESTRICTED",
              `QUOTA_EXCEEDED: B18 multi-level quota rejected reservation (${admission.reasons.join(", ")})`,
              {
                httpStatus: 429,
                retryable: true,
                details: {
                  catalogCode: "QUOTA_EXCEEDED",
                  limitingScopes: [...admission.limitingScopes],
                  reasons: [...admission.reasons],
                },
              },
            ),
          );
        }

        const effectiveEstimate = admission.effectiveEstimate;
        const isQueued =
          admission.decision === "queued_backpressure" || admission.queuePosition !== null;
        const concurrencyDebit = isQueued ? 0 : 1;
        const queuedDebit = isQueued ? 1 : 0;

        const appliedDebits: B18ScopeDebitReceipt[] = [];
        let fpUserDebited = false;

        try {
          if (planTier === "free_preview" && fpUserCounterId !== null && fpDeviceCounterId !== null) {
            await this.mutateCounterCas(
              sys,
              B18_FREE_PREVIEW_USAGE_COLLECTION,
              fpDeviceCounterId,
              (cur) => {
                const countUsed = typeof cur?.countUsed === "number" ? cur.countUsed : 0;
                if (countUsed >= fpConfig.maxFreePreviewHourlyBurstCount) {
                  throw new B18CommittedRejectionError(
                    new DomainError(
                      "PROCESSING_RESTRICTED",
                      "QUOTA_EXCEEDED: FREE_PREVIEW_ANTI_ABUSE_BURST_EXCEEDED",
                      { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                    ),
                  );
                }
                return { countUsed: countUsed + 1, updatedAt: nowIso };
              },
            );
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
                  throw new B18CommittedRejectionError(
                    new DomainError(
                      "PROCESSING_RESTRICTED",
                      "QUOTA_EXCEEDED: FREE_PREVIEW_HARD_BUDGET_EXCEEDED",
                      { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                    ),
                  );
                }
                return {
                  minorUsed: minorUsed + effectiveEstimate.totalReservedDirectCostMinor,
                  countUsed: countUsed + 1,
                  updatedAt: nowIso,
                };
              },
            );
            fpUserDebited = true;
          }

          for (const limit of limits) {
            const counterId = `${limit.scopeKind}::${limit.scopeId}::${dayKey}`;
            await this.mutateCounterCas(
              sys,
              B18_QUOTA_COUNTERS_COLLECTION,
              counterId,
              (cur) => {
                const curActive = typeof cur?.activeConcurrent === "number" ? cur.activeConcurrent : 0;
                const curQueued = typeof cur?.queuedCount === "number" ? cur.queuedCount : 0;
                const curMinor =
                  typeof cur?.consumedAndReservedDailyMinor === "number"
                    ? cur.consumedAndReservedDailyMinor
                    : 0;
                const curWindow = Array.isArray(cur?.recentMinuteRequestTimestampsMs)
                  ? (cur!.recentMinuteRequestTimestampsMs as number[]).filter((ts) => nowMs - ts < 60_000)
                  : [];

                if (curMinor + effectiveEstimate.totalReservedDirectCostMinor > limit.dailyBudgetMinor) {
                  throw new B18CommittedRejectionError(
                    new DomainError(
                      "PROCESSING_RESTRICTED",
                      `QUOTA_EXCEEDED: daily budget exceeded on '${limit.scopeKind}:${limit.scopeId}'`,
                      { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                    ),
                  );
                }
                if (queuedDebit > 0 && curQueued + queuedDebit > limit.maxQueueDepth) {
                  throw new B18CommittedRejectionError(
                    new DomainError(
                      "PROCESSING_RESTRICTED",
                      `QUOTA_EXCEEDED: queue depth exceeded on '${limit.scopeKind}:${limit.scopeId}'`,
                      { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
                    ),
                  );
                }

                return {
                  scopeKind: limit.scopeKind,
                  scopeId: limit.scopeId,
                  dayKey,
                  activeConcurrent: curActive + concurrencyDebit,
                  queuedCount: curQueued + queuedDebit,
                  consumedAndReservedDailyMinor:
                    curMinor + effectiveEstimate.totalReservedDirectCostMinor,
                  recentMinuteRequestTimestampsMs: [...curWindow, nowMs],
                  updatedAt: nowIso,
                };
              },
            );
            appliedDebits.push({
              counterId,
              scopeKind: limit.scopeKind,
              scopeId: limit.scopeId,
              reservedMinor: effectiveEstimate.totalReservedDirectCostMinor,
              concurrencyDebited: concurrencyDebit,
              queuedDebited: queuedDebit,
            });
          }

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
            status: isQueued ? "queued_backpressure" : "active_reserved",
            admissionDecision: admission.decision,
            requestedResolutionTier: resolutionTier,
            degradedFromResolutionTier: admission.degradedFromResolutionTier,
            queuePosition: admission.queuePosition,
            estimatedQueueWaitMs: admission.estimatedQueueWaitMs,
            limitingScopes: admission.limitingScopes,
            admissionReasons: admission.reasons,
            estimate: effectiveEstimate,
            currency: effectiveEstimate.currency,
            reservedDirectCostMinor: effectiveEstimate.totalReservedDirectCostMinor,
            actualConsumedMinor: 0,
            releasedMinorOnCancelOrSettle: 0,
            stepRecordIds: [],
            debitedScopes: appliedDebits,
            freePreviewUserCounterId: fpUserDebited ? fpUserCounterId : null,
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
            idempotencyKey: `b18-res-create:${reservationId}:${idempotencyKey}`,
          });

          await this.runtime.appendAudit(sys, {
            action: "cost.b18.reservation_created",
            resourceType: "b18_reservation",
            resourceId: reservationId,
            details: {
              ownerActorId: liveIntake.ownerActorId,
              planTier,
              admissionDecision: admission.decision,
              currency: effectiveEstimate.currency,
              reservedDirectCostMinor: effectiveEstimate.totalReservedDirectCostMinor,
              provider,
              modelVersion,
            },
          });

          return reservation;
        } catch (error) {
          // Rollback any partially applied counter debits on concurrent breach or create collision!
          for (const d of appliedDebits) {
            await this.mutateCounterCas(sys, B18_QUOTA_COUNTERS_COLLECTION, d.counterId, (cur) => ({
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
                  : 0) - d.reservedMinor,
              ),
              updatedAt: nowIso,
            }));
          }
          if (fpUserDebited && fpUserCounterId !== null) {
            await this.mutateCounterCas(
              sys,
              B18_FREE_PREVIEW_USAGE_COLLECTION,
              fpUserCounterId,
              (cur) => ({
                minorUsed: Math.max(
                  0,
                  (typeof cur?.minorUsed === "number" ? cur.minorUsed : 0) -
                    effectiveEstimate.totalReservedDirectCostMinor,
                ),
                countUsed: Math.max(0, (typeof cur?.countUsed === "number" ? cur.countUsed : 0) - 1),
                updatedAt: nowIso,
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
    assertReservationCreatorOrWorker(actor, preRec.ownerActorId, now, "B18 reservation cancellation");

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

        // Atomically transition reservation status FIRST with expectedVersion so at most ONE caller wins!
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
          }));
        }

        if (latest.freePreviewUserCounterId !== null && unconsumedReleaseMinor > 0) {
          const releaseCount = latest.actualConsumedMinor === 0 ? 1 : 0;
          await this.mutateCounterCas(
            sys,
            B18_FREE_PREVIEW_USAGE_COLLECTION,
            latest.freePreviewUserCounterId,
            (cur) => ({
              minorUsed: Math.max(
                0,
                (typeof cur?.minorUsed === "number" ? cur.minorUsed : 0) - unconsumedReleaseMinor,
              ),
              countUsed: Math.max(
                0,
                (typeof cur?.countUsed === "number" ? cur.countUsed : 0) - releaseCount,
              ),
              updatedAt: nowIso,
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
    const preRes = preEnv.data as unknown as B18ReservationRecord;
    assertReservationCreatorOrWorker(actor, preRes.ownerActorId, now, "B18 step usage recording");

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
          const latestEnv = await this.runtime.getRecord<JsonObject>(
            sys,
            B18_RESERVATIONS_COLLECTION,
            reservationId,
          );
          const latest = latestEnv.data as unknown as B18ReservationRecord;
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

          const nowIso = now.toISOString();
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
              idempotencyKey: `b18-step-create:${stepRecordId}:${idempotencyKey}`,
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
    const preRes = preEnv.data as unknown as B18ReservationRecord;
    assertReservationCreatorOrWorker(actor, preRes.ownerActorId, now, "B18 reservation settlement");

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

        // CAS-transition reservation to settled FIRST so concurrent cancel/settle cannot race!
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
          }));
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
          idempotencyKey: `b18-settle-create:${settlementId}:${idempotencyKey}`,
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
    const preSettle = preEnv.data as unknown as B18SettlementRecord;
    assertReservationCreatorOrWorker(actor, preSettle.ownerActorId, now, "B18 order refund attribution");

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
    const body = asPlainObject(rawBody, "putSafeCacheInput");
    assertB18ClosedObjectKeys(
      body,
      [
        "sourceAssetId",
        "participantIds",
        "artifactStage",
        "modelVersion",
        "templateId",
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

    const sourceAssetId = requireB18Identifier(body.sourceAssetId, "sourceAssetId");
    if (!Array.isArray(body.participantIds) || body.participantIds.length === 0 || body.participantIds.length > 16) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must be a non-empty array of <= 16 IDs");
    }
    const participantIds = [
      ...new Set(body.participantIds.map((p, i) => requireB18Identifier(p, `participantIds[${i}]`))),
    ];
    const artifactStage: B18SafeCacheStage = parseB18SafeCacheStage(body.artifactStage, "artifactStage");
    const modelVersion = requireB18Identifier(body.modelVersion, "modelVersion");
    const templateId = requireB18Identifier(body.templateId, "templateId");
    const policyVersion = parseB18PolicyVersion(body.policyVersion);
    const artifactSha256 = requireB18Sha256(body.artifactSha256, "artifactSha256");
    const objectKey = requireSafeText(body.objectKey, "objectKey", 8, 256);
    if (/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/iu.test(objectKey)) {
      throw new DomainError("VALIDATION_FAILED", "objectKey must be content-addressed and free of PII");
    }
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
    });
    assertReservationCreatorOrWorker(actor, liveIntake.ownerActorId, now, "B18 safe intermediate cache write");

    return this.runIdempotentAction(
      sys,
      actor.actorId,
      `putSafeCache:${sourceAssetId}:${artifactStage}:${modelVersion}:${templateId}`,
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
          modelVersion,
          templateId,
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
            idempotencyKey: `b18-cache-put:${derived.cacheKey}:${idempotencyKey}`,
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
            idempotencyKey: `b18-cache-upd:${derived.cacheKey}:v${existing.version}:${idempotencyKey}`,
          });
        }

        await this.runtime.appendAudit(sys, {
          action: "cost.b18.safe_cache_stored",
          resourceType: "b18_safe_cache",
          resourceId: derived.cacheKey,
          details: {
            artifactStage,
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
        });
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
        "sourceAssetId",
        "participantIds",
        "artifactStage",
        "modelVersion",
        "templateId",
        "policyVersion",
        "extraSafeParams",
        "requestedCacheKey",
      ],
      "lookupSafeCacheInput",
    );

    const sourceAssetId = requireB18Identifier(body.sourceAssetId, "sourceAssetId");
    if (!Array.isArray(body.participantIds) || body.participantIds.length === 0 || body.participantIds.length > 16) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must be a non-empty array of <= 16 IDs");
    }
    const participantIds = [
      ...new Set(body.participantIds.map((p, i) => requireB18Identifier(p, `participantIds[${i}]`))),
    ];
    const artifactStage = parseB18SafeCacheStage(body.artifactStage, "artifactStage");
    const modelVersion = requireB18Identifier(body.modelVersion, "modelVersion");
    const templateId = requireB18Identifier(body.templateId, "templateId");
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

    // Resolve caller's authorized subject identity: consumer callers may ONLY resolve their own actor.actorId!
    const expectedSubjectOwner = actor.roles.includes("consumer") ? actor.actorId : undefined;
    let liveIntake: Awaited<ReturnType<typeof this.verifyLiveIntakeAndConsents>>;
    try {
      liveIntake = await this.verifyLiveIntakeAndConsents({
        sys,
        sourceAssetId,
        participantIds,
        ...(expectedSubjectOwner === undefined ? {} : { expectedOwnerActorId: expectedSubjectOwner }),
      });
    } catch (error) {
      if (
        error instanceof DomainError &&
        ["CONSENT_REQUIRED", "CONSENT_WITHDRAWN", "PROCESSING_RESTRICTED", "TENANT_SCOPE_MISMATCH", "VALIDATION_FAILED"].includes(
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

    assertReservationCreatorOrWorker(actor, liveIntake.ownerActorId, now, "B18 safe intermediate cache lookup");

    const pepper = await this.ensureTenantCacheSecret(sys);
    const expectedIdentity = deriveB18SafeCacheKey({
      cachePepperSecret: pepper,
      tenantId: actor.tenantId,
      ownerActorId: liveIntake.ownerActorId,
      participantIds,
      activeConsentSignatures: liveIntake.activeConsentSignatures,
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

    // Re-verify stored record's own sourceAssetId is also not deleted under B05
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
    assertCostAdminGovernance(actor, now, "B18 route profile configuration");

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
            idempotencyKey: `b18-route-create:${routeId}:${idempotencyKey}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B18_ROUTE_PROFILES_COLLECTION,
            id: routeId,
            expectedVersion: existingEnv.version,
            ownerActorId: null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b18-route-upd:${routeId}:v${existingEnv.version}:${idempotencyKey}`,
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
    const canRecord = actor.roles.some((r) =>
      ["platform_admin", "finance_ops", "service_account", "media_worker"].includes(r),
    );
    if (!canRecord) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only platform_admin, finance_ops, service_account, or media_worker may record B18 route telemetry",
      );
    }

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
              idempotencyKey: `b18-route-tel:${routeId}:v${env.version}:${idempotencyKey}`,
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
    const minResolutionTierFloor = parseB18ResolutionTier(
      body.minResolutionTierFloor ?? "standard_1024",
      "minResolutionTierFloor",
    );
    const requiredQualityFloor = Number(body.requiredQualityFloor ?? 0.85);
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
    });
    assertReservationCreatorOrWorker(actor, liveIntake.ownerActorId, now, "B18 route selection");

    // Check template/channel B17 safety circuits first
    const [tplCircuit, chCircuit] = await Promise.all([
      tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, `template:${templateId}`),
      tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, `channel:${channel}`),
    ]);
    const globalTemplateOrChannelBlocked =
      tplCircuit?.data.status === "open" || chCircuit?.data.status === "open";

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
        globalTemplateOrChannelBlocked || modelCircuitEnv?.data.status === "open";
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
