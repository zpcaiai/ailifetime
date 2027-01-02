import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MAX_STEP_UP_TTL_MS,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import { B15_REMEDIATIONS_COLLECTION } from "./b15-quality-remediation-gate.js";
import { B17_RISK_CIRCUITS_COLLECTION } from "./b17-safety-provenance-service.js";
import {
  B18_QUOTA_POLICIES_COLLECTION,
  B18_RESERVATIONS_COLLECTION,
  B18_SETTLEMENTS_COLLECTION,
} from "./b18-cost-quota-cache-service.js";
import { B44_RELEASE_DECISIONS_COLLECTION } from "./b44-privacy-security-compliance-service.js";
import { GENERATION_JOBS_COLLECTION } from "./generation-job-api.js";
import { PHOTO_PURCHASE_COLLECTION } from "./photo-purchases.js";
import {
  B45_ALLOWED_METRIC_TAG_KEYS,
  B45_DEFAULT_MAX_DISTINCT_TAG_VALUES,
  B45_DEGRADATION_TIERS,
  B45_OVERFLOW_TAG_BUCKET,
  B45_SERVICE_JOURNEYS,
  B45_SIGNAL_KINDS,
  B45_SUPPORTED_POLICY_VERSIONS,
  B45_USER_IMPACT_LEVELS,
  assertB45ClosedObjectKeys,
  b45Sha256,
  buildB45UnifiedOperationsDashboard,
  evaluateB45AlertRoutingAndSuppression,
  evaluateB45CapacityAndSafeDegradationPlan,
  evaluateB45ServiceSloAndErrorBudget,
  optionalB45Identifier,
  parseB45PolicyVersion,
  parseB45ServiceJourney,
  requireB45IdempotencyKey,
  requireB45Identifier,
  requireB45Sha256,
  requireB45StrictBoolean,
  requireB45UtcIso,
  scrubB45OperationalText,
  validateAndScrubB45TelemetryEnvelope,
  validateB45HttpsRunbookUrl,
  type B45AlertCandidateInput,
  type B45CapacityAndDegradationPlan,
  type B45RecentDeploymentDescriptor,
  type B45RoutedAlertDecision,
  type B45RunbookDescriptor,
  type B45ServiceJourney,
  type B45ServiceSloSpec,
  type B45SignalKind,
  type B45SloEvaluationResult,
  type B45UnifiedOperationsDashboard,
  type B45UserImpactLevel,
  type B45ValidatedTelemetryEnvelope,
} from "./b45-observability-slo-cost-engine.js";

export const B45_BACKEND_HEALTH_COLLECTION = "observability.b45-backend-health";
export const B45_TELEMETRY_EVENTS_COLLECTION = "observability.b45-telemetry-events";
export const B45_OUTAGE_SPOOL_COLLECTION = "observability.b45-outage-spool";
export const B45_SPOOL_OVERFLOW_COUNTERS_COLLECTION = "observability.b45-spool-overflow-counters";
export const B45_TAG_CARDINALITY_COLLECTION = "observability.b45-tag-cardinality";
export const B45_SLO_SPECS_COLLECTION = "observability.b45-slo-specs";
export const B45_RUNBOOKS_COLLECTION = "observability.b45-runbooks";
export const B45_DEPLOYMENTS_COLLECTION = "observability.b45-deployments";
export const B45_ALERTS_COLLECTION = "observability.b45-alerts";
export const B45_CAPACITY_PLANS_COLLECTION = "observability.b45-capacity-plans";
export const B45_ACTIONS_COLLECTION = "observability.b45-actions";

export const B45_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B45_BACKEND_HEALTH_COLLECTION,
  B45_TELEMETRY_EVENTS_COLLECTION,
  B45_OUTAGE_SPOOL_COLLECTION,
  B45_SPOOL_OVERFLOW_COUNTERS_COLLECTION,
  B45_TAG_CARDINALITY_COLLECTION,
  B45_SLO_SPECS_COLLECTION,
  B45_RUNBOOKS_COLLECTION,
  B45_DEPLOYMENTS_COLLECTION,
  B45_ALERTS_COLLECTION,
  B45_CAPACITY_PLANS_COLLECTION,
  B45_ACTIONS_COLLECTION,
]);

export const ALLOWED_B45_PURPOSES: ReadonlySet<string> = new Set([
  "product_operation",
  "compliance_audit",
  "finance_operations",
  "partner_control",
  "partner_contract_execution",
  "customer_support",
]);

const INTERNAL_OPS_MUTATION_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "finance_operator",
  "service_account",
]);

const INTERNAL_OPS_READ_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "finance_operator",
  "privacy_officer",
  "moderator",
  "support_agent",
  "auditor",
  "service_account",
]);

const PARTNER_SCOPED_B45_ROLES: ReadonlySet<string> = new Set([
  "partner_admin",
  "partner_employee",
]);

const FORBIDDEN_CONSUMER_OR_STORE_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "guardian",
  "household_admin",
  "studio_operator",
]);

const DEFAULT_OUTAGE_SPOOL_CAPACITY = 128;
const MAX_CAS_RETRIES = 6;
const STALE_CLAIM_TTL_MS = 15_000;

const DEFAULT_JOURNEY_SLO_TARGETS: Readonly<
  Record<
    B45ServiceJourney,
    {
      readonly targetAvailabilityRatio: number;
      readonly targetLatencyP95Ms: number;
      readonly targetQualityPassRatio: number;
    }
  >
> = Object.freeze({
  upload: { targetAvailabilityRatio: 0.995, targetLatencyP95Ms: 1_500, targetQualityPassRatio: 0.98 },
  generation: { targetAvailabilityRatio: 0.99, targetLatencyP95Ms: 4_000, targetQualityPassRatio: 0.95 },
  payment: { targetAvailabilityRatio: 0.999, targetLatencyP95Ms: 1_200, targetQualityPassRatio: 0.999 },
  download: { targetAvailabilityRatio: 0.995, targetLatencyP95Ms: 1_200, targetQualityPassRatio: 0.99 },
  partner_api: { targetAvailabilityRatio: 0.995, targetLatencyP95Ms: 1_000, targetQualityPassRatio: 0.98 },
  deletion: { targetAvailabilityRatio: 0.999, targetLatencyP95Ms: 2_000, targetQualityPassRatio: 1.0 },
  printing: { targetAvailabilityRatio: 0.99, targetLatencyP95Ms: 3_000, targetQualityPassRatio: 0.97 },
  dialogue: { targetAvailabilityRatio: 0.995, targetLatencyP95Ms: 1_800, targetQualityPassRatio: 0.98 },
});

export interface B45BackendHealthRecord {
  readonly sinkId: "primary_otel_pipeline";
  readonly tenantId: string;
  readonly status: "healthy" | "outage";
  readonly maxSpoolCapacity: number;
  readonly reason: string;
  readonly caseTicketId: string;
  readonly updatedByActorId: string;
  readonly updatedAt: string;
}

export interface B45TelemetryIngestReceipt {
  readonly event: B45ValidatedTelemetryEnvelope;
  readonly storageDisposition: "persisted_primary" | "buffered_in_outage_spool";
  readonly backendStatus: "healthy" | "outage";
  readonly evictedOldestSpoolCount: number;
}

export interface B45OutageSpoolFlushReceipt {
  readonly flushedAt: string;
  readonly flushedCount: number;
  readonly duplicateSkippedCount: number;
  readonly preservedOverflowCounterEventsCount: number;
  readonly remainingSpoolCount: number;
}

export interface B45PartnerIsolatedSloReport {
  readonly generatedAtIso: string;
  readonly tenantId: string;
  readonly scopeKind: "partner_contract_isolated" | "platform_wide";
  readonly partnerId: string | null;
  readonly contractId: string | null;
  readonly contractBoundaryEnforced: true;
  readonly crossPartnerDataExcluded: true;
  readonly evaluations: readonly B45SloEvaluationResult[];
  readonly bufferedOutageEventsIncludedCount: number;
}

export interface B45PublicDashboardView
  extends Omit<B45UnifiedOperationsDashboard, "costPerGeneration" | "settlementAnomalies"> {
  readonly costPerGeneration:
    | B45UnifiedOperationsDashboard["costPerGeneration"]
    | {
        readonly completedGenerationsCount: number;
        readonly internalPlatformWholesaleCostRedactedForPartner: true;
      };
  readonly settlementAnomalies:
    | B45UnifiedOperationsDashboard["settlementAnomalies"]
    | {
        readonly partnerAnomalyCount: number;
        readonly anomalyStatus: B45UnifiedOperationsDashboard["settlementAnomalies"]["anomalyStatus"];
        readonly internalCrossPartnerDriftRedacted: true;
      };
  readonly latestB44ComplianceGatePassed: boolean | null;
}

export interface B45RunbookAndDeploymentReceipt {
  readonly runbook: B45RunbookDescriptor | null;
  readonly deployment: B45RecentDeploymentDescriptor | null;
  readonly updatedAt: string;
}

export interface B45AlertEvaluationReceipt {
  readonly evaluationId: string;
  readonly evaluatedAtIso: string;
  readonly decisions: readonly B45RoutedAlertDecision[];
  readonly firedOrEscalatedCount: number;
  readonly deduplicatedCount: number;
  readonly suppressedCount: number;
  readonly autoResolvedCount: number;
}

export interface B45AlertResolutionReceipt {
  readonly alertId: string;
  readonly dedupFingerprintSha256: string;
  readonly status: "resolved";
  readonly resolutionNote: string;
  readonly resolvedByActorId: string;
  readonly resolvedAtIso: string;
}

export interface B45CapacityPlanRecord {
  readonly planId: string;
  readonly tenantId: string;
  readonly plan: B45CapacityAndDegradationPlan;
  readonly reason: string;
  readonly caseTicketId: string;
  readonly createdByActorId: string;
  readonly createdAt: string;
}

interface StoredB45SpoolOverflowCounters {
  readonly journey: B45ServiceJourney;
  readonly partnerId: string | null;
  readonly contractId: string | null;
  readonly totalRequests: number;
  readonly successfulRequests: number;
  readonly latencyGoodRequests: number;
  readonly qualityEvaluatedCount: number;
  readonly qualityPassedCount: number;
  readonly providerErrorCount: number;
  readonly totalCostMinor: number;
  readonly lastUpdatedAtIso?: string;
}

interface StoredB45ActionEnvelope {
  readonly actionId: string;
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly status: "in_progress" | "completed" | "failed";
  readonly claimNonce: string;
  readonly metadata: JsonObject;
  readonly startedAt: string;
  readonly updatedAt: string;
}

function systemActor(tenantId: string, requestId?: string): ActorContext {
  return {
    actorId: "system:b45-observability-slo-cost",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*"],
    purpose: "product_operation",
    requestId: requestId ?? `req-b45-${randomUUID()}`,
    stepUp: true,
  };
}

function actorIsInternalOpsReader(actor: ActorContext): boolean {
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  return (
    actor.identityKind === "service_account" ||
    roles.some((r) => INTERNAL_OPS_READ_ROLES.has(r))
  );
}

function actorIsInternalOpsMutator(actor: ActorContext): boolean {
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  if (roles.includes("auditor") && !roles.some((r) => INTERNAL_OPS_MUTATION_ROLES.has(r))) {
    return false;
  }
  return (
    actor.identityKind === "service_account" ||
    roles.some((r) => INTERNAL_OPS_MUTATION_ROLES.has(r))
  );
}

function actorIsPartnerScopedPrincipal(actor: ActorContext): boolean {
  if (actorIsInternalOpsReader(actor)) return false;
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  return roles.some((r) => PARTNER_SCOPED_B45_ROLES.has(r));
}

export function assertAuthenticatedB45Actor(
  actor: ActorContext,
  accessMode: "read" | "telemetry_ingest" | "admin_mutate",
  nowMs?: number,
): { readonly isPartnerScoped: boolean; readonly boundPartnerId: string | null } {
  if (!actor.actorId || !actor.tenantId || actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B45 observability, SLO, capacity, or cost operations",
    );
  }
  if (!ALLOWED_B45_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted on B45 observability and SLO operations`,
    );
  }
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  const isInternalRead = actorIsInternalOpsReader(actor);
  const isInternalMutate = actorIsInternalOpsMutator(actor);
  const isPartner = actorIsPartnerScopedPrincipal(actor);

  if (!isInternalRead && !isPartner) {
    if (roles.some((r) => FORBIDDEN_CONSUMER_OR_STORE_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Consumer, guardian, or studio-operator roles cannot access B45 platform/partner SLO & FinOps endpoints",
      );
    }
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Caller role lacks B45 observability and SLO operations authority",
    );
  }

  let boundPartnerId: string | null = null;
  if (isPartner) {
    if (typeof actor.partnerId !== "string" || actor.partnerId.trim().length === 0) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "B45 Constraint 2: Partner-scoped principal requires a server-authenticated partnerId binding",
        { details: { reasonCode: "PARTNER_CONTEXT_BINDING_REQUIRED" } },
      );
    }
    boundPartnerId = requireB45Identifier(actor.partnerId, "actor.partnerId");
  }

  if (accessMode === "admin_mutate") {
    if (!isInternalMutate) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only internal platform_admin, finance_operator, or service_account principals may mutate B45 SLO, alert, runbook, or capacity configurations",
      );
    }
    if (actor.identityKind !== "service_account") {
      if (actor.stepUp !== true) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Step-up authentication is required for B45 operational governance mutations",
          { details: { reasonCode: "STEP_UP_REQUIRED" } },
        );
      }
      if (nowMs !== undefined) {
        if (typeof actor.stepUpExpiresAt === "string") {
          const expMs = Date.parse(actor.stepUpExpiresAt);
          if (!Number.isFinite(expMs) || expMs <= nowMs) {
            throw new DomainError("AUTH_FORBIDDEN", "Step-up authentication has expired");
          }
        }
        if (typeof actor.stepUpIssuedAt === "string") {
          const issMs = Date.parse(actor.stepUpIssuedAt);
          if (!Number.isFinite(issMs) || nowMs - issMs > MAX_STEP_UP_TTL_MS) {
            throw new DomainError("AUTH_FORBIDDEN", "Step-up session exceeded maximum TTL");
          }
        }
      }
    }
  } else if (accessMode === "telemetry_ingest") {
    if (!isInternalMutate && !isPartner) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Read-only roles (such as auditor or support_agent) cannot ingest B45 telemetry mutations",
      );
    }
  }

  return Object.freeze({ isPartnerScoped: isPartner, boundPartnerId });
}

function requireAdminReasonAndTicket(
  actor: ActorContext,
  obj: Record<string, unknown>,
  label: string,
): { readonly reason: string; readonly caseTicketId: string } {
  const rawReason = obj.reason;
  const rawTicket = obj.caseTicketId;
  if (actor.identityKind === "service_account") {
    const scrubbedReason =
      typeof rawReason === "string" && rawReason.trim().length >= 4
        ? scrubB45OperationalText(rawReason, "reason", { minLength: 4, maxLength: 240 })
        : `Automated ${label}`;
    return {
      reason: scrubbedReason,
      caseTicketId:
        typeof rawTicket === "string" && rawTicket.trim().length > 0
          ? requireB45Identifier(rawTicket, "caseTicketId")
          : "SVC-AUTO-B45",
    };
  }
  const reason = scrubB45OperationalText(rawReason, "reason", {
    minLength: 6,
    maxLength: 240,
  });
  const caseTicketId = requireB45Identifier(rawTicket, "caseTicketId");
  return { reason, caseTicketId };
}

async function tryGetRecord<T extends JsonObject>(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope<T> | undefined> {
  try {
    const rec = (await runtime.getRecord(actor, collection, id)) as RecordEnvelope<T>;
    if (rec.deletedAt !== null) return undefined;
    return rec;
  } catch (err) {
    if (err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND") {
      return undefined;
    }
    throw err;
  }
}

export class B45ObservabilitySloCostService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly clock: () => Date;

  constructor(
    runtime: LifeTimeMachineRuntimePort,
    options: { readonly now?: () => Date } = {},
  ) {
    this.runtime = runtime;
    this.clock = options.now ?? (() => new Date());
  }

  getPolicyDescriptor(actor?: ActorContext): JsonObject {
    if (actor !== undefined) {
      assertAuthenticatedB45Actor(actor, "read", this.clock().getTime());
    }
    return Object.freeze({
      batchId: "B45",
      supportedPolicyVersions: [...B45_SUPPORTED_POLICY_VERSIONS],
      serviceJourneys: [...B45_SERVICE_JOURNEYS],
      signalKinds: [...B45_SIGNAL_KINDS],
      userImpactLevels: [...B45_USER_IMPACT_LEVELS],
      degradationTiers: [...B45_DEGRADATION_TIERS],
      allowedMetricTagKeys: [...B45_ALLOWED_METRIC_TAG_KEYS],
      overflowTagBucket: B45_OVERFLOW_TAG_BUCKET,
      defaultMaxDistinctTagValues: B45_DEFAULT_MAX_DISTINCT_TAG_VALUES,
      invariants: Object.freeze({
        unifiedCorrelationContextEnforced: true,
        zeroRawPhotosPromptsDialoguesOrPaymentSecretsInTelemetry: true,
        partnerContractBoundaryIsolatedSloReports: true,
        eightJourneySliSloErrorBudgetAndSilentQualityDropDetection: true,
        eightDimensionUnifiedOperationsAndFinOpsDashboard: true,
        highPriorityAlertsRequireHttpsRunbookAndRecentDeployment: true,
        sixDomainCapacityModelNeverDisablesSafetyConsentOrAiLabels: true,
        telemetryBackendOutageResilientLocalRingSpoolRecovery: true,
      }),
    }) as unknown as JsonObject;
  }

  private async scanAllInCollection<T>(
    sys: ActorContext,
    collection: string,
    predicate: (data: T, env: RecordEnvelope<JsonObject>) => boolean,
  ): Promise<readonly RecordEnvelope<JsonObject>[]> {
    const matched: RecordEnvelope<JsonObject>[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage(sys, {
        collection,
        limit: 200,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        if (predicate(rec.data as unknown as T, rec)) {
          matched.push(rec);
        }
      }
      if (!page.nextCursor) break;
      if (seenCursors.has(page.nextCursor)) {
        throw new DomainError("INTERNAL_ERROR", `Cursor cycle scanning ${collection}`);
      }
      seenCursors.add(page.nextCursor);
      cursor = page.nextCursor;
    }
    return matched;
  }

  private async upsertDurableRecord(
    sys: ActorContext,
    collection: string,
    id: string,
    ownerActorId: string,
    data: JsonObject,
    idemPrefix: string,
  ): Promise<void> {
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const existing = await tryGetRecord<JsonObject>(this.runtime, sys, collection, id);
      try {
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection,
            id,
            processingPurpose: "product_operation",
            ownerActorId,
            participantIds: [],
            data,
            idempotencyKey: `${idemPrefix}:create:${id}:${randomUUID().slice(0, 8)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection,
            id,
            expectedVersion: existing.version,
            data,
            idempotencyKey: `${idemPrefix}:upd:${id}:v${existing.version}:${randomUUID().slice(0, 8)}`,
          });
        }
        return;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
    throw new DomainError("VERSION_CONFLICT", `Concurrent update conflict on ${collection}/${id}`, {
      retryable: true,
    });
  }

  private computeActionId(actor: ActorContext, actionName: string, idem: string): string {
    return b45Sha256(`${actor.tenantId}\0${actor.actorId}\0${actionName}\0${idem}`);
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: JsonObject;
    readonly onExecute: (actionId: string, nowIso: string) => Promise<T>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idem = requireB45IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = this.computeActionId(params.actor, params.actionName, idem);
    const fingerprintSha256 = b45Sha256({
      actionName: params.actionName,
      actorId: params.actor.actorId,
      payload: params.fingerprintPayload,
    });

    let claimedVersion = 1;
    let claimNonce = "";
    let claimed = false;

    for (let attempt = 0; attempt < 8; attempt += 1) {
      claimNonce = randomUUID();
      const nowIso = this.clock().toISOString();
      const existingEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B45_ACTIONS_COLLECTION,
        actionId,
      );

      if (existingEnv === undefined) {
        const claimData: StoredB45ActionEnvelope = Object.freeze({
          actionId,
          actionName: params.actionName,
          actorId: params.actor.actorId,
          fingerprintSha256,
          status: "in_progress",
          claimNonce,
          metadata: {},
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const created = await this.runtime.createRecord(params.sys, {
            collection: B45_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "product_operation",
            ownerActorId: params.actor.actorId,
            participantIds: [],
            data: claimData as unknown as JsonObject,
            idempotencyKey: `b45-act-claim:${actionId}:${claimNonce}`,
          });
          if (created.replayed || created.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
          claimedVersion = created.value.version;
          claimed = true;
          break;
        } catch (err) {
          if (
            err instanceof DomainError &&
            (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
          ) {
            await delay(15);
            continue;
          }
          throw err;
        }
      } else {
        const stored = existingEnv.data as unknown as StoredB45ActionEnvelope;
        if (
          stored.fingerprintSha256 !== fingerprintSha256 ||
          stored.actionName !== params.actionName
        ) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idem}' was already used with a different B45 request payload`,
          );
        }
        if (stored.status === "completed") {
          return Object.freeze({
            value: stored.metadata.result as unknown as T,
            replayed: true,
          });
        }
        if (stored.status === "in_progress") {
          const startedMs = Date.parse(stored.startedAt);
          if (Number.isFinite(startedMs) && this.clock().getTime() - startedMs < STALE_CLAIM_TTL_MS) {
            await delay(25);
            continue;
          }
        }
        const reclaimData: StoredB45ActionEnvelope = Object.freeze({
          ...stored,
          status: "in_progress",
          claimNonce,
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const updated = await this.runtime.updateRecord(params.sys, {
            collection: B45_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existingEnv.version,
            data: reclaimData as unknown as JsonObject,
            idempotencyKey: `b45-act-reclaim:${actionId}:v${existingEnv.version}:${claimNonce}`,
          });
          if (updated.replayed || updated.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
          claimedVersion = updated.value.version;
          claimed = true;
          break;
        } catch (err) {
          if (
            err instanceof DomainError &&
            (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
          ) {
            await delay(15);
            continue;
          }
          throw err;
        }
      }
    }

    if (!claimed) {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Concurrent B45 idempotent action '${params.actionName}' is still in progress; retry`,
        { retryable: true },
      );
    }

    const execNowIso = this.clock().toISOString();
    try {
      const result = await params.onExecute(actionId, execNowIso);
      const completedData: StoredB45ActionEnvelope = Object.freeze({
        actionId,
        actionName: params.actionName,
        actorId: params.actor.actorId,
        fingerprintSha256,
        status: "completed",
        claimNonce,
        metadata: { result: result as unknown as JsonObject },
        startedAt: execNowIso,
        updatedAt: this.clock().toISOString(),
      });
      await this.runtime.updateRecord(params.sys, {
        collection: B45_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimedVersion,
        data: completedData as unknown as JsonObject,
        idempotencyKey: `b45-act-done:${actionId}:v${claimedVersion}:${claimNonce}`,
      });
      return Object.freeze({ value: result, replayed: false });
    } catch (err) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B45_ACTIONS_COLLECTION,
        actionId,
      );
      if (curEnv !== undefined && curEnv.data.claimNonce === claimNonce) {
        try {
          await this.runtime.updateRecord(params.sys, {
            collection: B45_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: curEnv.version,
            data: {
              ...(curEnv.data as unknown as StoredB45ActionEnvelope),
              status: "failed",
              updatedAt: this.clock().toISOString(),
            } as unknown as JsonObject,
            idempotencyKey: `b45-act-fail:${actionId}:v${curEnv.version}:${claimNonce}`,
          });
        } catch {
          // Best-effort release
        }
      }
      throw err;
    }
  }

  // =========================================================================
  // 1. B45-R01 + Constraint 1 + Negative Cases 1 & 2:
  //    Telemetry Backend Outage State, Unified Scrubber Ingestion & Spool Flush
  // =========================================================================

  private async loadBackendHealth(sys: ActorContext): Promise<{
    readonly status: "healthy" | "outage";
    readonly maxSpoolCapacity: number;
  }> {
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B45_BACKEND_HEALTH_COLLECTION,
      "primary_otel_pipeline",
    );
    if (env === undefined) {
      return { status: "healthy", maxSpoolCapacity: DEFAULT_OUTAGE_SPOOL_CAPACITY };
    }
    const rec = env.data as unknown as B45BackendHealthRecord;
    return {
      status: rec.status === "outage" ? "outage" : "healthy",
      maxSpoolCapacity: Math.max(4, Math.min(2048, rec.maxSpoolCapacity || DEFAULT_OUTAGE_SPOOL_CAPACITY)),
    };
  }

  async setTelemetryBackendHealth(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B45BackendHealthRecord; readonly replayed: boolean }> {
    assertAuthenticatedB45Actor(actor, "admin_mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB45ClosedObjectKeys(
      rawPayload,
      ["status", "maxSpoolCapacity", "reason", "caseTicketId"],
      "setTelemetryBackendHealth",
    );
    if (obj.status !== "healthy" && obj.status !== "outage") {
      throw new DomainError("VALIDATION_FAILED", "status must be 'healthy' or 'outage'");
    }
    const maxSpoolCapacity =
      obj.maxSpoolCapacity === undefined ? DEFAULT_OUTAGE_SPOOL_CAPACITY : (obj.maxSpoolCapacity as number);
    if (!Number.isSafeInteger(maxSpoolCapacity) || maxSpoolCapacity < 4 || maxSpoolCapacity > 2048) {
      throw new DomainError("VALIDATION_FAILED", "maxSpoolCapacity must be an integer 4..2048");
    }
    const gov = requireAdminReasonAndTicket(actor, obj, "setTelemetryBackendHealth");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b45.setTelemetryBackendHealth",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const record: B45BackendHealthRecord = Object.freeze({
          sinkId: "primary_otel_pipeline",
          tenantId: actor.tenantId,
          status: obj.status as "healthy" | "outage",
          maxSpoolCapacity,
          reason: gov.reason,
          caseTicketId: gov.caseTicketId,
          updatedByActorId: actor.actorId,
          updatedAt: nowIso,
        });
        await this.upsertDurableRecord(
          sys,
          B45_BACKEND_HEALTH_COLLECTION,
          "primary_otel_pipeline",
          actor.actorId,
          record as unknown as JsonObject,
          "b45-sink-health",
        );
        await this.runtime.appendAudit(sys, {
          action: "b45.telemetry_backend.health_updated",
          resourceType: B45_BACKEND_HEALTH_COLLECTION,
          resourceId: "primary_otel_pipeline",
          details: {
            status: record.status,
            maxSpoolCapacity,
            caseTicketId: gov.caseTicketId,
          },
        });
        return record;
      },
    });
  }

  private async loadDimensionCardinalityMap(
    sys: ActorContext,
  ): Promise<Record<string, Set<string>>> {
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B45_TAG_CARDINALITY_COLLECTION,
      "tenant_metric_dimensions_v1",
    );
    const out: Record<string, Set<string>> = {};
    if (env !== undefined && env.data.dimensions && typeof env.data.dimensions === "object") {
      for (const [k, arr] of Object.entries(env.data.dimensions as Record<string, unknown>)) {
        if (Array.isArray(arr)) {
          out[k] = new Set(arr.filter((x): x is string => typeof x === "string"));
        }
      }
    }
    return out;
  }

  private async recordDimensionCardinalityValues(
    sys: ActorContext,
    metricDimensions: Readonly<Record<string, string>>,
    maxDistinct: number,
  ): Promise<void> {
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const env = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B45_TAG_CARDINALITY_COLLECTION,
        "tenant_metric_dimensions_v1",
      );
      const map: Record<string, Set<string>> = {};
      if (env !== undefined && env.data.dimensions && typeof env.data.dimensions === "object") {
        for (const [k, arr] of Object.entries(env.data.dimensions as Record<string, unknown>)) {
          if (Array.isArray(arr)) {
            map[k] = new Set(arr.filter((x): x is string => typeof x === "string"));
          }
        }
      }
      let mutated = false;
      for (const [k, v] of Object.entries(metricDimensions)) {
        if (v === B45_OVERFLOW_TAG_BUCKET) continue;
        const set = map[k] ?? new Set<string>();
        if (!set.has(v) && set.size < maxDistinct) {
          set.add(v);
          map[k] = set;
          mutated = true;
        }
      }
      if (!mutated && env !== undefined) return;
      const serialized: Record<string, string[]> = {};
      for (const [k, s] of Object.entries(map)) {
        serialized[k] = [...s].sort();
      }
      try {
        if (env === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B45_TAG_CARDINALITY_COLLECTION,
            id: "tenant_metric_dimensions_v1",
            processingPurpose: "product_operation",
            ownerActorId: sys.actorId,
            participantIds: [],
            data: { dimensions: serialized },
            idempotencyKey: `b45-card-init:${randomUUID().slice(0, 8)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B45_TAG_CARDINALITY_COLLECTION,
            id: "tenant_metric_dimensions_v1",
            expectedVersion: env.version,
            data: { dimensions: serialized },
            idempotencyKey: `b45-card-upd:v${env.version}:${randomUUID().slice(0, 8)}`,
          });
        }
        return;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
  }

  private async incrementSpoolOverflowCounter(
    sys: ActorContext,
    evicted: B45ValidatedTelemetryEnvelope,
    latencyTargetMs: number,
  ): Promise<void> {
    const bucketId = b45Sha256({
      journey: evicted.journey,
      partnerId: evicted.correlation.partner_id ?? "__platform__",
      contractId: evicted.correlation.contract_id ?? "__all__",
    }).slice(0, 32);

    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const existing = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B45_SPOOL_OVERFLOW_COUNTERS_COLLECTION,
        bucketId,
      );
      const prev: StoredB45SpoolOverflowCounters =
        existing === undefined
          ? {
              journey: evicted.journey,
              partnerId: evicted.correlation.partner_id,
              contractId: evicted.correlation.contract_id,
              totalRequests: 0,
              successfulRequests: 0,
              latencyGoodRequests: 0,
              qualityEvaluatedCount: 0,
              qualityPassedCount: 0,
              providerErrorCount: 0,
              totalCostMinor: 0,
            }
          : (existing.data as unknown as StoredB45SpoolOverflowCounters);

      const next: StoredB45SpoolOverflowCounters = Object.freeze({
        ...prev,
        totalRequests: prev.totalRequests + 1,
        successfulRequests: prev.successfulRequests + (evicted.outcome !== "error" ? 1 : 0),
        latencyGoodRequests:
          prev.latencyGoodRequests + (evicted.durationMs <= latencyTargetMs ? 1 : 0),
        qualityEvaluatedCount:
          prev.qualityEvaluatedCount + (evicted.qualityEvaluated ? 1 : 0),
        qualityPassedCount:
          prev.qualityPassedCount + (evicted.qualityEvaluated && evicted.qualityPassed ? 1 : 0),
        providerErrorCount: prev.providerErrorCount + (evicted.providerError ? 1 : 0),
        totalCostMinor: prev.totalCostMinor + evicted.costMinor,
        lastUpdatedAtIso: evicted.occurredAtIso,
      });
      try {
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B45_SPOOL_OVERFLOW_COUNTERS_COLLECTION,
            id: bucketId,
            processingPurpose: "product_operation",
            ownerActorId: sys.actorId,
            participantIds: [],
            data: next as unknown as JsonObject,
            idempotencyKey: `b45-ovf-create:${bucketId}:${randomUUID().slice(0, 8)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B45_SPOOL_OVERFLOW_COUNTERS_COLLECTION,
            id: bucketId,
            expectedVersion: existing.version,
            data: next as unknown as JsonObject,
            idempotencyKey: `b45-ovf-upd:${bucketId}:v${existing.version}:${randomUUID().slice(0, 8)}`,
          });
        }
        return;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
  }

  async ingestTelemetryEvent(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B45TelemetryIngestReceipt; readonly replayed: boolean }> {
    const authInfo = assertAuthenticatedB45Actor(
      actor,
      "telemetry_ingest",
      this.clock().getTime(),
    );
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB45ClosedObjectKeys(
      rawPayload,
      [
        "eventId",
        "signalKind",
        "journey",
        "operationName",
        "occurredAtIso",
        "correlation",
        "outcome",
        "httpStatus",
        "durationMs",
        "qualityEvaluated",
        "qualityPassed",
        "qualityScoreBps",
        "providerError",
        "costMinor",
        "summaryMessage",
        "tags",
        "attributes",
        "maxDistinctValuesPerTagKey",
      ],
      "ingestTelemetryEvent",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b45.ingestTelemetryEvent",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const rawCorr = assertB45ClosedObjectKeys(
          obj.correlation,
          [
            "trace_id",
            "workflow_id",
            "job_id",
            "order_id",
            "tenant_id",
            "provider_call_id",
            "partner_id",
            "contract_id",
          ],
          "ingestTelemetryEvent.correlation",
        );

        // Enforce server-authenticated tenant_id & partner_id anti-spoofing!
        const suppliedTenant =
          rawCorr.tenant_id === undefined
            ? actor.tenantId
            : requireB45Identifier(rawCorr.tenant_id, "correlation.tenant_id");
        if (suppliedTenant !== actor.tenantId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Telemetry correlation.tenant_id must match the authenticated tenant",
            { details: { reasonCode: "CROSS_TENANT_TELEMETRY_SPOOFING_FORBIDDEN" } },
          );
        }

        let effectivePartnerId = optionalB45Identifier(
          rawCorr.partner_id,
          "correlation.partner_id",
        );
        if (authInfo.isPartnerScoped) {
          if (effectivePartnerId !== null && effectivePartnerId !== authInfo.boundPartnerId) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `Partner principal '${authInfo.boundPartnerId}' cannot emit telemetry for another partner '${effectivePartnerId}'`,
              { details: { reasonCode: "CROSS_PARTNER_TELEMETRY_SPOOFING_FORBIDDEN" } },
            );
          }
          effectivePartnerId = authInfo.boundPartnerId;
        }

        const effectiveContractId = optionalB45Identifier(
          rawCorr.contract_id,
          "correlation.contract_id",
        );
        if (effectiveContractId !== null) {
          if (effectivePartnerId === null) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "correlation.contract_id requires an explicit correlation.partner_id",
            );
          }
          const boundOwners = await this.discoverBoundPartnersForContract(sys, effectiveContractId);
          for (const existingOwner of boundOwners) {
            if (existingOwner !== effectivePartnerId) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                `B45 Constraint 2: contract_id '${effectiveContractId}' is bound to another partner boundary`,
                { details: { reasonCode: "CROSS_PARTNER_CONTRACT_BINDING_CONFLICT" } },
              );
            }
          }
        }

        const maxDistinct =
          obj.maxDistinctValuesPerTagKey === undefined
            ? B45_DEFAULT_MAX_DISTINCT_TAG_VALUES
            : (obj.maxDistinctValuesPerTagKey as number);
        if (!Number.isSafeInteger(maxDistinct) || maxDistinct < 2 || maxDistinct > 256) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "maxDistinctValuesPerTagKey must be an integer 2..256",
          );
        }

        const existingDimSets = await this.loadDimensionCardinalityMap(sys);

        const envelope = validateAndScrubB45TelemetryEnvelope({
          ...(obj.eventId === undefined ? {} : { eventId: obj.eventId as string }),
          signalKind: obj.signalKind as B45SignalKind,
          journey: obj.journey as B45ServiceJourney,
          operationName: obj.operationName as string,
          occurredAtIso: (obj.occurredAtIso as string | undefined) ?? nowIso,
          correlation: {
            trace_id: rawCorr.trace_id as string,
            workflow_id: (rawCorr.workflow_id as string | null | undefined) ?? null,
            job_id: (rawCorr.job_id as string | null | undefined) ?? null,
            order_id: (rawCorr.order_id as string | null | undefined) ?? null,
            tenant_id: actor.tenantId,
            provider_call_id: (rawCorr.provider_call_id as string | null | undefined) ?? null,
            partner_id: effectivePartnerId,
            contract_id: optionalB45Identifier(rawCorr.contract_id, "correlation.contract_id"),
          },
          outcome: obj.outcome as "ok" | "error" | "degraded",
          ...(obj.httpStatus === undefined ? {} : { httpStatus: obj.httpStatus as number }),
          durationMs: obj.durationMs as number,
          ...(obj.qualityEvaluated === undefined
            ? {}
            : { qualityEvaluated: obj.qualityEvaluated as boolean }),
          ...(obj.qualityPassed === undefined
            ? {}
            : { qualityPassed: obj.qualityPassed as boolean }),
          ...(obj.qualityScoreBps === undefined
            ? {}
            : { qualityScoreBps: obj.qualityScoreBps as number }),
          ...(obj.providerError === undefined
            ? {}
            : { providerError: obj.providerError as boolean }),
          ...(obj.costMinor === undefined ? {} : { costMinor: obj.costMinor as number }),
          ...(obj.summaryMessage === undefined
            ? {}
            : { summaryMessage: obj.summaryMessage as string | null }),
          ...(obj.tags === undefined
            ? {}
            : { tags: obj.tags as Readonly<Record<string, unknown>> }),
          ...(obj.attributes === undefined
            ? {}
            : { attributes: obj.attributes as Readonly<Record<string, unknown>> }),
          maxDistinctValuesPerTagKey: maxDistinct,
          existingDimensionValueSets: existingDimSets,
        });

        await this.recordDimensionCardinalityValues(
          sys,
          envelope.metricDimensions,
          maxDistinct,
        );

        const health = await this.loadBackendHealth(sys);

        if (health.status === "healthy") {
          const existingEv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B45_TELEMETRY_EVENTS_COLLECTION,
            envelope.eventId,
          );
          if (existingEv !== undefined) {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Telemetry event '${envelope.eventId}' already exists`,
            );
          }
          await this.runtime.createRecord(sys, {
            collection: B45_TELEMETRY_EVENTS_COLLECTION,
            id: envelope.eventId,
            processingPurpose: "product_operation",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: envelope as unknown as JsonObject,
            idempotencyKey: `b45-tev-create:${envelope.eventId}`,
          });
          return Object.freeze({
            event: envelope,
            storageDisposition: "persisted_primary",
            backendStatus: "healthy",
            evictedOldestSpoolCount: 0,
          });
        }

        // Negative Case 1: Telemetry backend outage -> buffer safely into bounded local ring-spool!
        const activeSpool = await this.scanAllInCollection<{
          readonly event: B45ValidatedTelemetryEnvelope;
          readonly spooledAt: string;
          readonly flushed: boolean;
        }>(sys, B45_OUTAGE_SPOOL_COLLECTION, (d) => d.flushed !== true);

        let evictedOldestSpoolCount = 0;
        if (activeSpool.length >= health.maxSpoolCapacity) {
          const sortedOldest = [...activeSpool].sort((a, b) =>
            String(a.data.spooledAt).localeCompare(String(b.data.spooledAt)),
          );
          const toEvictCount = activeSpool.length - health.maxSpoolCapacity + 1;
          for (let i = 0; i < toEvictCount; i += 1) {
            const victim = sortedOldest[i]!;
            const victimEv = victim.data.event as unknown as B45ValidatedTelemetryEnvelope;
            await this.incrementSpoolOverflowCounter(
              sys,
              victimEv,
              DEFAULT_JOURNEY_SLO_TARGETS[victimEv.journey].targetLatencyP95Ms,
            );
            await this.runtime.deleteRecord(sys, {
              collection: B45_OUTAGE_SPOOL_COLLECTION,
              id: victim.id,
              expectedVersion: victim.version,
              idempotencyKey: `b45-spool-evict:${victim.id}:v${victim.version}`,
            });
            evictedOldestSpoolCount += 1;
          }
        }

        await this.runtime.createRecord(sys, {
          collection: B45_OUTAGE_SPOOL_COLLECTION,
          id: envelope.eventId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: {
            spoolId: envelope.eventId,
            event: envelope as unknown as JsonObject,
            spooledAt: nowIso,
            flushed: false,
          },
          idempotencyKey: `b45-spool-create:${envelope.eventId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b45.telemetry.spooled_during_outage",
          resourceType: B45_OUTAGE_SPOOL_COLLECTION,
          resourceId: envelope.eventId,
          details: {
            journey: envelope.journey,
            evictedOldestSpoolCount,
          },
        });

        return Object.freeze({
          event: envelope,
          storageDisposition: "buffered_in_outage_spool",
          backendStatus: "outage",
          evictedOldestSpoolCount,
        });
      },
    });
  }

  async flushBufferedTelemetryOutageSpool(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B45OutageSpoolFlushReceipt; readonly replayed: boolean }> {
    assertAuthenticatedB45Actor(actor, "admin_mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    assertB45ClosedObjectKeys(rawPayload ?? {}, [], "flushBufferedTelemetryOutageSpool");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b45.flushBufferedTelemetryOutageSpool",
      idempotencyKeyRaw,
      fingerprintPayload: {},
      onExecute: async (_actionId, nowIso) => {
        const health = await this.loadBackendHealth(sys);
        if (health.status !== "healthy") {
          throw new DomainError(
            "DEPENDENCY_UNAVAILABLE",
            "B45 Negative Case 1: Primary telemetry backend is still in 'outage'; spooled events remain safely retained on disk until backend recovery",
            {
              httpStatus: 503,
              retryable: true,
              details: { reasonCode: "TELEMETRY_BACKEND_STILL_UNAVAILABLE" },
            },
          );
        }

        const spooled = await this.scanAllInCollection<{
          readonly spoolId: string;
          readonly event: B45ValidatedTelemetryEnvelope;
          readonly spooledAt: string;
          readonly flushed: boolean;
        }>(sys, B45_OUTAGE_SPOOL_COLLECTION, (d) => d.flushed !== true);

        const sorted = [...spooled].sort((a, b) =>
          String(a.data.spooledAt).localeCompare(String(b.data.spooledAt)),
        );

        let flushedCount = 0;
        let duplicateSkippedCount = 0;

        for (const item of sorted) {
          const ev = item.data.event as unknown as B45ValidatedTelemetryEnvelope;
          const alreadyPrimary = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B45_TELEMETRY_EVENTS_COLLECTION,
            ev.eventId,
          );
          if (alreadyPrimary === undefined) {
            await this.runtime.createRecord(sys, {
              collection: B45_TELEMETRY_EVENTS_COLLECTION,
              id: ev.eventId,
              processingPurpose: "product_operation",
              ownerActorId: item.ownerActorId ?? actor.actorId,
              participantIds: [],
              data: ev as unknown as JsonObject,
              idempotencyKey: `b45-spool-flush-promote:${ev.eventId}`,
            });
            flushedCount += 1;
          } else {
            duplicateSkippedCount += 1;
          }
          await this.runtime.deleteRecord(sys, {
            collection: B45_OUTAGE_SPOOL_COLLECTION,
            id: item.id,
            expectedVersion: item.version,
            idempotencyKey: `b45-spool-flush-del:${item.id}:v${item.version}`,
          });
        }

        const overflowBuckets = await this.scanAllInCollection<StoredB45SpoolOverflowCounters>(
          sys,
          B45_SPOOL_OVERFLOW_COUNTERS_COLLECTION,
          () => true,
        );
        const preservedOverflowCounterEventsCount = overflowBuckets.reduce(
          (acc, b) =>
            acc + Number((b.data as unknown as StoredB45SpoolOverflowCounters).totalRequests || 0),
          0,
        );

        await this.runtime.appendAudit(sys, {
          action: "b45.telemetry.outage_spool_flushed",
          resourceType: B45_OUTAGE_SPOOL_COLLECTION,
          resourceId: "primary_otel_pipeline",
          details: {
            flushedCount,
            duplicateSkippedCount,
            preservedOverflowCounterEventsCount,
          },
        });

        return Object.freeze({
          flushedAt: nowIso,
          flushedCount,
          duplicateSkippedCount,
          preservedOverflowCounterEventsCount,
          remainingSpoolCount: 0,
        });
      },
    });
  }

  // =========================================================================
  // 2. B45-R02 + Constraint 2 + Negative Case 3:
  //    SLO Specification Management & Partner-Contract-Isolated SLO Reports
  // =========================================================================

  async upsertServiceSloSpec(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B45ServiceSloSpec; readonly replayed: boolean }> {
    assertAuthenticatedB45Actor(actor, "admin_mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB45ClosedObjectKeys(
      rawPayload,
      [
        "objectiveId",
        "journey",
        "partnerId",
        "contractId",
        "targetAvailabilityRatio",
        "targetLatencyP95Ms",
        "targetQualityPassRatio",
        "evaluationWindowMinutes",
        "fastBurnThreshold",
        "slowBurnThreshold",
        "minSampleCount",
        "runbookId",
        "policyVersion",
        "reason",
        "caseTicketId",
      ],
      "upsertServiceSloSpec",
    );

    const gov = requireAdminReasonAndTicket(actor, obj, "upsertServiceSloSpec");
    const journey = parseB45ServiceJourney(obj.journey);
    const partnerId = optionalB45Identifier(obj.partnerId, "partnerId");
    const contractId = optionalB45Identifier(obj.contractId, "contractId");
    if (contractId !== null && partnerId === null) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "contractId requires an explicit partnerId for B45 partner-contract SLO binding",
      );
    }

    const objectiveId =
      obj.objectiveId !== undefined
        ? requireB45Identifier(obj.objectiveId, "objectiveId")
        : `slo_${journey}_${partnerId ?? "platform"}_${contractId ?? "default"}`;

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b45.upsertServiceSloSpec",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async () => {
        // Prevent cross-partner contractId collision!
        if (contractId !== null) {
          const conflictingContractSpecs = await this.scanAllInCollection<B45ServiceSloSpec>(
            sys,
            B45_SLO_SPECS_COLLECTION,
            (d) => d.contractId === contractId && d.partnerId !== partnerId,
          );
          if (conflictingContractSpecs.length > 0) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `B45 Constraint 2: contractId '${contractId}' is already bound to a different partner boundary`,
              { details: { reasonCode: "CROSS_PARTNER_CONTRACT_BINDING_CONFLICT" } },
            );
          }
        }

        const targetAvailabilityRatio = Number(obj.targetAvailabilityRatio);
        const targetLatencyP95Ms = Number(obj.targetLatencyP95Ms);
        const targetQualityPassRatio =
          obj.targetQualityPassRatio === undefined
            ? DEFAULT_JOURNEY_SLO_TARGETS[journey].targetQualityPassRatio
            : Number(obj.targetQualityPassRatio);
        const evaluationWindowMinutes =
          obj.evaluationWindowMinutes === undefined ? 60 : Number(obj.evaluationWindowMinutes);
        const fastBurnThreshold =
          obj.fastBurnThreshold === undefined ? 5 : Number(obj.fastBurnThreshold);
        const slowBurnThreshold =
          obj.slowBurnThreshold === undefined ? 2 : Number(obj.slowBurnThreshold);
        const minSampleCount =
          obj.minSampleCount === undefined ? 5 : Number(obj.minSampleCount);

        if (
          !Number.isSafeInteger(evaluationWindowMinutes) ||
          evaluationWindowMinutes < 1 ||
          evaluationWindowMinutes > 43_200 ||
          !Number.isFinite(fastBurnThreshold) ||
          fastBurnThreshold <= 0 ||
          !Number.isFinite(slowBurnThreshold) ||
          slowBurnThreshold <= 0 ||
          !Number.isSafeInteger(minSampleCount) ||
          minSampleCount < 1
        ) {
          throw new DomainError("VALIDATION_FAILED", "Invalid SLO window, burn rate, or sample threshold");
        }

        const spec: B45ServiceSloSpec = Object.freeze({
          objectiveId,
          journey,
          partnerId,
          contractId,
          targetAvailabilityRatio,
          targetLatencyP95Ms,
          targetQualityPassRatio,
          evaluationWindowMinutes,
          fastBurnThreshold,
          slowBurnThreshold,
          minSampleCount,
          runbookId: requireB45Identifier(obj.runbookId, "runbookId"),
          policyVersion: parseB45PolicyVersion(obj.policyVersion),
        });

        // Dry-run evaluation on empty sample to validate all numeric bounds fail-closed
        evaluateB45ServiceSloAndErrorBudget({
          spec,
          sample: {
            totalRequests: 0,
            successfulRequests: 0,
            latencyGoodRequests: 0,
            latencySamplesMs: [],
            qualityEvaluatedCount: 0,
            qualityPassedCount: 0,
          },
        });

        await this.upsertDurableRecord(
          sys,
          B45_SLO_SPECS_COLLECTION,
          objectiveId,
          actor.actorId,
          spec as unknown as JsonObject,
          "b45-slo-spec",
        );

        await this.runtime.appendAudit(sys, {
          action: "b45.slo.spec_upserted",
          resourceType: B45_SLO_SPECS_COLLECTION,
          resourceId: objectiveId,
          details: {
            journey,
            partnerId,
            contractId,
            targetAvailabilityRatio,
            targetQualityPassRatio,
            caseTicketId: gov.caseTicketId,
          },
        });

        return spec;
      },
    });
  }

  private async discoverBoundPartnersForContract(
    sys: ActorContext,
    contractId: string,
  ): Promise<ReadonlySet<string>> {
    const owners = new Set<string>();
    const specs = await this.scanAllInCollection<B45ServiceSloSpec>(
      sys,
      B45_SLO_SPECS_COLLECTION,
      (d) => d.contractId === contractId && typeof d.partnerId === "string",
    );
    for (const s of specs) {
      owners.add(String((s.data as unknown as B45ServiceSloSpec).partnerId));
    }
    const primaryEvs = await this.scanAllInCollection<B45ValidatedTelemetryEnvelope>(
      sys,
      B45_TELEMETRY_EVENTS_COLLECTION,
      (d) =>
        d.correlation?.contract_id === contractId &&
        typeof d.correlation?.partner_id === "string",
    );
    for (const ev of primaryEvs) {
      owners.add(String((ev.data as unknown as B45ValidatedTelemetryEnvelope).correlation.partner_id));
    }
    const spoolEvs = await this.scanAllInCollection<{
      readonly event: B45ValidatedTelemetryEnvelope;
      readonly flushed: boolean;
    }>(
      sys,
      B45_OUTAGE_SPOOL_COLLECTION,
      (d) =>
        d.flushed !== true &&
        d.event?.correlation?.contract_id === contractId &&
        typeof d.event?.correlation?.partner_id === "string",
    );
    for (const sEv of spoolEvs) {
      owners.add(
        String(
          (sEv.data as unknown as { event: B45ValidatedTelemetryEnvelope }).event.correlation
            .partner_id,
        ),
      );
    }
    const ovfEvs = await this.scanAllInCollection<StoredB45SpoolOverflowCounters>(
      sys,
      B45_SPOOL_OVERFLOW_COUNTERS_COLLECTION,
      (d) => d.contractId === contractId && typeof d.partnerId === "string",
    );
    for (const ovf of ovfEvs) {
      owners.add(String((ovf.data as unknown as StoredB45SpoolOverflowCounters).partnerId));
    }
    return owners;
  }

  private async resolveEffectivePartnerAndContractScope(
    sys: ActorContext,
    authInfo: { readonly isPartnerScoped: boolean; readonly boundPartnerId: string | null },
    requestedPartnerIdRaw?: unknown,
    requestedContractIdRaw?: unknown,
  ): Promise<{ readonly partnerId: string | null; readonly contractId: string | null }> {
    const reqPartnerId = optionalB45Identifier(requestedPartnerIdRaw, "partnerId");
    const reqContractId = optionalB45Identifier(requestedContractIdRaw, "contractId");

    let effectivePartnerId = reqPartnerId;
    if (authInfo.isPartnerScoped) {
      if (reqPartnerId !== null && reqPartnerId !== authInfo.boundPartnerId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `B45 Constraint 2: Partner '${authInfo.boundPartnerId}' is forbidden from viewing SLO or operational reports belonging to '${reqPartnerId}'`,
          { details: { reasonCode: "CROSS_PARTNER_SLO_BOUNDARY_FORBIDDEN" } },
        );
      }
      effectivePartnerId = authInfo.boundPartnerId;
    }

    if (reqContractId !== null) {
      // P0-2: Check contract ownership across SLO specs, primary telemetry, outage spool, AND overflow counters!
      const boundOwners = await this.discoverBoundPartnersForContract(sys, reqContractId);
      for (const ownerPartnerId of boundOwners) {
        if (effectivePartnerId !== null && ownerPartnerId !== effectivePartnerId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `B45 Constraint 2: Contract '${reqContractId}' belongs to a different partner contract boundary`,
            { details: { reasonCode: "CROSS_PARTNER_CONTRACT_SLO_FORBIDDEN" } },
          );
        }
        if (effectivePartnerId === null) {
          effectivePartnerId = ownerPartnerId;
        }
      }
    }

    return { partnerId: effectivePartnerId, contractId: reqContractId };
  }

  private async collectAllTelemetryEventsAndOverflow(
    sys: ActorContext,
    partnerId: string | null,
    contractId: string | null,
  ): Promise<{
    readonly events: readonly B45ValidatedTelemetryEnvelope[];
    readonly bufferedOutageEventsCount: number;
    readonly overflowBuckets: readonly StoredB45SpoolOverflowCounters[];
  }> {
    const matchesScope = (ev: B45ValidatedTelemetryEnvelope): boolean => {
      if (partnerId !== null && ev.correlation.partner_id !== partnerId) return false;
      if (contractId !== null && ev.correlation.contract_id !== contractId) return false;
      return true;
    };

    const primaryEnvs = await this.scanAllInCollection<B45ValidatedTelemetryEnvelope>(
      sys,
      B45_TELEMETRY_EVENTS_COLLECTION,
      (d) => matchesScope(d),
    );
    const spoolEnvs = await this.scanAllInCollection<{
      readonly event: B45ValidatedTelemetryEnvelope;
      readonly flushed: boolean;
    }>(
      sys,
      B45_OUTAGE_SPOOL_COLLECTION,
      (d) => d.flushed !== true && matchesScope(d.event),
    );

    const seenIds = new Set<string>();
    const events: B45ValidatedTelemetryEnvelope[] = [];
    for (const env of primaryEnvs) {
      const ev = env.data as unknown as B45ValidatedTelemetryEnvelope;
      if (!seenIds.has(ev.eventId)) {
        seenIds.add(ev.eventId);
        events.push(ev);
      }
    }
    let bufferedOutageEventsCount = 0;
    for (const sEnv of spoolEnvs) {
      const ev = (sEnv.data as unknown as { event: B45ValidatedTelemetryEnvelope }).event;
      if (!seenIds.has(ev.eventId)) {
        seenIds.add(ev.eventId);
        events.push(ev);
        bufferedOutageEventsCount += 1;
      }
    }

    const overflowEnvs = await this.scanAllInCollection<StoredB45SpoolOverflowCounters>(
      sys,
      B45_SPOOL_OVERFLOW_COUNTERS_COLLECTION,
      (d) => {
        if (partnerId !== null && d.partnerId !== partnerId) return false;
        if (contractId !== null && d.contractId !== contractId) return false;
        return true;
      },
    );

    return {
      events,
      bufferedOutageEventsCount,
      overflowBuckets: overflowEnvs.map(
        (e) => e.data as unknown as StoredB45SpoolOverflowCounters,
      ),
    };
  }

  private async evaluateAllJourneySlosForScope(
    sys: ActorContext,
    partnerId: string | null,
    contractId: string | null,
  ): Promise<{
    readonly evaluations: readonly B45SloEvaluationResult[];
    readonly events: readonly B45ValidatedTelemetryEnvelope[];
    readonly bufferedOutageEventsCount: number;
    readonly overflowBuckets: readonly StoredB45SpoolOverflowCounters[];
  }> {
    const nowMs = this.clock().getTime();
    const collected = await this.collectAllTelemetryEventsAndOverflow(sys, partnerId, contractId);
    const storedSpecs = await this.scanAllInCollection<B45ServiceSloSpec>(
      sys,
      B45_SLO_SPECS_COLLECTION,
      (d) => {
        // P0-2: Never match contract-specific specs (d.contractId !== null) when contractId === null,
        // preventing arbitrary cross-contract threshold overwrite on partner-wide rollups!
        if (partnerId === null) {
          return d.partnerId === null && d.contractId === null;
        }
        if (d.partnerId !== partnerId && d.partnerId !== null) return false;
        if (contractId === null) {
          return d.contractId === null;
        }
        return d.contractId === null || d.contractId === contractId;
      },
    );

    // Also include live B15 quality gate rejections (`media.quality-decisions`) when platform-wide!
    let upstreamB15QualityTotal = 0;
    let upstreamB15QualityPassed = 0;
    if (partnerId === null && contractId === null) {
      const b15Decisions = await this.scanAllInCollection<Record<string, unknown>>(
        sys,
        "media.quality-decisions",
        () => true,
      );
      for (const dec of b15Decisions) {
        upstreamB15QualityTotal += 1;
        const st = dec.data.decision ?? dec.data.status;
        if (st === "pass" || st === "approved" || st === "accepted") {
          upstreamB15QualityPassed += 1;
        }
      }
    }

    const specByJourney = new Map<B45ServiceJourney, B45ServiceSloSpec>();
    for (const sEnv of storedSpecs) {
      const s = sEnv.data as unknown as B45ServiceSloSpec;
      const prev = specByJourney.get(s.journey);
      const specificity = (x: B45ServiceSloSpec) =>
        (x.contractId !== null ? 2 : 0) + (x.partnerId !== null ? 1 : 0);
      if (!prev || specificity(s) > specificity(prev)) {
        specByJourney.set(s.journey, s);
      }
    }

    const evaluations: B45SloEvaluationResult[] = [];
    const windowFilteredEvents: B45ValidatedTelemetryEnvelope[] = [];
    const windowFilteredOverflows: StoredB45SpoolOverflowCounters[] = [];

    for (const journey of B45_SERVICE_JOURNEYS) {
      const defaults = DEFAULT_JOURNEY_SLO_TARGETS[journey];
      const spec: B45ServiceSloSpec =
        specByJourney.get(journey) ?? {
          objectiveId: `slo_default_${journey}_${partnerId ?? "platform"}_${contractId ?? "all"}`,
          journey,
          partnerId,
          contractId,
          targetAvailabilityRatio: defaults.targetAvailabilityRatio,
          targetLatencyP95Ms: defaults.targetLatencyP95Ms,
          targetQualityPassRatio: defaults.targetQualityPassRatio,
          evaluationWindowMinutes: 60,
          fastBurnThreshold: 5,
          slowBurnThreshold: 2,
          minSampleCount: 5,
          runbookId: `rb_default_${journey}`,
          policyVersion: "ltm.b45.ops.v1",
        };

      // P1-1: Enforce rolling evaluationWindowMinutes AND compute real short-window burn rate!
      const windowMs = Math.max(1, spec.evaluationWindowMinutes) * 60_000;
      const shortWindowMinutes = Math.max(
        1,
        Math.min(5, Math.floor(spec.evaluationWindowMinutes / 12) || 5),
      );
      const shortWindowMs = shortWindowMinutes * 60_000;

      const jEvents = collected.events.filter((e) => {
        if (e.journey !== journey) return false;
        const t = Date.parse(e.occurredAtIso);
        return Number.isFinite(t) && t >= nowMs - windowMs && t <= nowMs + 60_000;
      });
      for (const e of jEvents) windowFilteredEvents.push(e);

      const jShortEvents = jEvents.filter((e) => {
        const t = Date.parse(e.occurredAtIso);
        return t >= nowMs - shortWindowMs;
      });

      const jOverflow = collected.overflowBuckets.filter((o) => {
        if (o.journey !== journey) return false;
        if (!o.lastUpdatedAtIso) return true;
        const t = Date.parse(o.lastUpdatedAtIso);
        return !Number.isFinite(t) || (t >= nowMs - windowMs && t <= nowMs + 60_000);
      });
      for (const o of jOverflow) windowFilteredOverflows.push(o);

      let totalRequests = jEvents.length;
      let successfulRequests = jEvents.filter((e) => e.outcome !== "error").length;
      let latencyGoodRequests = jEvents.filter(
        (e) => e.durationMs <= spec.targetLatencyP95Ms,
      ).length;
      const latencySamplesMs = jEvents.map((e) => e.durationMs);
      let qualityEvaluatedCount = jEvents.filter((e) => e.qualityEvaluated).length;
      let qualityPassedCount = jEvents.filter(
        (e) => e.qualityEvaluated && e.qualityPassed,
      ).length;

      let shortWindowTotalRequests = jShortEvents.length;
      let shortWindowEffectiveGoodRequests = jShortEvents.filter(
        (e) =>
          e.outcome !== "error" &&
          e.durationMs <= spec.targetLatencyP95Ms &&
          (!e.qualityEvaluated || e.qualityPassed),
      ).length;

      for (const ovf of jOverflow) {
        totalRequests += ovf.totalRequests;
        successfulRequests += ovf.successfulRequests;
        latencyGoodRequests += ovf.latencyGoodRequests;
        qualityEvaluatedCount += ovf.qualityEvaluatedCount;
        qualityPassedCount += ovf.qualityPassedCount;
        if (
          ovf.lastUpdatedAtIso &&
          Date.parse(ovf.lastUpdatedAtIso) >= nowMs - shortWindowMs
        ) {
          shortWindowTotalRequests += ovf.totalRequests;
          const ovfGood = Math.min(
            ovf.successfulRequests,
            ovf.latencyGoodRequests,
            ovf.qualityEvaluatedCount > 0
              ? ovf.totalRequests - (ovf.qualityEvaluatedCount - ovf.qualityPassedCount)
              : ovf.totalRequests,
          );
          shortWindowEffectiveGoodRequests += Math.max(0, ovfGood);
        }
      }

      if (
        journey === "generation" &&
        partnerId === null &&
        contractId === null &&
        upstreamB15QualityTotal > 0
      ) {
        qualityEvaluatedCount += upstreamB15QualityTotal;
        qualityPassedCount += upstreamB15QualityPassed;
      }

      evaluations.push(
        evaluateB45ServiceSloAndErrorBudget({
          spec: { ...spec, partnerId, contractId },
          sample: {
            totalRequests,
            successfulRequests,
            latencyGoodRequests,
            latencySamplesMs,
            qualityEvaluatedCount,
            qualityPassedCount,
            shortWindowTotalRequests,
            shortWindowEffectiveGoodRequests,
          },
        }),
      );
    }

    const activeWindowEventIds = new Set(windowFilteredEvents.map((e) => e.eventId));
    const bufferedInWindow = collected.events.filter(
      (e) => activeWindowEventIds.has(e.eventId),
    ).length;

    return {
      evaluations: Object.freeze(evaluations),
      events: Object.freeze(windowFilteredEvents),
      bufferedOutageEventsCount: Math.min(
        collected.bufferedOutageEventsCount,
        bufferedInWindow,
      ),
      overflowBuckets: Object.freeze(windowFilteredOverflows),
    };
  }

  async getPartnerIsolatedSloReport(
    actor: ActorContext,
    query: { readonly partnerId?: unknown; readonly contractId?: unknown } = {},
  ): Promise<B45PartnerIsolatedSloReport> {
    const nowIso = this.clock().toISOString();
    const authInfo = assertAuthenticatedB45Actor(actor, "read", Date.parse(nowIso));
    const sys = systemActor(actor.tenantId, actor.requestId);

    const scope = await this.resolveEffectivePartnerAndContractScope(
      sys,
      authInfo,
      query.partnerId,
      query.contractId,
    );

    const evaluated = await this.evaluateAllJourneySlosForScope(
      sys,
      scope.partnerId,
      scope.contractId,
    );

    return Object.freeze({
      generatedAtIso: nowIso,
      tenantId: actor.tenantId,
      scopeKind: scope.partnerId !== null ? "partner_contract_isolated" : "platform_wide",
      partnerId: scope.partnerId,
      contractId: scope.contractId,
      contractBoundaryEnforced: true,
      crossPartnerDataExcluded: true,
      evaluations: evaluated.evaluations,
      bufferedOutageEventsIncludedCount: evaluated.bufferedOutageEventsCount,
    });
  }

  // =========================================================================
  // 3. B45-R03 + Constraint 2: Unified 8-Dimension Operations & FinOps Dashboard
  //    Aggregating Live Telemetry + B09 Jobs + B15 Quality + B17 Safety + B18 Cost + B44 Compliance
  // =========================================================================

  async getUnifiedOperationsDashboard(
    actor: ActorContext,
    query: { readonly partnerId?: unknown; readonly contractId?: unknown } = {},
  ): Promise<B45PublicDashboardView> {
    const nowIso = this.clock().toISOString();
    const nowMs = Date.parse(nowIso);
    const authInfo = assertAuthenticatedB45Actor(actor, "read", nowMs);
    const sys = systemActor(actor.tenantId, actor.requestId);

    const scope = await this.resolveEffectivePartnerAndContractScope(
      sys,
      authInfo,
      query.partnerId,
      query.contractId,
    );

    const sloBundle = await this.evaluateAllJourneySlosForScope(
      sys,
      scope.partnerId,
      scope.contractId,
    );

    // Aggregate provider call stats from telemetry events
    const providerMap = new Map<
      string,
      { totalCalls: number; errorCalls: number; totalLatencyMs: number }
    >();
    let telemetryGenCount = 0;
    let telemetryGenCostMinor = 0;

    for (const ev of sloBundle.events) {
      if (ev.journey === "generation" && ev.outcome !== "error") {
        telemetryGenCount += 1;
      }
      telemetryGenCostMinor += ev.costMinor;

      const provId =
        ev.metricDimensions.provider_id &&
        ev.metricDimensions.provider_id !== B45_OVERFLOW_TAG_BUCKET
          ? ev.metricDimensions.provider_id
          : ev.correlation.provider_call_id !== null
            ? "external_model_provider"
            : null;
      if (provId !== null) {
        const cur = providerMap.get(provId) ?? {
          totalCalls: 0,
          errorCalls: 0,
          totalLatencyMs: 0,
        };
        cur.totalCalls += 1;
        if (ev.providerError || ev.outcome === "error") cur.errorCalls += 1;
        cur.totalLatencyMs += ev.durationMs;
        providerMap.set(provId, cur);
      }
    }

    // P2-1: Fold outage spool overflow buckets into generation count, cost, and provider errors
    for (const ovf of sloBundle.overflowBuckets) {
      if (ovf.journey === "generation") {
        telemetryGenCount += ovf.successfulRequests;
      }
      telemetryGenCostMinor += ovf.totalCostMinor;
      if (ovf.providerErrorCount > 0) {
        const cur = providerMap.get("spooled_overflow_providers") ?? {
          totalCalls: 0,
          errorCalls: 0,
          totalLatencyMs: 0,
        };
        cur.totalCalls += Math.max(ovf.totalRequests, ovf.providerErrorCount);
        cur.errorCalls += ovf.providerErrorCount;
        providerMap.set("spooled_overflow_providers", cur);
      }
    }

    const providerCallStats = [...providerMap.entries()].map(([providerId, s]) => ({
      providerId,
      totalCalls: s.totalCalls,
      errorCalls: s.errorCalls,
      avgLatencyMs: s.totalCalls > 0 ? s.totalLatencyMs / s.totalCalls : 0,
    }));

    // Live cross-batch state scans using REAL upstream schemas (P0-1, P0-2, P2-1)
    let queuedJobsCount = 0;
    let oldestQueuedAgeSeconds = 0;
    let deadLetterCount = 0;

    const b09Jobs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      GENERATION_JOBS_COLLECTION,
      (d) => {
        if (scope.partnerId === null && scope.contractId === null) return true;
        const jobObj = (d.job as Record<string, unknown> | undefined) ?? d;
        if (scope.partnerId !== null && jobObj.partnerId !== scope.partnerId) return false;
        if (scope.contractId !== null && jobObj.contractId !== scope.contractId) return false;
        return true;
      },
    );
    for (const jEnv of b09Jobs) {
      const jobObj = ((jEnv.data.job as Record<string, unknown> | undefined) ??
        jEnv.data) as Record<string, unknown>;
      const st = String(jobObj.state ?? jobObj.status ?? "");
      if (st === "queued" || st === "submitted" || st === "retrying") {
        queuedJobsCount += 1;
        const createdMs = Date.parse(String(jobObj.createdAt ?? jEnv.createdAt));
        if (Number.isFinite(createdMs) && nowMs > createdMs) {
          const ageSec = Math.floor((nowMs - createdMs) / 1000);
          if (ageSec > oldestQueuedAgeSeconds) oldestQueuedAgeSeconds = ageSec;
        }
      } else if (st === "dead_letter") {
        // P2-1: Only count poison dead_letter jobs (never historical terminal user 'failed' jobs!)
        deadLetterCount += 1;
      }
    }

    // P0-1 #4: Real B15RemediationCaseRecord uses d.state ('passed_ready' and 'human_approved' are terminal passing states)
    const openB15Remediations =
      scope.partnerId !== null || scope.contractId !== null
        ? []
        : await this.scanAllInCollection<Record<string, unknown>>(
            sys,
            B15_REMEDIATIONS_COLLECTION,
            (d) =>
              typeof d.state === "string" &&
              d.state !== "passed_ready" &&
              d.state !== "human_approved",
          );

    // P0-2 #1: On partner-scoped dashboards, strictly filter B17 risk circuits to d.scopeKind === 'partner' && d.scopeId === scope.partnerId!
    const openB17Circuits = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B17_RISK_CIRCUITS_COLLECTION,
      (d) => {
        if (typeof d.status !== "string" || d.status === "closed") return false;
        if (scope.partnerId === null) return true;
        return d.scopeKind === "partner" && d.scopeId === scope.partnerId;
      },
    );

    // P0-1 #2 & #3: Scan B18ReservationRecord ('active_reserved' | 'queued_backpressure') and map reservationId -> partner scope!
    const allB18Reservations = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B18_RESERVATIONS_COLLECTION,
      () => true,
    );
    const reservationPartnerMap = new Map<string, string | null>();
    let staleUnreconciledReservations = 0;

    for (const rEnv of allB18Reservations) {
      const d = rEnv.data;
      let resPartnerId: string | null =
        typeof d.partnerId === "string" ? d.partnerId : null;
      if (resPartnerId === null && Array.isArray(d.debitedScopes)) {
        for (const ds of d.debitedScopes) {
          if (
            ds !== null &&
            typeof ds === "object" &&
            (ds as Record<string, unknown>).scopeKind === "partner" &&
            typeof (ds as Record<string, unknown>).scopeId === "string"
          ) {
            resPartnerId = String((ds as Record<string, unknown>).scopeId);
            break;
          }
        }
      }
      reservationPartnerMap.set(rEnv.id, resPartnerId);
      if (typeof d.reservationId === "string") {
        reservationPartnerMap.set(d.reservationId, resPartnerId);
      }

      if (scope.partnerId !== null && resPartnerId !== scope.partnerId) continue;
      if (scope.contractId !== null && d.contractId !== scope.contractId) continue;

      if (d.status === "queued_backpressure") {
        queuedJobsCount += 1;
        const createdMs = Date.parse(String(d.createdAt ?? rEnv.createdAt));
        if (Number.isFinite(createdMs) && nowMs > createdMs) {
          const ageSec = Math.floor((nowMs - createdMs) / 1000);
          if (ageSec > oldestQueuedAgeSeconds) oldestQueuedAgeSeconds = ageSec;
        }
      } else if (d.status === "active_reserved") {
        const createdMs = Date.parse(String(d.createdAt ?? rEnv.createdAt));
        if (!Number.isFinite(createdMs) || nowMs - createdMs >= 30 * 60_000) {
          staleUnreconciledReservations += 1;
        }
      }
    }

    const b18Settlements = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B18_SETTLEMENTS_COLLECTION,
      (d) => {
        if (scope.partnerId === null && scope.contractId === null) return true;
        const linkedPartner =
          typeof d.partnerId === "string"
            ? d.partnerId
            : typeof d.reservationId === "string"
              ? (reservationPartnerMap.get(d.reservationId) ?? null)
              : null;
        if (scope.partnerId !== null && linkedPartner !== scope.partnerId) return false;
        if (scope.contractId !== null && d.contractId !== scope.contractId) return false;
        return true;
      },
    );
    let b18GenCount = 0;
    let b18ActualCostMinor = 0;
    let b18GrossRevenueMinor = 0;
    let b18RefundCount = 0;
    let b18RefundAmountMinor = 0;
    let b18CostDriftMinor = 0;
    let b18AnomalyCount = 0;

    for (const sEnv of b18Settlements) {
      b18GenCount += 1;
      const recon =
        sEnv.data.reconciliation !== null && typeof sEnv.data.reconciliation === "object"
          ? (sEnv.data.reconciliation as Record<string, unknown>)
          : null;
      b18ActualCostMinor += Math.max(0, Number(recon?.actualTotalCostMinor ?? 0));
      b18GrossRevenueMinor += Math.max(0, Number(recon?.grossOrderRevenueMinor ?? 0));
      const settledRefund = Math.max(0, Number(recon?.refundedAmountMinor ?? 0));
      if (settledRefund > 0) {
        b18RefundCount += 1;
        b18RefundAmountMinor += settledRefund;
      }
      b18CostDriftMinor += Math.abs(Number(recon?.estimationVarianceMinor ?? 0));
      if (recon?.lossMakingAlert === true) {
        b18AnomalyCount += 1;
      }
    }

    const b18Policies = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B18_QUOTA_POLICIES_COLLECTION,
      (d) =>
        scope.partnerId !== null
          ? d.scopeKind === "partner" && d.scopeId === scope.partnerId
          : d.scopeKind === "tenant",
    );
    let dailyBudgetMinor = 500_000;
    if (b18Policies.length > 0 && typeof b18Policies[0]!.data.dailyBudgetMinor === "number") {
      dailyBudgetMinor = Math.max(1, Number(b18Policies[0]!.data.dailyBudgetMinor));
    }

    // P0-1 #5: Real PhotoPurchaseService stores paymentState ('pending'|'paid'|'closed'|'refunded'|'failed') and scope.amountMinor
    const purchases = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      PHOTO_PURCHASE_COLLECTION,
      (d) => {
        if (scope.partnerId === null && scope.contractId === null) return true;
        if (scope.partnerId !== null && d.partnerId !== scope.partnerId) return false;
        if (scope.contractId !== null && d.contractId !== scope.contractId) return false;
        return true;
      },
    );
    let totalPaidOrdersCount = 0;
    let purchaseRefundCount = 0;
    let purchaseRefundAmountMinor = 0;
    let purchaseGrossRevenueMinor = 0;
    for (const pEnv of purchases) {
      const pState = String(pEnv.data.paymentState ?? "");
      const pScope =
        pEnv.data.scope !== null && typeof pEnv.data.scope === "object"
          ? (pEnv.data.scope as Record<string, unknown>)
          : null;
      const amt = Math.max(0, Number(pScope?.amountMinor ?? 0));
      if (pState === "paid" || pState === "refunded") {
        totalPaidOrdersCount += 1;
        purchaseGrossRevenueMinor += amt;
      }
      if (pState === "refunded") {
        purchaseRefundCount += 1;
        purchaseRefundAmountMinor += amt;
      }
    }

    // P0-1 #6: Real B44ReleaseDecisionRecord stores decision: { passed: boolean, evaluatedAt: string, ... }
    let latestB44ComplianceGatePassed: boolean | null = null;
    if (!authInfo.isPartnerScoped) {
      const b44Decisions = await this.scanAllInCollection<Record<string, unknown>>(
        sys,
        B44_RELEASE_DECISIONS_COLLECTION,
        () => true,
      );
      if (b44Decisions.length > 0) {
        const getEvalTs = (env: RecordEnvelope<JsonObject>): string => {
          const dec =
            env.data.decision !== null && typeof env.data.decision === "object"
              ? (env.data.decision as Record<string, unknown>)
              : null;
          return String(dec?.evaluatedAt ?? env.data.createdAt ?? env.updatedAt);
        };
        const sorted = [...b44Decisions].sort((a, b) => getEvalTs(b).localeCompare(getEvalTs(a)));
        const topDec =
          sorted[0]!.data.decision !== null && typeof sorted[0]!.data.decision === "object"
            ? (sorted[0]!.data.decision as Record<string, unknown>)
            : null;
        latestB44ComplianceGatePassed =
          typeof topDec?.passed === "boolean" ? topDec.passed : null;
      }
    }

    // P0-1 #1: Report 100% genuine gross revenue without any synthetic 2x cost floor!
    const fullDashboard = buildB45UnifiedOperationsDashboard({
      generatedAtIso: nowIso,
      tenantId: actor.tenantId,
      partnerScopeId: scope.partnerId,
      sloEvaluations: sloBundle.evaluations,
      providerCallStats,
      openB15QualityRemediationsCount: openB15Remediations.length,
      openB17SafetyCircuitsCount: openB17Circuits.length,
      queueStats: {
        queuedJobsCount,
        oldestQueuedAgeSeconds,
        deadLetterCount,
        maxSafeQueueDepth: 500,
      },
      commerceRefundStats: {
        totalPaidOrdersCount: totalPaidOrdersCount + b18GenCount,
        refundCount: purchaseRefundCount + b18RefundCount,
        refundAmountMinor: purchaseRefundAmountMinor + b18RefundAmountMinor,
        grossRevenueMinor: purchaseGrossRevenueMinor + b18GrossRevenueMinor,
      },
      generationCostStats: {
        completedGenerationsCount: b18GenCount + telemetryGenCount,
        totalGenerationCostMinor: b18ActualCostMinor + telemetryGenCostMinor,
        dailyBudgetMinor,
      },
      settlementAnomalyStats: {
        unreconciledSettlementsCount: staleUnreconciledReservations,
        totalCostDriftMinor: b18CostDriftMinor,
        partnerAnomalyCount: b18AnomalyCount,
      },
    });

    // Constraint 2 defense-in-depth: Partner viewers receive their own contract-scoped reliability/SLO/queue/refund
    // dashboard, with internal platform wholesale provider cost margins redacted!
    if (authInfo.isPartnerScoped) {
      return Object.freeze({
        ...fullDashboard,
        costPerGeneration: Object.freeze({
          completedGenerationsCount: fullDashboard.costPerGeneration.completedGenerationsCount,
          internalPlatformWholesaleCostRedactedForPartner: true as const,
        }),
        settlementAnomalies: Object.freeze({
          partnerAnomalyCount: fullDashboard.settlementAnomalies.partnerAnomalyCount,
          anomalyStatus: fullDashboard.settlementAnomalies.anomalyStatus,
          internalCrossPartnerDriftRedacted: true as const,
        }),
        latestB44ComplianceGatePassed: null,
      });
    }

    return Object.freeze({
      ...fullDashboard,
      latestB44ComplianceGatePassed,
    });
  }

  // =========================================================================
  // 4. B45-R04: Runbooks, Recent Deployments & Actionable Alert Routing
  // =========================================================================

  async upsertRunbookAndRecentDeployment(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B45RunbookAndDeploymentReceipt; readonly replayed: boolean }> {
    assertAuthenticatedB45Actor(actor, "admin_mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB45ClosedObjectKeys(
      rawPayload,
      ["runbook", "deployment", "reason", "caseTicketId"],
      "upsertRunbookAndRecentDeployment",
    );
    const gov = requireAdminReasonAndTicket(actor, obj, "upsertRunbookAndRecentDeployment");

    if (obj.runbook === undefined && obj.deployment === undefined) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "At least one of 'runbook' or 'deployment' must be provided",
      );
    }

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b45.upsertRunbookAndRecentDeployment",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        let savedRunbook: B45RunbookDescriptor | null = null;
        if (obj.runbook !== undefined && obj.runbook !== null) {
          const rbObj = assertB45ClosedObjectKeys(
            obj.runbook,
            ["runbookId", "journey", "title", "runbookUrl", "onCallTeam"],
            "runbook",
          );
          const runbookId = requireB45Identifier(rbObj.runbookId, "runbook.runbookId");
          const journey = parseB45ServiceJourney(rbObj.journey, "runbook.journey");
          const title = scrubB45OperationalText(rbObj.title, "runbook.title", {
            minLength: 4,
            maxLength: 160,
          });
          const runbookUrl = validateB45HttpsRunbookUrl(
            rbObj.runbookUrl,
            "runbook.runbookUrl",
          );
          const onCallTeam = requireB45Identifier(rbObj.onCallTeam, "runbook.onCallTeam");
          savedRunbook = Object.freeze({
            runbookId,
            journey,
            title,
            runbookUrl,
            onCallTeam,
          });
          await this.upsertDurableRecord(
            sys,
            B45_RUNBOOKS_COLLECTION,
            runbookId,
            actor.actorId,
            savedRunbook as unknown as JsonObject,
            "b45-runbook",
          );
        }

        let savedDeployment: B45RecentDeploymentDescriptor | null = null;
        if (obj.deployment !== undefined && obj.deployment !== null) {
          const depObj = assertB45ClosedObjectKeys(
            obj.deployment,
            ["deploymentId", "commitSha", "serviceComponent", "deployedAtIso", "summary"],
            "deployment",
          );
          const deploymentId = requireB45Identifier(
            depObj.deploymentId,
            "deployment.deploymentId",
          );
          const commitSha =
            typeof depObj.commitSha === "string" && /^[a-f0-9]{7,64}$/.test(depObj.commitSha.trim())
              ? depObj.commitSha.trim()
              : requireB45Sha256(depObj.commitSha, "deployment.commitSha");
          const serviceComponent = scrubB45OperationalText(
            depObj.serviceComponent,
            "deployment.serviceComponent",
            { minLength: 1, maxLength: 120 },
          );
          const summary = scrubB45OperationalText(depObj.summary, "deployment.summary", {
            minLength: 4,
            maxLength: 200,
          });
          const deployedAtIso =
            depObj.deployedAtIso === undefined
              ? nowIso
              : requireB45UtcIso(depObj.deployedAtIso, "deployment.deployedAtIso");

          savedDeployment = Object.freeze({
            deploymentId,
            commitSha,
            serviceComponent,
            deployedAtIso,
            summary,
          });
          await this.upsertDurableRecord(
            sys,
            B45_DEPLOYMENTS_COLLECTION,
            deploymentId,
            actor.actorId,
            savedDeployment as unknown as JsonObject,
            "b45-deployment",
          );
        }

        await this.runtime.appendAudit(sys, {
          action: "b45.ops.runbook_or_deployment_upserted",
          resourceType: B45_RUNBOOKS_COLLECTION,
          resourceId: savedRunbook?.runbookId ?? savedDeployment?.deploymentId ?? "ops",
          details: {
            runbookId: savedRunbook?.runbookId ?? null,
            deploymentId: savedDeployment?.deploymentId ?? null,
            caseTicketId: gov.caseTicketId,
          },
        });

        return Object.freeze({
          runbook: savedRunbook,
          deployment: savedDeployment,
          updatedAt: nowIso,
        });
      },
    });
  }

  async evaluateAndRouteAlerts(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B45AlertEvaluationReceipt; readonly replayed: boolean }> {
    assertAuthenticatedB45Actor(actor, "admin_mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB45ClosedObjectKeys(
      rawPayload ?? {},
      [
        "candidates",
        "autoSynthesizeFromSloBreaches",
        "activeParentIncidentCodes",
        "activeMaintenanceJourneys",
      ],
      "evaluateAndRouteAlerts",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b45.evaluateAndRouteAlerts",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const rbEnvs = await this.scanAllInCollection<B45RunbookDescriptor>(
          sys,
          B45_RUNBOOKS_COLLECTION,
          () => true,
        );
        const runbooksById: Record<string, B45RunbookDescriptor> = {};
        for (const e of rbEnvs) {
          const rb = e.data as unknown as B45RunbookDescriptor;
          runbooksById[rb.runbookId] = rb;
        }

        const depEnvs = await this.scanAllInCollection<B45RecentDeploymentDescriptor>(
          sys,
          B45_DEPLOYMENTS_COLLECTION,
          () => true,
        );
        const recentDeployments = depEnvs.map(
          (e) => e.data as unknown as B45RecentDeploymentDescriptor,
        );

        const nowMs = Date.parse(nowIso);
        const openAlertEnvs = await this.scanAllInCollection<{
          readonly dedupFingerprintSha256: string;
          readonly occurrenceCount: number;
          readonly firstFiredAtIso?: string;
          readonly autoSynthesized?: boolean;
          readonly status: "open" | "resolved";
        }>(sys, B45_ALERTS_COLLECTION, (d) => d.status === "open");

        const existingOccurrences: Record<string, number> = {};
        const openAlertByFingerprint = new Map<
          string,
          {
            readonly env: RecordEnvelope<JsonObject>;
            readonly firstFiredAtIso: string;
            readonly autoSynthesized: boolean;
          }
        >();

        for (const aEnv of openAlertEnvs) {
          const d = aEnv.data as unknown as {
            dedupFingerprintSha256: string;
            occurrenceCount: number;
            firstFiredAtIso?: string;
            autoSynthesized?: boolean;
          };
          existingOccurrences[d.dedupFingerprintSha256] = d.occurrenceCount;
          openAlertByFingerprint.set(d.dedupFingerprintSha256, {
            env: aEnv,
            firstFiredAtIso: d.firstFiredAtIso ?? aEnv.createdAt,
            autoSynthesized: d.autoSynthesized === true,
          });
        }

        const candidates: B45AlertCandidateInput[] = [];
        const autoSynthesizedFingerprints = new Set<string>();

        if (Array.isArray(obj.candidates)) {
          for (let i = 0; i < obj.candidates.length; i += 1) {
            const cObj = assertB45ClosedObjectKeys(
              obj.candidates[i],
              [
                "candidateId",
                "journey",
                "alertCode",
                "severity",
                "sampleCount",
                "minActionableSamples",
                "partnerId",
                "summary",
                "runbookId",
                "parentIncidentCode",
                "unacknowledgedMinutes",
              ],
              `candidates[${i}]`,
            );
            candidates.push({
              candidateId:
                cObj.candidateId === undefined
                  ? `cand_${i + 1}`
                  : requireB45Identifier(cObj.candidateId, `candidates[${i}].candidateId`),
              journey: parseB45ServiceJourney(cObj.journey, `candidates[${i}].journey`),
              alertCode: requireB45Identifier(cObj.alertCode, `candidates[${i}].alertCode`),
              severity: cObj.severity as Exclude<B45UserImpactLevel, "none">,
              sampleCount: Number(cObj.sampleCount ?? 0),
              ...(cObj.minActionableSamples === undefined
                ? {}
                : { minActionableSamples: Number(cObj.minActionableSamples) }),
              ...(cObj.partnerId === undefined
                ? {}
                : { partnerId: cObj.partnerId as string | null }),
              summary: String(cObj.summary ?? ""),
              ...(cObj.runbookId === undefined
                ? {}
                : { runbookId: cObj.runbookId as string | null }),
              ...(cObj.parentIncidentCode === undefined
                ? {}
                : { parentIncidentCode: cObj.parentIncidentCode as string | null }),
              ...(cObj.unacknowledgedMinutes === undefined
                ? {}
                : { unacknowledgedMinutes: Number(cObj.unacknowledgedMinutes) }),
            });
          }
        }

        const autoSynthesize =
          obj.autoSynthesizeFromSloBreaches === undefined
            ? true
            : requireB45StrictBoolean(
                obj.autoSynthesizeFromSloBreaches,
                "autoSynthesizeFromSloBreaches",
              );

        if (autoSynthesize) {
          // 1. Platform-wide SLO breaches
          const scopesToCheck: Array<{ partnerId: string | null; contractId: string | null }> = [
            { partnerId: null, contractId: null },
          ];

          // 2. P0-2 #3: Also evaluate every distinct partner/contract SLO boundary!
          const seenScopeKeys = new Set<string>(["__platform__\0__all__"]);
          const addScope = (pId: string | null, cId: string | null): void => {
            if (pId === null) return;
            const k = `${pId}\0${cId ?? "__all__"}`;
            if (!seenScopeKeys.has(k)) {
              seenScopeKeys.add(k);
              scopesToCheck.push({ partnerId: pId, contractId: cId });
            }
          };

          const partnerSpecs = await this.scanAllInCollection<B45ServiceSloSpec>(
            sys,
            B45_SLO_SPECS_COLLECTION,
            (d) => d.partnerId !== null,
          );
          for (const ps of partnerSpecs) {
            const s = ps.data as unknown as B45ServiceSloSpec;
            addScope(s.partnerId, s.contractId);
          }

          const allTelemetry = await this.collectAllTelemetryEventsAndOverflow(sys, null, null);
          for (const ev of allTelemetry.events) {
            if (ev.correlation.partner_id !== null) {
              addScope(ev.correlation.partner_id, ev.correlation.contract_id);
            }
          }
          for (const ovf of allTelemetry.overflowBuckets) {
            if (ovf.partnerId !== null) {
              addScope(ovf.partnerId, ovf.contractId);
            }
          }

          for (const sc of scopesToCheck) {
            const sloBundle = await this.evaluateAllJourneySlosForScope(
              sys,
              sc.partnerId,
              sc.contractId,
            );
            for (const ev of sloBundle.evaluations) {
              if (!ev.sloBreached || ev.userImpactLevel === "none") continue;
              const prefix = sc.partnerId !== null ? "SLO_PARTNER" : "SLO";
              const alertCode = ev.silentQualityDegradationDetected
                ? `${prefix}_SILENT_QUALITY_DROP_${ev.journey.toUpperCase()}`
                : `${prefix}_BUDGET_BURN_${ev.journey.toUpperCase()}`;
              const fp = b45Sha256({
                tenantId: actor.tenantId,
                journey: ev.journey,
                alertCode,
                partnerId: sc.partnerId ?? "__platform__",
              });
              if (autoSynthesizedFingerprints.has(fp)) continue;
              autoSynthesizedFingerprints.add(fp);

              candidates.push({
                candidateId: `auto_${ev.journey}_${fp.slice(0, 12)}`,
                journey: ev.journey,
                alertCode,
                severity: ev.userImpactLevel,
                sampleCount: ev.totalRequests,
                minActionableSamples: 5,
                partnerId: sc.partnerId,
                summary: `Auto-detected SLO breach on ${ev.journey}${sc.partnerId ? ` (partner=${sc.partnerId})` : ""}: reasons=${ev.breachReasons.join(",")}, qualitySli=${ev.qualityPassSli}, latencyP95Ms=${ev.latencyP95Ms}`,
              });
            }
          }
        }

        // P1-1 #2: Compute elapsed unacknowledgedMinutes from firstFiredAtIso for all recurring open alerts!
        const enrichedCandidates: B45AlertCandidateInput[] = candidates.map((c) => {
          const fp = b45Sha256({
            tenantId: actor.tenantId,
            journey: c.journey,
            alertCode: c.alertCode,
            partnerId: optionalB45Identifier(c.partnerId, "partnerId") ?? "__platform__",
          });
          const priorOpen = openAlertByFingerprint.get(fp);
          if (!priorOpen) return c;
          const firstMs = Date.parse(priorOpen.firstFiredAtIso);
          const elapsedMinutes =
            Number.isFinite(firstMs) && nowMs > firstMs
              ? Math.floor((nowMs - firstMs) / 60_000)
              : 0;
          const effectiveUnack = Math.max(c.unacknowledgedMinutes ?? 0, elapsedMinutes);
          return { ...c, unacknowledgedMinutes: effectiveUnack };
        });

        const parentCodes = Array.isArray(obj.activeParentIncidentCodes)
          ? obj.activeParentIncidentCodes.map((c, i) =>
              requireB45Identifier(c, `activeParentIncidentCodes[${i}]`),
            )
          : [];
        const maintJourneys = Array.isArray(obj.activeMaintenanceJourneys)
          ? obj.activeMaintenanceJourneys.map((j, i) =>
              parseB45ServiceJourney(j, `activeMaintenanceJourneys[${i}]`),
            )
          : [];

        const decisions = evaluateB45AlertRoutingAndSuppression({
          tenantId: actor.tenantId,
          evaluatedAtIso: nowIso,
          candidates: enrichedCandidates,
          runbooksById,
          recentDeployments,
          activeParentIncidentCodes: parentCodes,
          activeMaintenanceJourneys: maintJourneys,
          existingOpenAlertOccurrencesByFingerprint: existingOccurrences,
        });

        let firedOrEscalatedCount = 0;
        let deduplicatedCount = 0;
        let suppressedCount = 0;

        for (const dec of decisions) {
          if (dec.disposition === "fired" || dec.disposition === "escalated") {
            firedOrEscalatedCount += 1;
          } else if (dec.disposition === "deduplicated") {
            deduplicatedCount += 1;
          } else {
            suppressedCount += 1;
          }

          if (dec.actionable) {
            const priorOpen = openAlertByFingerprint.get(dec.dedupFingerprintSha256);
            await this.upsertDurableRecord(
              sys,
              B45_ALERTS_COLLECTION,
              dec.dedupFingerprintSha256.slice(0, 32),
              actor.actorId,
              {
                ...dec,
                firstFiredAtIso: priorOpen?.firstFiredAtIso ?? nowIso,
                autoSynthesized:
                  autoSynthesizedFingerprints.has(dec.dedupFingerprintSha256) ||
                  priorOpen?.autoSynthesized === true,
                status: "open",
                updatedAt: nowIso,
              } as unknown as JsonObject,
              "b45-alert",
            );
          }
        }

        // Auto-resolve previously open auto-synthesized SLO alerts whose SLO has recovered!
        let autoResolvedCount = 0;
        if (autoSynthesize) {
          for (const [fp, info] of openAlertByFingerprint.entries()) {
            if (info.autoSynthesized && !autoSynthesizedFingerprints.has(fp)) {
              await this.upsertDurableRecord(
                sys,
                B45_ALERTS_COLLECTION,
                fp.slice(0, 32),
                actor.actorId,
                {
                  ...(info.env.data as Record<string, unknown>),
                  status: "resolved",
                  resolutionNote: "Automatically resolved upon SLO recovery within rolling window",
                  resolvedByActorId: "system:b45-auto-recovery",
                  resolvedAtIso: nowIso,
                  updatedAt: nowIso,
                } as unknown as JsonObject,
                "b45-alert-autoresolve",
              );
              autoResolvedCount += 1;
            }
          }
        }

        const evaluationId = `b45alrt_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
        await this.runtime.appendAudit(sys, {
          action: "b45.alerts.evaluated",
          resourceType: B45_ALERTS_COLLECTION,
          resourceId: evaluationId,
          details: {
            candidateCount: enrichedCandidates.length,
            firedOrEscalatedCount,
            deduplicatedCount,
            suppressedCount,
            autoResolvedCount,
          },
        });

        return Object.freeze({
          evaluationId,
          evaluatedAtIso: nowIso,
          decisions,
          firedOrEscalatedCount,
          deduplicatedCount,
          suppressedCount,
          autoResolvedCount,
        });
      },
    });
  }

  async resolveOpenAlert(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B45AlertResolutionReceipt; readonly replayed: boolean }> {
    assertAuthenticatedB45Actor(actor, "admin_mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB45ClosedObjectKeys(
      rawPayload,
      ["dedupFingerprintSha256", "alertId", "resolutionNote", "reason", "caseTicketId"],
      "resolveOpenAlert",
    );
    const gov = requireAdminReasonAndTicket(actor, obj, "resolveOpenAlert");
    const resolutionNote =
      obj.resolutionNote === undefined
        ? gov.reason
        : scrubB45OperationalText(obj.resolutionNote, "resolutionNote", {
            minLength: 4,
            maxLength: 240,
          });

    const alertRecordId =
      obj.dedupFingerprintSha256 !== undefined
        ? requireB45Sha256(obj.dedupFingerprintSha256, "dedupFingerprintSha256").slice(0, 32)
        : requireB45Identifier(obj.alertId, "alertId").slice(0, 32);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b45.resolveOpenAlert",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B45_ALERTS_COLLECTION,
          alertRecordId,
        );
        if (existing === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `B45 alert '${alertRecordId}' was not found`,
          );
        }
        const fp = String(existing.data.dedupFingerprintSha256 ?? alertRecordId);
        await this.upsertDurableRecord(
          sys,
          B45_ALERTS_COLLECTION,
          alertRecordId,
          actor.actorId,
          {
            ...(existing.data as Record<string, unknown>),
            status: "resolved",
            resolutionNote,
            resolvedByActorId: actor.actorId,
            resolvedAtIso: nowIso,
            updatedAt: nowIso,
          } as unknown as JsonObject,
          "b45-alert-resolve",
        );

        await this.runtime.appendAudit(sys, {
          action: "b45.alerts.resolved",
          resourceType: B45_ALERTS_COLLECTION,
          resourceId: alertRecordId,
          details: {
            dedupFingerprintSha256: fp,
            caseTicketId: gov.caseTicketId,
          },
        });

        return Object.freeze({
          alertId: alertRecordId,
          dedupFingerprintSha256: fp,
          status: "resolved",
          resolutionNote,
          resolvedByActorId: actor.actorId,
          resolvedAtIso: nowIso,
        });
      },
    });
  }

  // =========================================================================
  // 5. B45-R05 + Constraint 3: 6-Domain Capacity & Safe Degradation Plan
  // =========================================================================

  async evaluateAndRecordCapacityDegradationPlan(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B45CapacityPlanRecord; readonly replayed: boolean }> {
    assertAuthenticatedB45Actor(actor, "admin_mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB45ClosedObjectKeys(
      rawPayload,
      [
        "planId",
        "campaignPeak",
        "videoGpuAndProviderQuota",
        "objectStorage",
        "database",
        "queue",
        "partnerBulkOrders",
        "targetGrossMarginFloorBps",
        "currentEstimatedGrossMarginBps",
        "requestedOverrides",
        "reason",
        "caseTicketId",
      ],
      "evaluateAndRecordCapacityDegradationPlan",
    );
    const gov = requireAdminReasonAndTicket(
      actor,
      obj,
      "evaluateAndRecordCapacityDegradationPlan",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b45.evaluateAndRecordCapacityDegradationPlan",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const campaignPeak = assertB45ClosedObjectKeys(
          obj.campaignPeak,
          ["currentRps", "projectedCampaignPeakRps", "maxProvisionedRps"],
          "campaignPeak",
        );
        const videoGpuAndProviderQuota = assertB45ClosedObjectKeys(
          obj.videoGpuAndProviderQuota,
          ["gpuUtilizationBps", "providerQuotaUsedBps", "videoQueueWaitSeconds"],
          "videoGpuAndProviderQuota",
        );
        const objectStorage = assertB45ClosedObjectKeys(
          obj.objectStorage,
          ["usedBytes", "capacityBytes", "writeIopsUtilizationBps"],
          "objectStorage",
        );
        const database = assertB45ClosedObjectKeys(
          obj.database,
          ["poolUtilizationBps", "cpuUtilizationBps", "replicationLagMs"],
          "database",
        );
        const queue = assertB45ClosedObjectKeys(
          obj.queue,
          ["depth", "maxSafeDepth", "consumerLagSeconds"],
          "queue",
        );
        const partnerBulkOrders = assertB45ClosedObjectKeys(
          obj.partnerBulkOrders,
          ["inflightBulkItems", "maxConcurrentBulkItems", "activeBurstPartnersCount"],
          "partnerBulkOrders",
        );

        const plan = evaluateB45CapacityAndSafeDegradationPlan({
          evaluatedAtIso: nowIso,
          campaignPeak: {
            currentRps: Number(campaignPeak.currentRps),
            projectedCampaignPeakRps: Number(campaignPeak.projectedCampaignPeakRps),
            maxProvisionedRps: Number(campaignPeak.maxProvisionedRps),
          },
          videoGpuAndProviderQuota: {
            gpuUtilizationBps: Number(videoGpuAndProviderQuota.gpuUtilizationBps),
            providerQuotaUsedBps: Number(videoGpuAndProviderQuota.providerQuotaUsedBps),
            videoQueueWaitSeconds: Number(videoGpuAndProviderQuota.videoQueueWaitSeconds),
          },
          objectStorage: {
            usedBytes: Number(objectStorage.usedBytes),
            capacityBytes: Number(objectStorage.capacityBytes),
            writeIopsUtilizationBps: Number(objectStorage.writeIopsUtilizationBps),
          },
          database: {
            poolUtilizationBps: Number(database.poolUtilizationBps),
            cpuUtilizationBps: Number(database.cpuUtilizationBps),
            replicationLagMs: Number(database.replicationLagMs),
          },
          queue: {
            depth: Number(queue.depth),
            maxSafeDepth: Number(queue.maxSafeDepth),
            consumerLagSeconds: Number(queue.consumerLagSeconds),
          },
          partnerBulkOrders: {
            inflightBulkItems: Number(partnerBulkOrders.inflightBulkItems),
            maxConcurrentBulkItems: Number(partnerBulkOrders.maxConcurrentBulkItems),
            activeBurstPartnersCount: Number(partnerBulkOrders.activeBurstPartnersCount),
          },
          ...(obj.targetGrossMarginFloorBps === undefined
            ? {}
            : { targetGrossMarginFloorBps: Number(obj.targetGrossMarginFloorBps) }),
          ...(obj.currentEstimatedGrossMarginBps === undefined
            ? {}
            : { currentEstimatedGrossMarginBps: Number(obj.currentEstimatedGrossMarginBps) }),
          ...(obj.requestedOverrides === undefined
            ? {}
            : { requestedOverrides: obj.requestedOverrides as Readonly<Record<string, unknown>> }),
        });

        const planId =
          obj.planId !== undefined
            ? requireB45Identifier(obj.planId, "planId")
            : `b45cap_${randomUUID().replace(/-/g, "").slice(0, 20)}`;

        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B45_CAPACITY_PLANS_COLLECTION,
          planId,
        );
        if (existing !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Capacity degradation plan '${planId}' already exists`,
          );
        }

        const record: B45CapacityPlanRecord = Object.freeze({
          planId,
          tenantId: actor.tenantId,
          plan,
          reason: gov.reason,
          caseTicketId: gov.caseTicketId,
          createdByActorId: actor.actorId,
          createdAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B45_CAPACITY_PLANS_COLLECTION,
          id: planId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b45-cap-create:${planId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b45.capacity_plan.recorded",
          resourceType: B45_CAPACITY_PLANS_COLLECTION,
          resourceId: planId,
          details: {
            degradationTier: plan.degradationTier,
            maxUtilizationBps: plan.maxUtilizationBps,
            safetyModerationEnabled: true,
            participantConsentEnforced: true,
            aiSyntheticLabelsEnforced: true,
            caseTicketId: gov.caseTicketId,
          },
        });

        return record;
      },
    });
  }
}

export function createB45ObservabilitySloCostService(
  runtime: LifeTimeMachineRuntimePort,
  options: { readonly now?: () => Date } = {},
): B45ObservabilitySloCostService {
  return new B45ObservabilitySloCostService(runtime, options);
}
