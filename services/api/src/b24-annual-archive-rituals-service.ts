import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  type ActorContext,
  type ConsentRecord,
  type ConsentScope,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
  type RightsRequestProjection,
} from "@ltm/core";
import {
  B11_ASSETS_COLLECTION,
  B11_DELETION_CONFLICTS_COLLECTION,
  B11_HOUSEHOLDS_COLLECTION,
} from "./b11-family-library-service.js";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
} from "./b17-safety-provenance-service.js";
import {
  B19_FREEZES_COLLECTION,
  B19_GRAPHS_COLLECTION,
} from "./b19-family-graph-service.js";
import {
  B20_SCENES_COLLECTION,
  B20_WITHDRAWALS_COLLECTION,
} from "./b20-multi-person-scenes-service.js";
import {
  B21_ESCALATIONS_COLLECTION,
  B21_PROJECTS_COLLECTION,
} from "./b21-child-safeguards-service.js";
import { B22_NARRATIVES_COLLECTION } from "./b22-future-self-narrative-service.js";
import {
  B24_CLOSURE_DIRECTIVES,
  B24_DELIVERABLE_KINDS,
  B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE,
  B24_MEMBER_SENSITIVITY_MODES,
  B24_MEMORIAL_VIDEO_AI_DISCLOSURE,
  B24_REMINDER_CHANNELS,
  B24_REMINDER_FREQUENCIES,
  B24_RITUAL_THEMES,
  B24_STEWARD_SCOPES,
  B24_SUPPORTED_POLICY_VERSIONS,
  assertB24ClosedObjectKeys,
  assertB24NonManipulativeReminderCopy,
  assertB24NonMedicalIllustrativeComparison,
  b24Sha256,
  buildB24OpenFormatArchivePackage,
  evaluateB24AnnualComparisonSummary,
  evaluateB24DeliverableAndReorderInheritance,
  evaluateB24ReminderControlsAndDispatch,
  evaluateB24SubscriptionExpiryRetention,
  extractB24UnsubscribeTokenTenantId,
  mintB24OneClickUnsubscribeToken,
  parseB24PolicyVersion,
  requireB24IdempotencyKey,
  requireB24Identifier,
  requireB24SafeText,
  requireB24Sha256,
  requireB24StrictBoolean,
  requireB24UtcIso,
  validateAndNormalizeB24RitualSchedule,
  validateB24LegacyContactAndClosurePlan,
  verifyB24OneClickUnsubscribeToken,
  type B24ClosureDirective,
  type B24DeliverableKind,
  type B24MemberSensitivityMode,
  type B24OpenArchiveItemInput,
  type B24OpenFormatArchivePackage,
  type B24PolicyVersion,
  type B24ReminderChannel,
  type B24ReminderDispatchDecision,
  type B24ReminderFrequency,
  type B24RitualTheme,
  type B24StewardScope,
  type B24SubscriptionExpiryEvaluation,
  type B24ValidatedAnnualComparison,
  type B24ValidatedLegacyAndClosurePlan,
} from "./b24-annual-archive-rituals-engine.js";

export const B24_TENANT_SECRETS_COLLECTION = "rituals.b24-tenant-secrets";
export const B24_RITUALS_COLLECTION = "rituals.b24-subscriptions";
export const B24_MEMBER_SENSITIVITY_COLLECTION = "rituals.b24-member-sensitivity";
export const B24_MAJORITY_TRANSITIONS_COLLECTION = "rituals.b24-majority-transitions";
export const B24_REFRESH_JOBS_COLLECTION = "rituals.b24-annual-refresh-jobs";
export const B24_BILLING_DEDUP_LEDGER_COLLECTION = "rituals.b24-billing-dedup-ledger";
export const B24_DELIVERABLES_COLLECTION = "rituals.b24-deliverables";
export const B24_LEGACY_PLANS_COLLECTION = "rituals.b24-legacy-closure-plans";
export const B24_ARCHIVE_EXPORTS_COLLECTION = "rituals.b24-archive-exports";
export const B24_ACTIONS_COLLECTION = "rituals.b24-actions";

const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";
const MEDIA_INTAKE_RESULTS_COLLECTION = "media.intake-results";

const PAID_PERMANENT_ORDER_STATUSES: ReadonlySet<string> = new Set([
  "paid",
  "in_production",
  "shipped",
  "reprint_window",
  "completed",
]);

const SENSITIVITY_PRECEDENCE: Readonly<Record<B24MemberSensitivityMode, number>> = Object.freeze({
  standard: 0,
  sensitive_gentle_archive_only: 1,
  estranged_immediate_cutoff: 2,
  deceased_immediate_cutoff: 3,
});

export const B24_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B24_TENANT_SECRETS_COLLECTION,
  B24_RITUALS_COLLECTION,
  B24_MEMBER_SENSITIVITY_COLLECTION,
  B24_MAJORITY_TRANSITIONS_COLLECTION,
  B24_REFRESH_JOBS_COLLECTION,
  B24_BILLING_DEDUP_LEDGER_COLLECTION,
  B24_DELIVERABLES_COLLECTION,
  B24_LEGACY_PLANS_COLLECTION,
  B24_ARCHIVE_EXPORTS_COLLECTION,
  B24_ACTIONS_COLLECTION,
]);

export const ALLOWED_B24_PURPOSES: ReadonlySet<string> = new Set([
  "annual_archive",
  "family_library",
  "family_scene",
  "future_self_narrative",
  "age_transformation",
  "product_operation",
  "privacy_rights",
  "compliance_audit",
]);

const B24_SUBJECT_MUTATION_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "guardian",
  "household_admin",
  "studio_operator",
  "partner_employee",
  "partner_admin",
  "platform_admin",
  "service_account",
]);

const B24_PRIVILEGED_AUDIT_READ_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "privacy_officer",
  "moderator",
  "auditor",
]);

const MAX_CAS_RETRIES = 6;
const STALE_CLAIM_TTL_MS = 15_000;

export interface B24RitualSubscriptionRecord {
  readonly ritualId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly title: string;
  readonly theme: B24RitualTheme;
  readonly scheduleSource: "user_selected";
  readonly dateInferenceApplied: false;
  readonly selectedMonth: number;
  readonly selectedDay: number;
  readonly utcOffsetMinutes: number;
  readonly nextScheduledAtIso: string;
  readonly participantIds: readonly string[];
  readonly containsMinor: boolean;
  readonly reminderChannels: readonly B24ReminderChannel[];
  readonly longTermArchiveOptIn: true;
  readonly reminderOptIn: boolean;
  readonly customReminderMessage: string;
  readonly frequency: B24ReminderFrequency;
  readonly quietHoursStartMinute: number;
  readonly quietHoursEndMinute: number;
  readonly paused: boolean;
  readonly pausedUntilIso: string | null;
  readonly mutedParticipantIds: readonly string[];
  readonly unsubscribedAt: string | null;
  readonly lastDispatchedAtIso: string | null;
  readonly dispatchCount: number;
  readonly subscriptionStatus: "active" | "expired" | "cancelled";
  readonly oneClickUnsubscribeToken: string;
  readonly policyVersion: B24PolicyVersion;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B24PublicRitualSubscriptionView
  extends Omit<B24RitualSubscriptionRecord, "oneClickUnsubscribeToken"> {
  readonly oneClickUnsubscribeToken?: string;
}

export interface B24MemberSensitivityRecord {
  readonly sensitivityId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly sensitivityMode: B24MemberSensitivityMode;
  readonly subjectScopedPropagation: boolean;
  readonly reasonNote: string | null;
  readonly affectedRitualIds: readonly string[];
  readonly immediatePushCutoffApplied: boolean;
  readonly updatedByActorId: string;
  readonly updatedAt: string;
}

export interface B24MajorityTransitionRecord {
  readonly participantId: string;
  readonly tenantId: string;
  readonly recordedByActorId: string;
  readonly reachedMajorityAt: string;
  readonly status: "awaiting_adult_self_reconfirmation" | "adult_self_reconfirmed";
  readonly reconfirmedByAdultActorId: string | null;
  readonly reconfirmedAt: string | null;
  readonly updatedAt: string;
}

export interface B24AnnualRefreshJobRecord {
  readonly refreshJobId: string;
  readonly ritualId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly dedupCycleKey: string;
  readonly cycleYear: number;
  readonly participantIds: readonly string[];
  readonly comparison: B24ValidatedAnnualComparison;
  readonly chargedCredits: number;
  readonly billingStatus: "charged_once" | "deduplicated_zero_additional_charge";
  readonly outputWorkId: string;
  readonly outputContentSha256: string;
  readonly visibleAiLabel: string;
  readonly status: "completed";
  readonly createdAt: string;
}

interface StoredB24BillingDedupRecord {
  readonly dedupCycleKey: string;
  readonly tenantId: string;
  readonly ritualId: string;
  readonly cycleYear: number;
  readonly refreshJobId: string;
  readonly chargedCredits: number;
  readonly claimedByNonce: string;
  readonly status: "claiming" | "settled" | "failed";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B24DeliverableRecord {
  readonly deliverableId: string;
  readonly ritualId: string;
  readonly parentDeliverableId: string | null;
  readonly reorderGenerationNumber: number;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly deliverableKind: B24DeliverableKind;
  readonly title: string;
  readonly dedicationNote: string | null;
  readonly participantIds: readonly string[];
  readonly referencedAssetIds: readonly string[];
  readonly referencedB20SceneId: string | null;
  readonly referencedB22NarrativeId: string | null;
  readonly inheritedArtifactVersion: string;
  readonly inheritedTemplateVersion: string;
  readonly inheritedPolicyVersion: string;
  readonly inheritedProvenanceSha256: string;
  readonly contentSha256: string;
  readonly visibleAiLabel: string;
  readonly containsMemorialDeceasedSubject: boolean;
  readonly paidPermanentEntitlement: boolean;
  readonly versionAndAuthorizationInherited: true;
  readonly status: "active";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B24LegacyClosurePlanRecord {
  readonly planId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly plan: B24ValidatedLegacyAndClosurePlan;
  readonly updatedAt: string;
}

export interface B24ArchiveExportRecord {
  readonly exportId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly exportedByActorId: string;
  readonly exportedByRole: "owner" | "designated_legacy_steward";
  readonly archivePackage: B24OpenFormatArchivePackage;
  readonly createdAt: string;
}

export interface B24ReminderEvaluationReceipt {
  readonly ritualId: string;
  readonly evaluatedAt: string;
  readonly decision: B24ReminderDispatchDecision;
  readonly dispatched: boolean;
  readonly updatedDispatchCount: number;
  readonly oneClickUnsubscribeUrlPath: string;
}

export interface B24OneClickUnsubscribeReceipt {
  readonly unsubscribed: true;
  readonly ritualId: string;
  readonly reminderOptIn: false;
  readonly unsubscribedAt: string;
}

interface StoredB24ActionEnvelope {
  readonly actionId: string;
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly status: "in_progress" | "completed" | "failed";
  readonly claimNonce: string;
  readonly resultKind:
    | "in_progress"
    | "ritual_ref"
    | "sensitivity_ref"
    | "majority_ref"
    | "refresh_job_ref"
    | "deliverable_ref"
    | "legacy_plan_ref"
    | "archive_export_ref"
    | "expiry_eval_json"
    | "reminder_eval_json";
  readonly refId: string | null;
  readonly secondaryRefId: string | null;
  readonly metadata: JsonObject;
  readonly startedAt: string;
  readonly updatedAt: string;
}

function systemActor(tenantId: string, requestId?: string): ActorContext {
  return {
    actorId: "system:b24-annual-archive-rituals",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
    purpose: "annual_archive",
    requestId: requestId ?? `req-b24-${randomUUID()}`,
    stepUp: true,
  };
}

function actorHasPermission(
  actor: ActorContext,
  requiredPerm: "record:read" | "record:create",
): boolean {
  const perms = Array.isArray(actor.permissions) ? actor.permissions : [];
  if (perms.includes("*")) return true;
  if (perms.includes(requiredPerm)) return true;
  if (
    requiredPerm === "record:create" &&
    (perms.includes("record:write") || perms.includes("record:*"))
  ) {
    return true;
  }
  if (requiredPerm === "record:read" && perms.includes("record:*")) {
    return true;
  }
  return false;
}

export function assertAuthenticatedB24Actor(
  actor: ActorContext,
  accessMode: "read" | "mutate" = "read",
): void {
  if (!actor.actorId || !actor.tenantId || actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B24 annual archive and family ritual endpoints",
    );
  }
  if (!ALLOWED_B24_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted on B24 annual archive and family ritual operations`,
    );
  }
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  if (accessMode === "read") {
    const canRead =
      actorHasPermission(actor, "record:read") ||
      roles.some((r) => B24_SUBJECT_MUTATION_ROLES.has(r) || B24_PRIVILEGED_AUDIT_READ_ROLES.has(r));
    if (!canRead) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller lacks 'record:read' permission for B24 annual archive and family rituals",
      );
    }
  } else {
    if (roles.includes("auditor") && !roles.some((r) => r !== "auditor")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Read-only auditor role cannot execute B24 annual archive or ritual mutations",
      );
    }
    if (!actorHasPermission(actor, "record:create") && !roles.includes("platform_admin")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller lacks 'record:create' permission for B24 annual archive and family ritual mutations",
      );
    }
    if (
      actor.identityKind !== "service_account" &&
      !roles.some((r) => B24_SUBJECT_MUTATION_ROLES.has(r))
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller role is not authorized to mutate B24 annual archive and family ritual resources",
      );
    }
  }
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

function toPublicRitualView(
  rec: B24RitualSubscriptionRecord,
  viewer: ActorContext,
): B24PublicRitualSubscriptionView {
  const { oneClickUnsubscribeToken, ...rest } = rec;
  if (viewer.actorId === rec.ownerActorId) {
    return Object.freeze({ ...rest, oneClickUnsubscribeToken });
  }
  return Object.freeze({ ...rest });
}

export class B24AnnualArchiveRitualsService {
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
      assertAuthenticatedB24Actor(actor, "read");
    }
    return Object.freeze({
      batchId: "B24",
      supportedPolicyVersions: [...B24_SUPPORTED_POLICY_VERSIONS],
      ritualThemes: [...B24_RITUAL_THEMES],
      reminderChannels: [...B24_REMINDER_CHANNELS],
      reminderFrequencies: [...B24_REMINDER_FREQUENCIES],
      deliverableKinds: [...B24_DELIVERABLE_KINDS],
      memberSensitivityModes: [...B24_MEMBER_SENSITIVITY_MODES],
      stewardScopes: [...B24_STEWARD_SCOPES],
      closureDirectives: [...B24_CLOSURE_DIRECTIVES],
      illustrativeComparisonDisclosure: B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE,
      memorialVideoAiDisclosure: B24_MEMORIAL_VIDEO_AI_DISCLOSURE,
      invariants: Object.freeze({
        userSelectedScheduleOnlyZeroDateInference: true,
        nonMedicalIllustrativeAnnualComparisonOnly: true,
        deliverableAndGiftReorderInheritVersionAndParticipantConsents: true,
        pauseFrequencyQuietHoursMemberMuteAndOneClickUnsubscribeEnforced: true,
        antiShameFearAndMissFutureCopyEnforced: true,
        deceasedAndEstrangedImmediateReminderCutoffWithSensitiveMode: true,
        minorReachingMajorityRequiresAdultSelfReconfirmation: true,
        subscriptionExpiryNeverDeletesPaidPermanentWorks: true,
        openFormatBagItJsonLdExportExcludesPrivateB23Dialogues: true,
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

  private async ensureTenantUnsubHmacHex(sys: ActorContext, nowIso: string): Promise<string> {
    const secretId = "b24_unsub_hmac_v1";
    const existing = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B24_TENANT_SECRETS_COLLECTION,
      secretId,
    );
    if (existing !== undefined && typeof existing.data.unsubHmacHex === "string") {
      return existing.data.unsubHmacHex;
    }
    const unsubHmacHex = randomBytes(32).toString("hex");
    try {
      const created = await this.runtime.createRecord(sys, {
        collection: B24_TENANT_SECRETS_COLLECTION,
        id: secretId,
        processingPurpose: "annual_archive",
        ownerActorId: sys.actorId,
        participantIds: [],
        data: { secretId, unsubHmacHex, createdAt: nowIso },
        idempotencyKey: `b24-init-hmac:${sys.tenantId}`,
      });
      return String(created.value.data.unsubHmacHex);
    } catch (err) {
      if (
        err instanceof DomainError &&
        (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
      ) {
        const raced = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_TENANT_SECRETS_COLLECTION,
          secretId,
        );
        if (raced !== undefined && typeof raced.data.unsubHmacHex === "string") {
          return raced.data.unsubHmacHex;
        }
      }
      throw err;
    }
  }

  // =========================================================================
  // Claim-First Idempotency
  // =========================================================================

  private computeActionId(actor: ActorContext, actionName: string, idem: string): string {
    return b24Sha256(`${actor.tenantId}\0${actor.actorId}\0${actionName}\0${idem}`);
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: JsonObject;
    readonly onReplay: (stored: StoredB24ActionEnvelope, nowIso: string) => Promise<T>;
    readonly onExecute: (
      actionId: string,
      nowIso: string,
    ) => Promise<{
      readonly result: T;
      readonly resultKind: Exclude<StoredB24ActionEnvelope["resultKind"], "in_progress">;
      readonly refId: string | null;
      readonly secondaryRefId?: string | null;
      readonly metadata?: JsonObject;
    }>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idem = requireB24IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = this.computeActionId(params.actor, params.actionName, idem);
    const fingerprintSha256 = b24Sha256({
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
        B24_ACTIONS_COLLECTION,
        actionId,
      );

      if (existingEnv === undefined) {
        const claimData: StoredB24ActionEnvelope = Object.freeze({
          actionId,
          actionName: params.actionName,
          actorId: params.actor.actorId,
          fingerprintSha256,
          status: "in_progress",
          claimNonce,
          resultKind: "in_progress",
          refId: null,
          secondaryRefId: null,
          metadata: {},
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const created = await this.runtime.createRecord(params.sys, {
            collection: B24_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "annual_archive",
            ownerActorId: params.actor.actorId,
            participantIds: [],
            data: claimData as unknown as JsonObject,
            idempotencyKey: `b24-act-claim:${actionId}:${claimNonce}`,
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
        const stored = existingEnv.data as unknown as StoredB24ActionEnvelope;
        if (
          stored.fingerprintSha256 !== fingerprintSha256 ||
          stored.actionName !== params.actionName
        ) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idem}' was already used with a different B24 request payload`,
          );
        }
        if (stored.status === "completed") {
          const replayVal = await params.onReplay(stored, nowIso);
          return Object.freeze({ value: replayVal, replayed: true });
        }
        if (stored.status === "in_progress") {
          const startedMs = Date.parse(stored.startedAt);
          if (Number.isFinite(startedMs) && this.clock().getTime() - startedMs < STALE_CLAIM_TTL_MS) {
            await delay(25);
            continue;
          }
        }
        const reclaimData: StoredB24ActionEnvelope = Object.freeze({
          ...stored,
          status: "in_progress",
          claimNonce,
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const updated = await this.runtime.updateRecord(params.sys, {
            collection: B24_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existingEnv.version,
            data: reclaimData as unknown as JsonObject,
            idempotencyKey: `b24-act-reclaim:${actionId}:v${existingEnv.version}:${claimNonce}`,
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
        `Concurrent B24 idempotent action '${params.actionName}' is still in progress; retry`,
        { retryable: true },
      );
    }

    const execNowIso = this.clock().toISOString();
    try {
      const outcome = await params.onExecute(actionId, execNowIso);
      const completedData: StoredB24ActionEnvelope = Object.freeze({
        actionId,
        actionName: params.actionName,
        actorId: params.actor.actorId,
        fingerprintSha256,
        status: "completed",
        claimNonce,
        resultKind: outcome.resultKind,
        refId: outcome.refId,
        secondaryRefId: outcome.secondaryRefId ?? null,
        metadata: outcome.metadata ?? {},
        startedAt: execNowIso,
        updatedAt: this.clock().toISOString(),
      });
      await this.runtime.updateRecord(params.sys, {
        collection: B24_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimedVersion,
        data: completedData as unknown as JsonObject,
        idempotencyKey: `b24-act-done:${actionId}:v${claimedVersion}:${claimNonce}`,
      });
      return Object.freeze({ value: outcome.result, replayed: false });
    } catch (err) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B24_ACTIONS_COLLECTION,
        actionId,
      );
      if (curEnv !== undefined && curEnv.data.claimNonce === claimNonce) {
        const failedData: StoredB24ActionEnvelope = Object.freeze({
          ...(curEnv.data as unknown as StoredB24ActionEnvelope),
          status: "failed",
          updatedAt: this.clock().toISOString(),
        });
        try {
          await this.runtime.updateRecord(params.sys, {
            collection: B24_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: curEnv.version,
            data: failedData as unknown as JsonObject,
            idempotencyKey: `b24-act-fail:${actionId}:v${curEnv.version}:${claimNonce}`,
          });
        } catch {
          // Best-effort release
        }
      }
      throw err;
    }
  }

  // =========================================================================
  // Live Cross-Batch Verification: B04 Participant/Consent/DSR, B05 Media,
  // B11 Library/Household/Paid-Permanent, B17 Safety, B19 Freezes, B20 Scenes,
  // B21 Child Escalation Freezes & Majority History, B22 Private Ownership
  // =========================================================================

  private async probeLiveB04ParticipantState(
    sys: ActorContext,
    participantId: string,
    nowIso: string,
  ): Promise<{
    readonly participantKnown: boolean;
    readonly participantActive: boolean;
    readonly minorStatus: "adult" | "minor" | "unknown";
  }> {
    try {
      await this.runtime.assertConsent(
        { ...sys, purpose: "annual_archive" },
        {
          participantIds: [participantId],
          purpose: "annual_archive",
          scope: { resource: "b24:identity-probe", action: "probe" },
          at: nowIso,
        },
      );
    } catch (err) {
      if (err instanceof DomainError) {
        if (
          err.code === "CONSENT_REQUIRED" &&
          err.message.includes("A durable participant registry entry is required")
        ) {
          return Object.freeze({
            participantKnown: false,
            participantActive: false,
            minorStatus: "unknown",
          });
        }
        if (
          err.code === "CONSENT_REQUIRED" &&
          err.message.includes("Participant registry authority is inactive or expired")
        ) {
          return Object.freeze({
            participantKnown: true,
            participantActive: false,
            minorStatus: "unknown",
          });
        }
        if (
          err.code !== "CONSENT_REQUIRED" &&
          err.code !== "CONSENT_WITHDRAWN" &&
          err.code !== "PROCESSING_RESTRICTED"
        ) {
          throw err;
        }
      } else {
        throw err;
      }
    }

    const probeGuardian: ActorContext = {
      actorId: "b24_minor_status_probe",
      tenantId: sys.tenantId,
      identityKind: "consumer",
      roles: ["consumer", "guardian"],
      guardianVerified: true,
      permissions: ["consent:grant"],
      purpose: "child_safeguarding",
      requestId: sys.requestId,
    };

    let minorStatus: "adult" | "minor" | "unknown" = "unknown";
    try {
      await this.runtime.grantConsent(probeGuardian, {
        participantId,
        purpose: "child_safeguarding",
        scope: { resource: `annual-archive:${participantId}`, actions: ["process"] },
        policyVersion: "b24-minor-status-probe-sentinel",
        grantorCapacity: "guardian",
        isMinor: false,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b24-ms-probe-${randomUUID()}`,
      });
    } catch (probeErr) {
      if (probeErr instanceof DomainError) {
        if (
          probeErr.code === "VALIDATION_FAILED" &&
          probeErr.message.includes("isMinor does not match")
        ) {
          minorStatus = "minor";
        } else if (probeErr.code === "GUARDIAN_VERIFICATION_REQUIRED") {
          minorStatus = "adult";
        } else if (
          probeErr.code === "CONSENT_REQUIRED" &&
          probeErr.message.includes("inactive or expired")
        ) {
          return Object.freeze({
            participantKnown: true,
            participantActive: false,
            minorStatus: "unknown",
          });
        } else if (probeErr.code === "RESOURCE_NOT_FOUND") {
          return Object.freeze({
            participantKnown: false,
            participantActive: false,
            minorStatus: "unknown",
          });
        }
      } else {
        throw probeErr;
      }
    }

    return Object.freeze({
      participantKnown: true,
      participantActive: true,
      minorStatus,
    });
  }

  private async probeLiveB04GuardianAuthorityForScope(
    sys: ActorContext,
    participantId: string,
    guardianActorId: string,
    scope: ConsentScope,
  ): Promise<boolean> {
    const probeGuardian: ActorContext = {
      actorId: guardianActorId,
      tenantId: sys.tenantId,
      identityKind: "consumer",
      roles: ["consumer", "guardian"],
      guardianVerified: true,
      permissions: ["consent:grant"],
      purpose: "child_safeguarding",
      requestId: sys.requestId,
    };
    try {
      await this.runtime.grantConsent(probeGuardian, {
        participantId,
        purpose: "child_safeguarding",
        scope: { resource: scope.resource, actions: [...scope.actions] },
        policyVersion: "b24-authority-probe-sentinel",
        grantorCapacity: "guardian",
        isMinor: true,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b24-ga-probe-${randomUUID()}`,
      });
      return false;
    } catch (err) {
      if (err instanceof DomainError) {
        if (
          err.code === "GUARDIAN_VERIFICATION_REQUIRED" ||
          err.code === "CONSENT_REQUIRED" ||
          err.code === "RESOURCE_NOT_FOUND" ||
          err.code === "AUTH_FORBIDDEN" ||
          (err.code === "VALIDATION_FAILED" && err.message.includes("isMinor does not match"))
        ) {
          return false;
        }
        if (
          err.code === "VALIDATION_FAILED" ||
          err.code === "DEPENDENCY_UNAVAILABLE" ||
          err.code === "CONFIGURATION_INVALID"
        ) {
          return true;
        }
      }
      throw err;
    }
  }

  private async probeLiveB04AdultSelfOwnership(
    sys: ActorContext,
    participantId: string,
    candidateActorId: string,
  ): Promise<boolean> {
    const probeSelf: ActorContext = {
      actorId: candidateActorId,
      tenantId: sys.tenantId,
      identityKind: "consumer",
      roles: ["consumer"],
      guardianVerified: false,
      permissions: ["consent:grant:self"],
      purpose: "annual_archive",
      requestId: sys.requestId,
    };
    try {
      await this.runtime.grantConsent(probeSelf, {
        participantId,
        purpose: "annual_archive",
        scope: { resource: `annual-archive:${participantId}`, actions: ["process"] },
        policyVersion: "b24-self-probe-sentinel",
        grantorCapacity: "self",
        isMinor: false,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b24-self-probe-${randomUUID()}`,
      });
      return false;
    } catch (err) {
      if (err instanceof DomainError) {
        if (
          err.code === "AUTH_FORBIDDEN" ||
          err.code === "CONSENT_REQUIRED" ||
          err.code === "RESOURCE_NOT_FOUND"
        ) {
          return false;
        }
        if (
          (err.code === "VALIDATION_FAILED" && !err.message.includes("isMinor does not match")) ||
          err.code === "DEPENDENCY_UNAVAILABLE" ||
          err.code === "CONFIGURATION_INVALID"
        ) {
          return true;
        }
      }
      throw err;
    }
  }

  private computeRightsSubjectRef(tenantId: string, participantId: string): string {
    return `subject_${b24Sha256(`${tenantId}\n${participantId}`).slice(0, 16)}`;
  }

  private async paginateAllRightsRequests(
    reader: ActorContext,
  ): Promise<readonly RightsRequestProjection[]> {
    const all: RightsRequestProjection[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.listRightsRequests(reader, {
        limit: 200,
        ...(cursor === undefined ? {} : { cursor }),
      });
      all.push(...page);
      if (page.length < 200) break;
      const nextCursor = page[page.length - 1]!.requestId;
      if (seenCursors.has(nextCursor)) {
        throw new DomainError("INTERNAL_ERROR", "Cursor cycle scanning B04 rights requests");
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }
    return all;
  }

  private async getBlockingRightsRequestParticipantSet(
    sys: ActorContext,
    participantIds: readonly string[],
    purposes: readonly string[],
  ): Promise<ReadonlySet<string>> {
    const blocked = new Set<string>();
    const sysReader: ActorContext = {
      ...sys,
      purpose: "privacy_rights",
      permissions: ["*", "rights-request:read:any"],
    };
    const allReqs = await this.paginateAllRightsRequests(sysReader);
    if (allReqs.length === 0) return blocked;
    const purposeSet = new Set(purposes);

    for (const pid of participantIds) {
      const subjectRef = this.computeRightsSubjectRef(sys.tenantId, pid);
      for (const req of allReqs) {
        if (
          (req.requestType !== "delete" &&
            req.requestType !== "restrict_processing" &&
            req.requestType !== "withdraw") ||
          req.status === "denied"
        ) {
          continue;
        }
        if (req.subjectReference !== subjectRef) continue;
        if (
          req.requestedProcessingPurpose === "all" ||
          purposeSet.has(req.requestedProcessingPurpose) ||
          req.requestedProcessingPurpose === "child_safeguarding"
        ) {
          blocked.add(pid);
        }
      }
    }
    return blocked;
  }

  private async getUpstreamB21AndB19FrozenParticipantSet(
    sys: ActorContext,
    participantIds: readonly string[],
  ): Promise<ReadonlySet<string>> {
    const frozen = new Set<string>();
    if (participantIds.length === 0) return frozen;
    const pidSet = new Set(participantIds);

    // 1. B21 minor projects frozen or purged
    const b21Projs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B21_PROJECTS_COLLECTION,
      (d) =>
        typeof d.participantId === "string" &&
        pidSet.has(d.participantId) &&
        (d.status === "frozen_escalation" || d.status === "purged_by_guardian"),
    );
    for (const p of b21Projs) {
      frozen.add(String(p.data.participantId));
    }

    // 2. B21 open safety escalations
    const b21Escs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B21_ESCALATIONS_COLLECTION,
      (d) =>
        typeof d.participantId === "string" &&
        pidSet.has(d.participantId) &&
        d.status === "open",
    );
    for (const e of b21Escs) {
      frozen.add(String(e.data.participantId));
    }

    // 3. B19 family dispute / guardianship freezes
    const b19Freezes = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B19_FREEZES_COLLECTION,
      (d) => d.status === "active_frozen" || d.resolution === null,
    );
    if (b19Freezes.length > 0) {
      const frozenGraphIds = new Set<string>();
      for (const f of b19Freezes) {
        if (typeof f.data.targetParticipantId === "string" && pidSet.has(f.data.targetParticipantId)) {
          frozen.add(f.data.targetParticipantId);
        }
        if (Array.isArray(f.data.affectedParticipantIds)) {
          for (const ap of f.data.affectedParticipantIds) {
            if (typeof ap === "string" && pidSet.has(ap)) frozen.add(ap);
          }
        }
        if (typeof f.data.graphId === "string") {
          frozenGraphIds.add(f.data.graphId);
        }
      }
      if (frozenGraphIds.size > 0) {
        for (const gid of frozenGraphIds) {
          const gEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B19_GRAPHS_COLLECTION,
            gid,
          );
          if (gEnv !== undefined && Array.isArray(gEnv.data.participants)) {
            for (const node of gEnv.data.participants) {
              if (
                node !== null &&
                typeof node === "object" &&
                typeof (node as Record<string, unknown>).participantId === "string"
              ) {
                const npid = String((node as Record<string, unknown>).participantId);
                if (pidSet.has(npid)) frozen.add(npid);
              }
            }
          }
        }
      }
    }

    // 4. Direct B19 high_risk_frozen graphs
    const b19FrozenGraphs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B19_GRAPHS_COLLECTION,
      (d) => d.status === "high_risk_frozen",
    );
    for (const g of b19FrozenGraphs) {
      if (Array.isArray(g.data.participants)) {
        for (const node of g.data.participants) {
          if (
            node !== null &&
            typeof node === "object" &&
            typeof (node as Record<string, unknown>).participantId === "string"
          ) {
            const npid = String((node as Record<string, unknown>).participantId);
            if (pidSet.has(npid)) frozen.add(npid);
          }
        }
      }
    }

    return frozen;
  }

  private async participantHasMinorHistory(
    sys: ActorContext,
    participantId: string,
    preloadedConsents?: readonly ConsentRecord[],
  ): Promise<boolean> {
    const consents =
      preloadedConsents ??
      (await this.runtime.listConsents({ ...sys, purpose: "annual_archive" }, participantId));
    if (consents.some((c) => c.isMinor === true || c.grantorCapacity === "guardian")) {
      return true;
    }
    const b21Projs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B21_PROJECTS_COLLECTION,
      (d) => d.participantId === participantId,
    );
    if (b21Projs.length > 0) return true;
    const majEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B24_MAJORITY_TRANSITIONS_COLLECTION,
      participantId,
    );
    return majEnv !== undefined;
  }

  private consentMatchesB24Resource(c: ConsentRecord, participantId: string): boolean {
    const res = typeof c.scope?.resource === "string" ? c.scope.resource : "";
    return (
      res === `annual-archive:${participantId}` ||
      res === `privacy.subject:${participantId}` ||
      res === `participant:${participantId}` ||
      res === `family:${participantId}` ||
      res === `library:${participantId}` ||
      res === `family-scene:${participantId}` ||
      res === `future-self:${participantId}` ||
      res === `child-safety:${participantId}` ||
      res === "*"
    );
  }

  private async evaluateParticipantsAuthorization(params: {
    readonly sys: ActorContext;
    readonly participantIds: readonly string[];
    readonly acceptedPurposes: readonly string[];
    readonly nowIso: string;
    readonly throwOnFailure: boolean;
  }): Promise<{
    readonly containsMinor: boolean;
    readonly activeAuthorizedParticipantIds: readonly string[];
    readonly unconfirmedCameOfAgeParticipantIds: readonly string[];
  }> {
    let containsMinor = false;
    const activeAuthorized: string[] = [];
    const unconfirmedCameOfAge = new Set<string>();

    const dsrBlockedSet = await this.getBlockingRightsRequestParticipantSet(
      params.sys,
      params.participantIds,
      params.acceptedPurposes,
    );
    const upstreamFrozenSet = await this.getUpstreamB21AndB19FrozenParticipantSet(
      params.sys,
      params.participantIds,
    );

    const nowMs = Date.parse(params.nowIso);

    for (const pid of params.participantIds) {
      if (upstreamFrozenSet.has(pid)) {
        if (params.throwOnFailure) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B24 processing for participant '${pid}' is blocked by an active B21 child-safety escalation or B19 family dispute freeze`,
            {
              httpStatus: 422,
              details: { reasonCode: "UPSTREAM_B21_OR_B19_SAFETY_FREEZE_ACTIVE", participantId: pid },
            },
          );
        }
        continue;
      }

      if (dsrBlockedSet.has(pid)) {
        if (params.throwOnFailure) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Annual archive/ritual processing is blocked by an active data-subject rights request for participant '${pid}'`,
            {
              httpStatus: 422,
              details: { reasonCode: "PARTICIPANT_RIGHTS_REQUEST_ACTIVE", participantId: pid },
            },
          );
        }
        continue;
      }

      const majorityEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B24_MAJORITY_TRANSITIONS_COLLECTION,
        pid,
      );
      const majorityRec =
        majorityEnv === undefined
          ? null
          : (majorityEnv.data as unknown as B24MajorityTransitionRecord);
      const hasConfirmedAdultTransition = majorityRec?.status === "adult_self_reconfirmed";

      if (majorityRec !== null && !hasConfirmedAdultTransition) {
        unconfirmedCameOfAge.add(pid);
        if (params.throwOnFailure) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            `B24 Constraint 2: Participant '${pid}' has reached legal majority and must directly reconfirm adult self-consent before ritual refresh, deliverable reorder, or archive use`,
            {
              httpStatus: 403,
              details: {
                reasonCode: "ADULT_MAJORITY_RECONFIRMATION_REQUIRED",
                participantId: pid,
              },
            },
          );
        }
        continue;
      }

      const probe = await this.probeLiveB04ParticipantState(params.sys, pid, params.nowIso);
      if (!probe.participantKnown || !probe.participantActive) {
        if (params.throwOnFailure) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            `Active B04 participant registry entry is required for '${pid}'`,
            { httpStatus: 403, details: { participantId: pid } },
          );
        }
        continue;
      }

      const consents = await this.runtime.listConsents(
        { ...params.sys, purpose: "annual_archive" },
        pid,
      );

      // P0-3: If B04 has promoted a former minor to adult ("adult"), require explicit adult self-reconfirmation
      // even if recordMinorMajorityTransition was never manually called!
      if (probe.minorStatus === "adult" && !hasConfirmedAdultTransition) {
        const hadMinorHistory = await this.participantHasMinorHistory(params.sys, pid, consents);
        if (hadMinorHistory) {
          unconfirmedCameOfAge.add(pid);
          if (params.throwOnFailure) {
            throw new DomainError(
              "CONSENT_REQUIRED",
              `B24 Constraint 2: Former minor participant '${pid}' is now registered as an adult in B04 and must directly reconfirm adult self-consent`,
              {
                httpStatus: 403,
                details: {
                  reasonCode: "ADULT_MAJORITY_RECONFIRMATION_REQUIRED",
                  participantId: pid,
                },
              },
            );
          }
          continue;
        }
      }

      const isMinor = !hasConfirmedAdultTransition && probe.minorStatus === "minor";
      if (isMinor) {
        containsMinor = true;
      }

      const candidates = consents.filter((c) => {
        if (!params.acceptedPurposes.includes(c.purpose)) return false;
        if (!this.consentMatchesB24Resource(c, pid)) return false;
        if (c.status !== "active" || c.withdrawnAt !== null) return false;
        if (c.expiresAt !== null && Date.parse(c.expiresAt) <= nowMs) return false;
        // P0-3 + Constraint 2: Any adult participant (whether promoted from minor or always adult) MUST use adult 'self' consent, never minor/guardian consent!
        if (!isMinor && (c.grantorCapacity !== "self" || c.isMinor === true)) {
          return false;
        }
        return true;
      });

      let verified = false;
      for (const candidate of candidates) {
        const firstAction = candidate.scope.actions[0] ?? "process";
        try {
          await this.runtime.assertConsent(
            { ...params.sys, purpose: candidate.purpose },
            {
              participantIds: [pid],
              purpose: candidate.purpose,
              scope: { resource: candidate.scope.resource, action: firstAction },
              at: params.nowIso,
            },
          );
        } catch {
          continue;
        }
        if (isMinor) {
          if (candidate.grantorCapacity !== "guardian") continue;
          const liveGuardian = await this.probeLiveB04GuardianAuthorityForScope(
            params.sys,
            pid,
            candidate.grantorActorId,
            candidate.scope,
          );
          if (!liveGuardian) continue;
        }
        verified = true;
        break;
      }

      if (!verified) {
        if (params.throwOnFailure) {
          const hadWithdrawn = consents.some(
            (c) =>
              params.acceptedPurposes.includes(c.purpose) &&
              (c.status === "withdrawn" || c.withdrawnAt !== null),
          );
          if (hadWithdrawn) {
            throw new DomainError(
              "CONSENT_WITHDRAWN",
              `Authorization for participant '${pid}' has been withdrawn`,
              { details: { reasonCode: "PARTICIPANT_CONSENT_WITHDRAWN", participantId: pid } },
            );
          }
          throw new DomainError(
            "CONSENT_REQUIRED",
            `Active per-participant consent (${params.acceptedPurposes.join("|")}) is required for '${pid}'`,
            {
              httpStatus: 403,
              details: { reasonCode: "PARTICIPANT_CONSENT_REQUIRED", participantId: pid },
            },
          );
        }
        continue;
      }

      activeAuthorized.push(pid);
    }

    return Object.freeze({
      containsMinor,
      activeAuthorizedParticipantIds: Object.freeze(activeAuthorized),
      unconfirmedCameOfAgeParticipantIds: Object.freeze(Array.from(unconfirmedCameOfAge)),
    });
  }

  private async buildSharedHouseholdCoMemberActors(
    sys: ActorContext,
    ownerActorId: string,
  ): Promise<ReadonlySet<string>> {
    const allowedOwners = new Set<string>([ownerActorId]);
    const households = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B11_HOUSEHOLDS_COLLECTION,
      (d) =>
        d.status === "active" &&
        Array.isArray(d.members) &&
        d.members.some(
          (m) =>
            m !== null &&
            typeof m === "object" &&
            (m as Record<string, unknown>).actorId === ownerActorId,
        ),
    );
    for (const h of households) {
      if (Array.isArray(h.data.members)) {
        for (const m of h.data.members) {
          if (
            m !== null &&
            typeof m === "object" &&
            typeof (m as Record<string, unknown>).actorId === "string"
          ) {
            allowedOwners.add(String((m as Record<string, unknown>).actorId));
          }
        }
      }
    }
    return allowedOwners;
  }

  /**
   * P0-2 & Negative Case 2:
   * - Verifies cross-actor ownership/household boundaries on referenced B22 narratives (strict owner-only!),
   *   B20 scenes, B11 library assets, B05 media intakes, and B17 work certificates.
   * - Unions all participantIds discovered on referenced records so group-photo subjects cannot be smuggled
   *   into a 1-person ritual without consent/majority checks.
   * - Returns all withdrawn/deleted/quarantined/frozen asset/work/scene/narrative IDs.
   */
  private async inspectReferencedAssetsOwnershipParticipantsAndRevocations(params: {
    readonly sys: ActorContext;
    readonly ritualOwnerActorId: string;
    readonly ritualParticipantIds: readonly string[];
    readonly assetIds: readonly string[];
    readonly workIds?: readonly string[];
    readonly b20SceneId?: string | null;
    readonly b22NarrativeId?: string | null;
    readonly enforceOwnershipThrow: boolean;
    readonly throwOnOpenSafetyCircuit?: boolean;
  }): Promise<{
    readonly revokedOrUnauthorizedRefIds: readonly string[];
    readonly discoveredParticipantIds: readonly string[];
  }> {
    const openCircuits = await this.scanAllInCollection<Record<string, unknown>>(
      params.sys,
      B17_RISK_CIRCUITS_COLLECTION,
      (d) => typeof d.status !== "string" || d.status !== "closed",
    );
    if (openCircuits.length > 0 && params.throwOnOpenSafetyCircuit !== false) {
      throw new DomainError(
        "DEPENDENCY_UNAVAILABLE",
        "Upstream B17 safety risk circuit is open; B24 annual generation and deliverable assembly are paused",
        { httpStatus: 503, retryable: true, details: { reasonCode: "B17_RISK_CIRCUIT_OPEN" } },
      );
    }

    const allowedHouseholdOwners = await this.buildSharedHouseholdCoMemberActors(
      params.sys,
      params.ritualOwnerActorId,
    );
    const ritualPidsSet = new Set(params.ritualParticipantIds);
    const discoveredPids = new Set<string>();
    const revokedIds = new Set<string>();

    const recordPidsFrom = (data: Record<string, unknown>, env: RecordEnvelope<JsonObject>): void => {
      if (typeof data.participantId === "string") discoveredPids.add(data.participantId);
      if (Array.isArray(data.participantIds)) {
        for (const p of data.participantIds) {
          if (typeof p === "string") discoveredPids.add(p);
        }
      }
      for (const p of env.participantIds) {
        if (typeof p === "string") discoveredPids.add(p);
      }
    };

    const verifySharedOrOwnedRecord = (
      refId: string,
      label: string,
      data: Record<string, unknown>,
      env: RecordEnvelope<JsonObject>,
    ): boolean => {
      const recOwner =
        typeof data.ownerActorId === "string"
          ? data.ownerActorId
          : typeof env.ownerActorId === "string"
            ? env.ownerActorId
            : null;
      if (recOwner === null || allowedHouseholdOwners.has(recOwner)) {
        return true;
      }
      // Also allow if the record explicitly belongs to a participant in the ritual AND is not a private-owner-only B22 narrative
      const recPids: string[] = [];
      if (typeof data.participantId === "string") recPids.push(data.participantId);
      if (Array.isArray(data.participantIds)) {
        for (const p of data.participantIds) if (typeof p === "string") recPids.push(p);
      }
      if (recPids.length > 0 && recPids.every((p) => ritualPidsSet.has(p))) {
        return true;
      }
      if (params.enforceOwnershipThrow) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Cross-actor reference to ${label} '${refId}' owned by another user is forbidden`,
          { details: { reasonCode: "CROSS_ACTOR_RESOURCE_REFERENCE_FORBIDDEN", refId } },
        );
      }
      revokedIds.add(refId);
      return false;
    };

    const assetSet = new Set(params.assetIds);
    if (assetSet.size > 0) {
      // 1. B05 media.deletion-receipts
      const delReceipts = await this.scanAllInCollection<Record<string, unknown>>(
        params.sys,
        MEDIA_DELETION_RECEIPTS_COLLECTION,
        (d, env) =>
          (typeof d.assetId === "string" && assetSet.has(d.assetId)) ||
          (typeof d.mediaAssetId === "string" && assetSet.has(d.mediaAssetId)) ||
          assetSet.has(env.id),
      );
      for (const r of delReceipts) {
        const aid =
          typeof r.data.assetId === "string"
            ? r.data.assetId
            : typeof r.data.mediaAssetId === "string"
              ? r.data.mediaAssetId
              : r.id;
        revokedIds.add(aid);
      }

      // 2. B05 media.intake-results
      const intakes = await this.scanAllInCollection<Record<string, unknown>>(
        params.sys,
        MEDIA_INTAKE_RESULTS_COLLECTION,
        (d, env) =>
          (typeof d.assetId === "string" && assetSet.has(d.assetId)) || assetSet.has(env.id),
      );
      for (const intake of intakes) {
        const aid = typeof intake.data.assetId === "string" ? intake.data.assetId : intake.id;
        verifySharedOrOwnedRecord(aid, "media intake asset", intake.data, intake);
        recordPidsFrom(intake.data, intake);
        const st = intake.data.status;
        if (
          st === "deleted" ||
          st === "withdrawn" ||
          st === "quarantined" ||
          st === "rejected" ||
          intake.data.withdrawn === true
        ) {
          revokedIds.add(aid);
        }
      }

      // 3. B11 family library assets & open deletion conflicts
      for (const aid of assetSet) {
        const b11Env = await tryGetRecord<JsonObject>(
          this.runtime,
          params.sys,
          B11_ASSETS_COLLECTION,
          aid,
        );
        if (b11Env !== undefined) {
          verifySharedOrOwnedRecord(aid, "B11 library asset", b11Env.data, b11Env);
          recordPidsFrom(b11Env.data, b11Env);
          const ls = b11Env.data.lifecycleState;
          if (ls === "deleted" || ls === "pending_erasure" || ls === "deletion_conflict_frozen") {
            revokedIds.add(aid);
          }
        }
      }
      const b11MatchingUpstream = await this.scanAllInCollection<Record<string, unknown>>(
        params.sys,
        B11_ASSETS_COLLECTION,
        (d) => typeof d.upstreamRefId === "string" && assetSet.has(d.upstreamRefId),
      );
      for (const env of b11MatchingUpstream) {
        const aid = String(env.data.upstreamRefId);
        verifySharedOrOwnedRecord(aid, "B11 library upstream asset", env.data, env);
        recordPidsFrom(env.data, env);
        const ls = env.data.lifecycleState;
        if (ls === "deleted" || ls === "pending_erasure" || ls === "deletion_conflict_frozen") {
          revokedIds.add(aid);
        }
      }

      const b11Conflicts = await this.scanAllInCollection<Record<string, unknown>>(
        params.sys,
        B11_DELETION_CONFLICTS_COLLECTION,
        (d) =>
          typeof d.assetId === "string" &&
          assetSet.has(d.assetId) &&
          d.status !== "resolved_retained",
      );
      for (const c of b11Conflicts) {
        revokedIds.add(String(c.data.assetId));
      }
    }

    // 4. B17 work provenance certificates
    const workSet = new Set(params.workIds ?? []);
    if (workSet.size > 0) {
      const certs = await this.scanAllInCollection<Record<string, unknown>>(
        params.sys,
        B17_CERTIFICATES_COLLECTION,
        (d, env) => (typeof d.workId === "string" && workSet.has(d.workId)) || workSet.has(env.id),
      );
      for (const cEnv of certs) {
        const wid = String(cEnv.data.workId ?? cEnv.id);
        verifySharedOrOwnedRecord(wid, "B17 certified work", cEnv.data, cEnv);
        recordPidsFrom(cEnv.data, cEnv);
        const ls = cEnv.data.lifecycleStatus;
        const st = cEnv.data.status;
        if (
          (typeof ls === "string" && ls !== "certified_active") ||
          (typeof st === "string" && st !== "certified_active" && st !== "active")
        ) {
          revokedIds.add(wid);
        }
      }
    }

    // 5. B20 multi-person family scene ownership, participant union & withdrawals
    if (params.b20SceneId) {
      const sceneEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B20_SCENES_COLLECTION,
        params.b20SceneId,
      );
      if (sceneEnv === undefined) {
        revokedIds.add(params.b20SceneId);
      } else {
        verifySharedOrOwnedRecord(params.b20SceneId, "B20 multi-person scene", sceneEnv.data, sceneEnv);
        recordPidsFrom(sceneEnv.data, sceneEnv);
        const st = sceneEnv.data.status;
        const withdrawnPids = Array.isArray(sceneEnv.data.withdrawnParticipantIds)
          ? sceneEnv.data.withdrawnParticipantIds
          : [];
        if (st !== "active" || withdrawnPids.length > 0) {
          revokedIds.add(params.b20SceneId);
        }
        const rootSceneId =
          typeof sceneEnv.data.rootSceneId === "string"
            ? sceneEnv.data.rootSceneId
            : params.b20SceneId;
        const b20Withdrawals = await this.scanAllInCollection<Record<string, unknown>>(
          params.sys,
          B20_WITHDRAWALS_COLLECTION,
          (d) => d.rootSceneId === rootSceneId || d.targetSceneId === params.b20SceneId,
        );
        if (b20Withdrawals.length > 0) {
          revokedIds.add(params.b20SceneId);
        }
      }
    }

    // 6. B22 future-self narrative: STRICT private_owner_only check (sharedWithFamilyByDefault === false)!
    if (params.b22NarrativeId) {
      const narEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B22_NARRATIVES_COLLECTION,
        params.b22NarrativeId,
      );
      if (narEnv === undefined) {
        revokedIds.add(params.b22NarrativeId);
      } else {
        const narOwner =
          typeof narEnv.data.ownerActorId === "string"
            ? narEnv.data.ownerActorId
            : narEnv.ownerActorId;
        if (narOwner !== params.ritualOwnerActorId) {
          if (params.enforceOwnershipThrow) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `B22 future-self narratives are private_owner_only; referencing narrative '${params.b22NarrativeId}' owned by another user is forbidden`,
              {
                details: {
                  reasonCode: "CROSS_USER_PRIVATE_B22_NARRATIVE_FORBIDDEN",
                  narrativeId: params.b22NarrativeId,
                },
              },
            );
          }
          revokedIds.add(params.b22NarrativeId);
        } else {
          recordPidsFrom(narEnv.data, narEnv);
          if (narEnv.data.status === "purged_by_owner") {
            revokedIds.add(params.b22NarrativeId);
          }
        }
      }
    }

    return Object.freeze({
      revokedOrUnauthorizedRefIds: Object.freeze(Array.from(revokedIds)),
      discoveredParticipantIds: Object.freeze(Array.from(discoveredPids)),
    });
  }

  private assertOwnerOrPrivilegedReader(
    actor: ActorContext,
    ownerActorId: string,
    allowAuditReader: boolean,
  ): void {
    if (actor.actorId === ownerActorId) return;
    const roles = Array.isArray(actor.roles) ? actor.roles : [];
    if (allowAuditReader && roles.some((r) => B24_PRIVILEGED_AUDIT_READ_ROLES.has(r))) {
      return;
    }
    if (!allowAuditReader && roles.includes("platform_admin") && actor.stepUp === true) {
      return;
    }
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Caller is not the owner of this B24 family ritual or archive resource",
    );
  }

  private async actorIsSubjectOrGuardianOfParticipant(
    sys: ActorContext,
    actor: ActorContext,
    participantId: string,
    nowIso: string,
  ): Promise<{
    readonly authorizedForSubjectWideControl: boolean;
    readonly probe: {
      readonly participantKnown: boolean;
      readonly participantActive: boolean;
      readonly minorStatus: "adult" | "minor" | "unknown";
    };
  }> {
    const probe = await this.probeLiveB04ParticipantState(sys, participantId, nowIso);
    const roles = Array.isArray(actor.roles) ? actor.roles : [];
    if (
      actor.identityKind === "service_account" ||
      (actor.stepUp === true &&
        (roles.includes("platform_admin") || roles.includes("privacy_officer")))
    ) {
      return { authorizedForSubjectWideControl: true, probe };
    }
    if (!probe.participantKnown) {
      return { authorizedForSubjectWideControl: false, probe };
    }
    if (probe.minorStatus === "adult") {
      const isSelf = await this.probeLiveB04AdultSelfOwnership(sys, participantId, actor.actorId);
      if (isSelf) return { authorizedForSubjectWideControl: true, probe };
    } else if (probe.minorStatus === "minor") {
      const isLiveGuardian = await this.probeLiveB04GuardianAuthorityForScope(
        sys,
        participantId,
        actor.actorId,
        { resource: `privacy.subject:${participantId}`, actions: ["process"] },
      );
      if (isLiveGuardian) {
        return { authorizedForSubjectWideControl: true, probe };
      }
    }
    const consents = await this.runtime.listConsents(
      { ...sys, purpose: "annual_archive" },
      participantId,
    );
    const wasRecordedGuardianOrSelf = consents.some(
      (c) =>
        c.grantorActorId === actor.actorId &&
        (c.grantorCapacity === "guardian" || c.grantorCapacity === "self"),
    );
    return { authorizedForSubjectWideControl: wasRecordedGuardianOrSelf, probe };
  }

  // =========================================================================
  // 1. B24-R01: Create, Get & List User-Selected Non-Inferred Ritual Subscriptions
  // =========================================================================

  async createRitualSubscription(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24PublicRitualSubscriptionView; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      [
        "ritualId",
        "title",
        "theme",
        "scheduleSource",
        "selectedMonth",
        "selectedDay",
        "utcOffsetMinutes",
        "participantIds",
        "reminderChannels",
        "longTermArchiveOptIn",
        "reminderOptIn",
        "customReminderMessage",
        "frequency",
        "quietHoursStartMinute",
        "quietHoursEndMinute",
        "policyVersion",
      ],
      "createRitualSubscription",
    );

    const requestedRitualId =
      obj.ritualId === undefined ? null : requireB24Identifier(obj.ritualId, "ritualId");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.createRitualSubscription",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_RITUALS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Replayed B24 ritual subscription not found");
        }
        return toPublicRitualView(env.data as unknown as B24RitualSubscriptionRecord, actor);
      },
      onExecute: async (_actionId, nowIso) => {
        const schedule = validateAndNormalizeB24RitualSchedule({
          title: obj.title as string,
          theme: obj.theme as B24RitualTheme,
          scheduleSource: String(obj.scheduleSource ?? ""),
          selectedMonth: obj.selectedMonth as number,
          selectedDay: obj.selectedDay as number,
          ...(obj.utcOffsetMinutes === undefined
            ? {}
            : { utcOffsetMinutes: obj.utcOffsetMinutes as number }),
          participantIds: obj.participantIds as readonly string[],
          reminderChannels: obj.reminderChannels as readonly B24ReminderChannel[],
          longTermArchiveOptIn: obj.longTermArchiveOptIn as boolean,
          reminderOptIn: obj.reminderOptIn as boolean,
          ...(obj.customReminderMessage === undefined
            ? {}
            : { customReminderMessage: obj.customReminderMessage as string | null }),
          ...(obj.frequency === undefined
            ? {}
            : { frequency: obj.frequency as B24ReminderFrequency }),
          ...(obj.quietHoursStartMinute === undefined
            ? {}
            : { quietHoursStartMinute: obj.quietHoursStartMinute as number }),
          ...(obj.quietHoursEndMinute === undefined
            ? {}
            : { quietHoursEndMinute: obj.quietHoursEndMinute as number }),
          ...(obj.policyVersion === undefined
            ? {}
            : { policyVersion: obj.policyVersion as B24PolicyVersion }),
          nowIso,
        });

        const authEval = await this.evaluateParticipantsAuthorization({
          sys,
          participantIds: schedule.participantIds,
          acceptedPurposes: ["annual_archive", "family_library", "age_transformation"],
          nowIso,
          throwOnFailure: true,
        });

        if (authEval.containsMinor && actor.guardianVerified !== true) {
          throw new DomainError(
            "GUARDIAN_VERIFICATION_REQUIRED",
            "Verified guardian authority is required when scheduling a family ritual involving a minor participant",
          );
        }

        const ritualId =
          requestedRitualId ?? `b24rit_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_RITUALS_COLLECTION,
          ritualId,
        );
        if (existing !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `B24 ritual subscription '${ritualId}' already exists`,
          );
        }

        const sensitivityModes = await this.loadMemberSensitivityMap(
          sys,
          actor.actorId,
          schedule.participantIds,
        );
        const autoPausedForBereavement = schedule.participantIds.some(
          (pid) => (sensitivityModes[pid] ?? "standard") !== "standard",
        );

        const hmacHex = await this.ensureTenantUnsubHmacHex(sys, nowIso);
        const oneClickUnsubscribeToken = mintB24OneClickUnsubscribeToken({
          tenantSecretHex: hmacHex,
          tenantId: actor.tenantId,
          ritualId,
          ownerActorId: actor.actorId,
        });

        const record: B24RitualSubscriptionRecord = Object.freeze({
          ritualId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          title: schedule.title,
          theme: schedule.theme,
          scheduleSource: "user_selected",
          dateInferenceApplied: false,
          selectedMonth: schedule.selectedMonth,
          selectedDay: schedule.selectedDay,
          utcOffsetMinutes: schedule.utcOffsetMinutes,
          nextScheduledAtIso: schedule.nextScheduledAtIso,
          participantIds: schedule.participantIds,
          containsMinor: authEval.containsMinor,
          reminderChannels: schedule.reminderChannels,
          longTermArchiveOptIn: true,
          reminderOptIn: autoPausedForBereavement ? false : schedule.reminderOptIn,
          customReminderMessage: schedule.customReminderMessage,
          frequency: schedule.frequency,
          quietHoursStartMinute: schedule.quietHoursStartMinute,
          quietHoursEndMinute: schedule.quietHoursEndMinute,
          paused: autoPausedForBereavement,
          pausedUntilIso: null,
          mutedParticipantIds: Object.freeze([]),
          unsubscribedAt: null,
          lastDispatchedAtIso: null,
          dispatchCount: 0,
          subscriptionStatus: "active",
          oneClickUnsubscribeToken,
          policyVersion: schedule.policyVersion,
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B24_RITUALS_COLLECTION,
          id: ritualId,
          processingPurpose: "annual_archive",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b24-rit-create:${ritualId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b24.ritual.created",
          resourceType: B24_RITUALS_COLLECTION,
          resourceId: ritualId,
          details: {
            theme: record.theme,
            scheduleSource: "user_selected",
            dateInferenceApplied: false,
            participantCount: record.participantIds.length,
            reminderOptIn: record.reminderOptIn,
          },
        });

        return {
          result: toPublicRitualView(record, actor),
          resultKind: "ritual_ref",
          refId: ritualId,
        };
      },
    });
  }

  async getRitualSubscription(
    actor: ActorContext,
    rawRitualId: unknown,
  ): Promise<B24PublicRitualSubscriptionView> {
    assertAuthenticatedB24Actor(actor, "read");
    const ritualId = requireB24Identifier(rawRitualId, "ritualId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord<JsonObject>(this.runtime, sys, B24_RITUALS_COLLECTION, ritualId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B24 ritual '${ritualId}' was not found`);
    }
    const rec = env.data as unknown as B24RitualSubscriptionRecord;
    this.assertOwnerOrPrivilegedReader(actor, rec.ownerActorId, true);
    return toPublicRitualView(rec, actor);
  }

  async listRitualSubscriptions(
    actor: ActorContext,
  ): Promise<readonly B24PublicRitualSubscriptionView[]> {
    assertAuthenticatedB24Actor(actor, "read");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const roles = Array.isArray(actor.roles) ? actor.roles : [];
    const isAuditReader = roles.some((r) => B24_PRIVILEGED_AUDIT_READ_ROLES.has(r));

    const envs = await this.scanAllInCollection<B24RitualSubscriptionRecord>(
      sys,
      B24_RITUALS_COLLECTION,
      (d) => isAuditReader || d.ownerActorId === actor.actorId,
    );
    return Object.freeze(
      envs
        .map((e) => toPublicRitualView(e.data as unknown as B24RitualSubscriptionRecord, actor))
        .sort((a, b) => a.ritualId.localeCompare(b.ritualId)),
    );
  }

  // =========================================================================
  // 2. B24-R04 + Constraint 1 + Negative Case 1: User Reminder Controls,
  //    Immediate Bereavement/Estranged Cutoff, Dispatch Evaluation & 1-Click Unsub
  // =========================================================================

  private async loadMemberSensitivityMap(
    sys: ActorContext,
    ownerActorId: string,
    participantIds: readonly string[],
  ): Promise<Readonly<Record<string, B24MemberSensitivityMode>>> {
    const out: Record<string, B24MemberSensitivityMode> = {};
    for (const pid of participantIds) {
      const ownerKey = b24Sha256(`${ownerActorId}\n${pid}`).slice(0, 32);
      const subjectKey = `subj_${b24Sha256(`subject\n${pid}`).slice(0, 27)}`;
      let effective: B24MemberSensitivityMode = "standard";

      for (const key of [ownerKey, subjectKey]) {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_MEMBER_SENSITIVITY_COLLECTION,
          key,
        );
        if (env !== undefined) {
          const rec = env.data as unknown as B24MemberSensitivityRecord;
          if (SENSITIVITY_PRECEDENCE[rec.sensitivityMode] > SENSITIVITY_PRECEDENCE[effective]) {
            effective = rec.sensitivityMode;
          }
        }
      }
      if (effective !== "standard") {
        out[pid] = effective;
      }
    }
    return out;
  }

  async updateReminderControls(
    actor: ActorContext,
    rawRitualId: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24PublicRitualSubscriptionView; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const ritualId = requireB24Identifier(rawRitualId, "ritualId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      [
        "paused",
        "pausedUntilIso",
        "reminderOptIn",
        "frequency",
        "quietHoursStartMinute",
        "quietHoursEndMinute",
        "mutedParticipantIds",
        "reminderChannels",
        "customReminderMessage",
      ],
      "updateReminderControls",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.updateReminderControls",
      idempotencyKeyRaw,
      fingerprintPayload: { ritualId, ...(obj as JsonObject) },
      onReplay: async () => this.getRitualSubscription(actor, ritualId),
      onExecute: async (_actionId, nowIso) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const env = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B24_RITUALS_COLLECTION,
            ritualId,
          );
          if (env === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `B24 ritual '${ritualId}' was not found`);
          }
          const prev = env.data as unknown as B24RitualSubscriptionRecord;
          this.assertOwnerOrPrivilegedReader(actor, prev.ownerActorId, false);

          const paused =
            obj.paused === undefined
              ? prev.paused
              : requireB24StrictBoolean(obj.paused, "paused");
          const pausedUntilIso =
            obj.pausedUntilIso === undefined
              ? prev.pausedUntilIso
              : obj.pausedUntilIso === null
                ? null
                : requireB24UtcIso(obj.pausedUntilIso, "pausedUntilIso");

          const reminderOptIn =
            obj.reminderOptIn === undefined
              ? prev.reminderOptIn
              : requireB24StrictBoolean(obj.reminderOptIn, "reminderOptIn");

          // P1-1: Refuse re-enabling proactive reminders or unpausing while any member has active bereavement/estranged sensitivity cutoff!
          const sensitivityMap = await this.loadMemberSensitivityMap(
            sys,
            prev.ownerActorId,
            prev.participantIds,
          );
          const hasSensitiveCutoff = prev.participantIds.some(
            (pid) => (sensitivityMap[pid] ?? "standard") !== "standard",
          );
          if (hasSensitiveCutoff && (obj.reminderOptIn === true || obj.paused === false)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "B24 Constraint 1: Proactive reminders cannot be re-enabled or unpaused while a ritual member has active deceased/estranged sensitivity cutoff; reset member sensitivity to 'standard' first",
              {
                httpStatus: 422,
                details: { reasonCode: "SENSITIVE_MEMBER_REMINDER_CUTOFF_ACTIVE" },
              },
            );
          }

          const frequency =
            obj.frequency === undefined
              ? prev.frequency
              : (() => {
                  const f = String(obj.frequency);
                  if (!(B24_REMINDER_FREQUENCIES as readonly string[]).includes(f)) {
                    throw new DomainError(
                      "PROCESSING_RESTRICTED",
                      `Unsupported or addictive reminder frequency '${f}'`,
                      {
                        httpStatus: 422,
                        details: { reasonCode: "ADDICTIVE_REMINDER_FREQUENCY_FORBIDDEN" },
                      },
                    );
                  }
                  return f as B24ReminderFrequency;
                })();

          const quietStart =
            obj.quietHoursStartMinute === undefined
              ? prev.quietHoursStartMinute
              : (obj.quietHoursStartMinute as number);
          const quietEnd =
            obj.quietHoursEndMinute === undefined
              ? prev.quietHoursEndMinute
              : (obj.quietHoursEndMinute as number);
          if (
            !Number.isSafeInteger(quietStart) ||
            quietStart < 0 ||
            quietStart > 1439 ||
            !Number.isSafeInteger(quietEnd) ||
            quietEnd < 0 ||
            quietEnd > 1439
          ) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "quietHoursStartMinute/EndMinute must be 0..1439",
            );
          }

          let mutedParticipantIds = prev.mutedParticipantIds;
          if (obj.mutedParticipantIds !== undefined) {
            if (!Array.isArray(obj.mutedParticipantIds) || obj.mutedParticipantIds.length > 16) {
              throw new DomainError("VALIDATION_FAILED", "mutedParticipantIds must be 0..16 IDs");
            }
            mutedParticipantIds = Array.from(
              new Set(
                obj.mutedParticipantIds.map((id, i) =>
                  requireB24Identifier(id, `mutedParticipantIds[${i}]`),
                ),
              ),
            );
          }

          let reminderChannels = prev.reminderChannels;
          if (obj.reminderChannels !== undefined) {
            if (!Array.isArray(obj.reminderChannels) || obj.reminderChannels.length > 4) {
              throw new DomainError("VALIDATION_FAILED", "reminderChannels must be 0..4 channels");
            }
            reminderChannels = Array.from(
              new Set(
                obj.reminderChannels.map((c) => {
                  if (
                    typeof c !== "string" ||
                    !(B24_REMINDER_CHANNELS as readonly string[]).includes(c)
                  ) {
                    throw new DomainError(
                      "VALIDATION_FAILED",
                      `Invalid reminderChannel '${String(c)}'`,
                    );
                  }
                  return c as B24ReminderChannel;
                }),
              ),
            );
          }
          if (reminderOptIn && reminderChannels.length === 0) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "At least one reminderChannel is required when reminderOptIn is true",
            );
          }

          const customReminderMessage =
            obj.customReminderMessage === undefined
              ? prev.customReminderMessage
              : requireB24SafeText(obj.customReminderMessage, "customReminderMessage", 300);

          assertB24NonManipulativeReminderCopy([customReminderMessage], "updateReminderControls");
          assertB24NonMedicalIllustrativeComparison(
            [customReminderMessage],
            "updateReminderControls",
          );

          const next: B24RitualSubscriptionRecord = Object.freeze({
            ...prev,
            paused,
            pausedUntilIso,
            reminderOptIn,
            unsubscribedAt: reminderOptIn ? null : prev.unsubscribedAt,
            frequency,
            quietHoursStartMinute: quietStart,
            quietHoursEndMinute: quietEnd,
            mutedParticipantIds: Object.freeze([...mutedParticipantIds]),
            reminderChannels: Object.freeze([...reminderChannels]),
            customReminderMessage,
            updatedAt: nowIso,
          });

          try {
            await this.runtime.updateRecord(sys, {
              collection: B24_RITUALS_COLLECTION,
              id: ritualId,
              expectedVersion: env.version,
              data: next as unknown as JsonObject,
              idempotencyKey: `b24-rit-ctrl:${ritualId}:v${env.version}`,
            });
            await this.runtime.appendAudit(sys, {
              action: "b24.ritual.controls.updated",
              resourceType: B24_RITUALS_COLLECTION,
              resourceId: ritualId,
              details: {
                paused: next.paused,
                reminderOptIn: next.reminderOptIn,
                frequency: next.frequency,
                mutedCount: next.mutedParticipantIds.length,
              },
            });
            return {
              result: toPublicRitualView(next, actor),
              resultKind: "ritual_ref",
              refId: ritualId,
            };
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        throw new DomainError("VERSION_CONFLICT", "Concurrent ritual update conflict; retry", {
          retryable: true,
        });
      },
    });
  }

  async setMemberSensitivityMode(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24MemberSensitivityRecord; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      ["participantId", "sensitivityMode", "reasonNote"],
      "setMemberSensitivityMode",
    );
    const participantId = requireB24Identifier(obj.participantId, "participantId");
    if (
      typeof obj.sensitivityMode !== "string" ||
      !(B24_MEMBER_SENSITIVITY_MODES as readonly string[]).includes(obj.sensitivityMode)
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Invalid sensitivityMode '${String(obj.sensitivityMode)}'`,
      );
    }
    const sensitivityMode = obj.sensitivityMode as B24MemberSensitivityMode;
    const reasonNote =
      obj.reasonNote === undefined || obj.reasonNote === null
        ? null
        : requireB24SafeText(obj.reasonNote, "reasonNote", 240);

    const ownerSensitivityId = b24Sha256(`${actor.actorId}\n${participantId}`).slice(0, 32);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.setMemberSensitivityMode",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_MEMBER_SENSITIVITY_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Sensitivity record not found on replay");
        }
        return env.data as unknown as B24MemberSensitivityRecord;
      },
      onExecute: async (_actionId, nowIso) => {
        const immediatePushCutoffApplied = sensitivityMode !== "standard";
        const subjectCheck = await this.actorIsSubjectOrGuardianOfParticipant(
          sys,
          actor,
          participantId,
          nowIso,
        );
        const subjectScopedPropagation = subjectCheck.authorizedForSubjectWideControl;

        // P1-1: If caller is the subject/guardian of participantId, propagate cutoff across ALL rituals in the tenant
        // containing participantId; otherwise propagate across rituals owned by caller.
        const matchingRituals = await this.scanAllInCollection<B24RitualSubscriptionRecord>(
          sys,
          B24_RITUALS_COLLECTION,
          (d) =>
            d.participantIds.includes(participantId) &&
            (subjectScopedPropagation || d.ownerActorId === actor.actorId),
        );

        const affectedRitualIds: string[] = [];
        for (const rEnv of matchingRituals) {
          const rId = (rEnv.data as unknown as B24RitualSubscriptionRecord).ritualId;
          affectedRitualIds.push(rId);
          if (immediatePushCutoffApplied) {
            for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
              const curEnv = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B24_RITUALS_COLLECTION,
                rId,
              );
              if (curEnv === undefined) break;
              const prev = curEnv.data as unknown as B24RitualSubscriptionRecord;
              if (prev.paused && !prev.reminderOptIn) break;
              const halted: B24RitualSubscriptionRecord = Object.freeze({
                ...prev,
                paused: true,
                reminderOptIn: false,
                updatedAt: nowIso,
              });
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B24_RITUALS_COLLECTION,
                  id: prev.ritualId,
                  expectedVersion: curEnv.version,
                  data: halted as unknown as JsonObject,
                  idempotencyKey: `b24-sens-halt:${prev.ritualId}:v${curEnv.version}:${nowIso}`,
                });
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }
          }
        }

        const primaryId = subjectScopedPropagation
          ? `subj_${b24Sha256(`subject\n${participantId}`).slice(0, 27)}`
          : ownerSensitivityId;

        const record: B24MemberSensitivityRecord = Object.freeze({
          sensitivityId: primaryId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          participantId,
          sensitivityMode,
          subjectScopedPropagation,
          reasonNote,
          affectedRitualIds: Object.freeze(affectedRitualIds.sort()),
          immediatePushCutoffApplied,
          updatedByActorId: actor.actorId,
          updatedAt: nowIso,
        });

        const upsertSens = async (id: string, rec: B24MemberSensitivityRecord): Promise<void> => {
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const existing = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B24_MEMBER_SENSITIVITY_COLLECTION,
              id,
            );
            try {
              if (existing === undefined) {
                await this.runtime.createRecord(sys, {
                  collection: B24_MEMBER_SENSITIVITY_COLLECTION,
                  id,
                  processingPurpose: "annual_archive",
                  ownerActorId: actor.actorId,
                  participantIds: [],
                  data: { ...rec, sensitivityId: id } as unknown as JsonObject,
                  idempotencyKey: `b24-sens-create:${id}`,
                });
              } else {
                await this.runtime.updateRecord(sys, {
                  collection: B24_MEMBER_SENSITIVITY_COLLECTION,
                  id,
                  expectedVersion: existing.version,
                  data: { ...rec, sensitivityId: id } as unknown as JsonObject,
                  idempotencyKey: `b24-sens-upd:${id}:v${existing.version}`,
                });
              }
              return;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        };

        await upsertSens(primaryId, record);
        if (subjectScopedPropagation && primaryId !== ownerSensitivityId) {
          await upsertSens(ownerSensitivityId, record);
        }

        await this.runtime.appendAudit(sys, {
          action: "b24.member.sensitivity.updated",
          resourceType: B24_MEMBER_SENSITIVITY_COLLECTION,
          resourceId: primaryId,
          details: {
            participantId,
            sensitivityMode,
            subjectScopedPropagation,
            immediatePushCutoffApplied,
            affectedRitualCount: affectedRitualIds.length,
          },
        });

        return {
          result: record,
          resultKind: "sensitivity_ref",
          refId: primaryId,
        };
      },
    });
  }

  async evaluateAndDispatchRitualReminder(
    actor: ActorContext,
    rawRitualId: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24ReminderEvaluationReceipt; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const ritualId = requireB24Identifier(rawRitualId, "ritualId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload ?? {},
      ["candidateReminderCopy"],
      "evaluateAndDispatchRitualReminder",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.evaluateAndDispatchRitualReminder",
      idempotencyKeyRaw,
      fingerprintPayload: { ritualId, ...(obj as JsonObject) },
      onReplay: async (stored) => stored.metadata as unknown as B24ReminderEvaluationReceipt,
      onExecute: async (_actionId, nowIso) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const env = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B24_RITUALS_COLLECTION,
            ritualId,
          );
          if (env === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `B24 ritual '${ritualId}' was not found`);
          }
          const ritual = env.data as unknown as B24RitualSubscriptionRecord;
          this.assertOwnerOrPrivilegedReader(actor, ritual.ownerActorId, false);

          const copyToEvaluate =
            obj.candidateReminderCopy === undefined
              ? ritual.customReminderMessage
              : requireB24SafeText(obj.candidateReminderCopy, "candidateReminderCopy", 300);

          const sensitivityModes = await this.loadMemberSensitivityMap(
            sys,
            ritual.ownerActorId,
            ritual.participantIds,
          );

          const authEval = await this.evaluateParticipantsAuthorization({
            sys,
            participantIds: ritual.participantIds,
            acceptedPurposes: ["annual_archive", "family_library", "age_transformation"],
            nowIso,
            throwOnFailure: false,
          });
          const unauthorizedPids = ritual.participantIds.filter(
            (pid) =>
              !authEval.activeAuthorizedParticipantIds.includes(pid) &&
              !authEval.unconfirmedCameOfAgeParticipantIds.includes(pid),
          );

          const baseDecision = evaluateB24ReminderControlsAndDispatch({
            nowIso,
            utcOffsetMinutes: ritual.utcOffsetMinutes,
            reminderOptIn: ritual.reminderOptIn,
            unsubscribedAt: ritual.unsubscribedAt,
            subscriptionExpired: ritual.subscriptionStatus !== "active",
            paused: ritual.paused,
            pausedUntilIso: ritual.pausedUntilIso,
            frequency: ritual.frequency,
            lastDispatchedAtIso: ritual.lastDispatchedAtIso,
            quietHoursStartMinute: ritual.quietHoursStartMinute,
            quietHoursEndMinute: ritual.quietHoursEndMinute,
            ritualParticipantIds: ritual.participantIds,
            mutedParticipantIds: ritual.mutedParticipantIds,
            memberSensitivityModes: sensitivityModes,
            unconfirmedCameOfAgeParticipantIds: authEval.unconfirmedCameOfAgeParticipantIds,
            reminderCopyText: copyToEvaluate,
          });

          const extraReasons = [...baseDecision.suppressionReasons];
          if (
            unauthorizedPids.length > 0 &&
            !extraReasons.includes("PARTICIPANT_CONSENT_MISSING_OR_WITHDRAWN")
          ) {
            extraReasons.push("PARTICIPANT_CONSENT_MISSING_OR_WITHDRAWN");
          }
          const finalDecision: B24ReminderDispatchDecision = Object.freeze({
            ...baseDecision,
            dispatchAllowed: extraReasons.length === 0,
            suppressionReasons: Object.freeze(extraReasons),
          });

          let updatedDispatchCount = ritual.dispatchCount;
          if (finalDecision.dispatchAllowed) {
            updatedDispatchCount = ritual.dispatchCount + 1;
            const updatedRitual: B24RitualSubscriptionRecord = Object.freeze({
              ...ritual,
              lastDispatchedAtIso: nowIso,
              dispatchCount: updatedDispatchCount,
              updatedAt: nowIso,
            });
            try {
              await this.runtime.updateRecord(sys, {
                collection: B24_RITUALS_COLLECTION,
                id: ritualId,
                expectedVersion: env.version,
                data: updatedRitual as unknown as JsonObject,
                idempotencyKey: `b24-rit-disp:${ritualId}:v${env.version}`,
              });
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }

          await this.runtime.appendAudit(sys, {
            action: finalDecision.dispatchAllowed
              ? "b24.reminder.dispatched"
              : "b24.reminder.suppressed",
            resourceType: B24_RITUALS_COLLECTION,
            resourceId: ritualId,
            details: {
              dispatched: finalDecision.dispatchAllowed,
              suppressionReasons: [...finalDecision.suppressionReasons],
              sensitiveModeActive: finalDecision.sensitiveModeActive,
              harmfulAnniversaryPushBlocked: finalDecision.harmfulAnniversaryPushBlocked,
            },
          });

          const receipt: B24ReminderEvaluationReceipt = Object.freeze({
            ritualId,
            evaluatedAt: nowIso,
            decision: finalDecision,
            dispatched: finalDecision.dispatchAllowed,
            updatedDispatchCount,
            oneClickUnsubscribeUrlPath: `/v1/public/rituals/b24/unsubscribe?token=${encodeURIComponent(
              ritual.oneClickUnsubscribeToken,
            )}`,
          });

          return {
            result: receipt,
            resultKind: "reminder_eval_json",
            refId: ritualId,
            metadata: receipt as unknown as JsonObject,
          };
        }
        throw new DomainError(
          "VERSION_CONFLICT",
          "Concurrent reminder dispatch conflict; retry",
          { retryable: true },
        );
      },
    });
  }

  async oneClickUnsubscribeByToken(rawToken: unknown): Promise<B24OneClickUnsubscribeReceipt> {
    const candidateTenantId = extractB24UnsubscribeTokenTenantId(rawToken);
    if (!candidateTenantId) {
      throw new DomainError("AUTH_FORBIDDEN", "Invalid or malformed one-click unsubscribe token");
    }

    const sys = systemActor(candidateTenantId);
    const secretEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B24_TENANT_SECRETS_COLLECTION,
      "b24_unsub_hmac_v1",
    );
    const secretHex =
      secretEnv !== undefined && typeof secretEnv.data.unsubHmacHex === "string"
        ? secretEnv.data.unsubHmacHex
        : null;

    const verified = verifyB24OneClickUnsubscribeToken({
      token: rawToken,
      resolveTenantSecretHex: (tid) => (tid === candidateTenantId ? secretHex : null),
    });
    if (!verified.valid || !verified.ritualId || !verified.ownerActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "One-click unsubscribe token signature verification failed",
      );
    }

    const nowIso = this.clock().toISOString();
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const env = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B24_RITUALS_COLLECTION,
        verified.ritualId,
      );
      if (env === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Target ritual subscription was not found");
      }
      const prev = env.data as unknown as B24RitualSubscriptionRecord;
      if (prev.ownerActorId !== verified.ownerActorId) {
        throw new DomainError("AUTH_FORBIDDEN", "Unsubscribe token owner mismatch");
      }
      if (!prev.reminderOptIn && prev.unsubscribedAt !== null) {
        return Object.freeze({
          unsubscribed: true,
          ritualId: prev.ritualId,
          reminderOptIn: false,
          unsubscribedAt: prev.unsubscribedAt,
        });
      }
      const updated: B24RitualSubscriptionRecord = Object.freeze({
        ...prev,
        reminderOptIn: false,
        paused: true,
        unsubscribedAt: nowIso,
        updatedAt: nowIso,
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B24_RITUALS_COLLECTION,
          id: prev.ritualId,
          expectedVersion: env.version,
          data: updated as unknown as JsonObject,
          idempotencyKey: `b24-1click-unsub:${prev.ritualId}:v${env.version}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "b24.ritual.one_click_unsubscribed",
          resourceType: B24_RITUALS_COLLECTION,
          resourceId: prev.ritualId,
          details: { ownerActorId: prev.ownerActorId },
        });
        return Object.freeze({
          unsubscribed: true,
          ritualId: prev.ritualId,
          reminderOptIn: false,
          unsubscribedAt: nowIso,
        });
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
    throw new DomainError("VERSION_CONFLICT", "Concurrent unsubscribe update conflict; retry", {
      retryable: true,
    });
  }

  // =========================================================================
  // 3. Constraint 2: Minor Reaching Legal Majority -> Adult Self-Reconfirmation
  // =========================================================================

  async recordMinorMajorityTransition(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24MajorityTransitionRecord; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      ["participantId", "reachedMajorityAt"],
      "recordMinorMajorityTransition",
    );
    const participantId = requireB24Identifier(obj.participantId, "participantId");
    const reachedMajorityAt =
      obj.reachedMajorityAt === undefined
        ? this.clock().toISOString()
        : requireB24UtcIso(obj.reachedMajorityAt, "reachedMajorityAt");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.recordMinorMajorityTransition",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onReplay: async () => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_MAJORITY_TRANSITIONS_COLLECTION,
          participantId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Majority transition record not found on replay");
        }
        return env.data as unknown as B24MajorityTransitionRecord;
      },
      onExecute: async (_actionId, nowIso) => {
        // P0-1: Verify caller is an authorized guardian/self/admin for participantId, verify minor/former-minor eligibility,
        // and refuse re-freezing once adult_self_reconfirmed!
        const authCheck = await this.actorIsSubjectOrGuardianOfParticipant(
          sys,
          actor,
          participantId,
          nowIso,
        );
        if (!authCheck.probe.participantKnown) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Participant '${participantId}' is not registered in B04`,
          );
        }
        if (!authCheck.authorizedForSubjectWideControl) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `Caller '${actor.actorId}' is not an authorized guardian, adult subject, or governance officer for participant '${participantId}'`,
            { details: { reasonCode: "UNAUTHORIZED_MAJORITY_TRANSITION_ACTOR" } },
          );
        }

        const isEligibleMinorOrFormerMinor =
          authCheck.probe.minorStatus === "minor" ||
          (await this.participantHasMinorHistory(sys, participantId));
        if (!isEligibleMinorOrFormerMinor) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Participant '${participantId}' has no minor status or minor/guardian consent history eligible for a minor-to-adult majority transition`,
            { details: { reasonCode: "PARTICIPANT_NOT_ELIGIBLE_FOR_MAJORITY_TRANSITION" } },
          );
        }

        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_MAJORITY_TRANSITIONS_COLLECTION,
          participantId,
        );
        if (existing !== undefined) {
          const prev = existing.data as unknown as B24MajorityTransitionRecord;
          if (prev.status === "adult_self_reconfirmed") {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Participant '${participantId}' has already completed adult self-reconfirmation and cannot be re-frozen into minor transition state`,
              { details: { reasonCode: "ADULT_MAJORITY_ALREADY_RECONFIRMED" } },
            );
          }
        }

        const record: B24MajorityTransitionRecord = Object.freeze({
          participantId,
          tenantId: actor.tenantId,
          recordedByActorId: actor.actorId,
          reachedMajorityAt,
          status: "awaiting_adult_self_reconfirmation",
          reconfirmedByAdultActorId: null,
          reconfirmedAt: null,
          updatedAt: nowIso,
        });

        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B24_MAJORITY_TRANSITIONS_COLLECTION,
            id: participantId,
            processingPurpose: "annual_archive",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b24-maj-create:${participantId}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B24_MAJORITY_TRANSITIONS_COLLECTION,
            id: participantId,
            expectedVersion: existing.version,
            data: record as unknown as JsonObject,
            idempotencyKey: `b24-maj-upd:${participantId}:v${existing.version}`,
          });
        }

        await this.runtime.appendAudit(sys, {
          action: "b24.majority.transition_recorded",
          resourceType: B24_MAJORITY_TRANSITIONS_COLLECTION,
          resourceId: participantId,
          details: { status: record.status, reachedMajorityAt },
        });

        return {
          result: record,
          resultKind: "majority_ref",
          refId: participantId,
        };
      },
    });
  }

  async reconfirmAdultMajorityPermissions(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24MajorityTransitionRecord; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      ["participantId", "reconfirmDataAndWorks"],
      "reconfirmAdultMajorityPermissions",
    );
    const participantId = requireB24Identifier(obj.participantId, "participantId");
    const reconfirmDataAndWorks = requireB24StrictBoolean(
      obj.reconfirmDataAndWorks,
      "reconfirmDataAndWorks",
    );
    if (!reconfirmDataAndWorks) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        "reconfirmDataAndWorks must be true to unlock came-of-age participant data and works",
      );
    }

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.reconfirmAdultMajorityPermissions",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onReplay: async () => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_MAJORITY_TRANSITIONS_COLLECTION,
          participantId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Majority transition record not found on replay");
        }
        return env.data as unknown as B24MajorityTransitionRecord;
      },
      onExecute: async (_actionId, nowIso) => {
        // Verify caller is the actual adult self-owner in B04 and holds active adult self-consent!
        const isAdultSelfOwner = await this.probeLiveB04AdultSelfOwnership(
          sys,
          participantId,
          actor.actorId,
        );
        if (!isAdultSelfOwner) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `B24 Constraint 2: Only the came-of-age adult subject owning '${participantId}' (not a former guardian proxy) may reconfirm adult data and work permissions`,
            { details: { reasonCode: "FORMER_GUARDIAN_CANNOT_RECONFIRM_ADULT_SUBJECT" } },
          );
        }

        const consents = await this.runtime.listConsents(
          { ...sys, purpose: "annual_archive" },
          participantId,
        );
        const nowMs = Date.parse(nowIso);
        const hasAdultSelfConsent = consents.some(
          (c) =>
            (c.purpose === "annual_archive" ||
              c.purpose === "family_library" ||
              c.purpose === "age_transformation") &&
            c.grantorCapacity === "self" &&
            c.grantorActorId === actor.actorId &&
            c.isMinor !== true &&
            c.status === "active" &&
            c.withdrawnAt === null &&
            (c.expiresAt === null || Date.parse(c.expiresAt) > nowMs),
        );
        if (!hasAdultSelfConsent) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            `Came-of-age participant '${participantId}' must grant direct 'self' B04 consent before reconfirming adult permissions`,
            { details: { reasonCode: "ADULT_SELF_B04_CONSENT_REQUIRED" } },
          );
        }

        // P0-3: Allow upsert even if recordMinorMajorityTransition was not manually invoked first!
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_MAJORITY_TRANSITIONS_COLLECTION,
          participantId,
        );
        if (existing === undefined) {
          const hadMinorHistory = await this.participantHasMinorHistory(
            sys,
            participantId,
            consents,
          );
          if (!hadMinorHistory) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `No pending majority transition or former-minor consent history found for participant '${participantId}'`,
            );
          }
          const createdConfirmed: B24MajorityTransitionRecord = Object.freeze({
            participantId,
            tenantId: actor.tenantId,
            recordedByActorId: actor.actorId,
            reachedMajorityAt: nowIso,
            status: "adult_self_reconfirmed",
            reconfirmedByAdultActorId: actor.actorId,
            reconfirmedAt: nowIso,
            updatedAt: nowIso,
          });
          await this.runtime.createRecord(sys, {
            collection: B24_MAJORITY_TRANSITIONS_COLLECTION,
            id: participantId,
            processingPurpose: "annual_archive",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: createdConfirmed as unknown as JsonObject,
            idempotencyKey: `b24-maj-direct-confirm:${participantId}`,
          });
          await this.runtime.appendAudit(sys, {
            action: "b24.majority.adult_self_reconfirmed",
            resourceType: B24_MAJORITY_TRANSITIONS_COLLECTION,
            resourceId: participantId,
            details: { reconfirmedByAdultActorId: actor.actorId, directFromB04Promotion: true },
          });
          return {
            result: createdConfirmed,
            resultKind: "majority_ref",
            refId: participantId,
          };
        }

        const prev = existing.data as unknown as B24MajorityTransitionRecord;
        const confirmed: B24MajorityTransitionRecord = Object.freeze({
          ...prev,
          status: "adult_self_reconfirmed",
          reconfirmedByAdultActorId: actor.actorId,
          reconfirmedAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.updateRecord(sys, {
          collection: B24_MAJORITY_TRANSITIONS_COLLECTION,
          id: participantId,
          expectedVersion: existing.version,
          data: confirmed as unknown as JsonObject,
          idempotencyKey: `b24-maj-confirm:${participantId}:v${existing.version}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b24.majority.adult_self_reconfirmed",
          resourceType: B24_MAJORITY_TRANSITIONS_COLLECTION,
          resourceId: participantId,
          details: { reconfirmedByAdultActorId: actor.actorId },
        });

        return {
          result: confirmed,
          resultKind: "majority_ref",
          refId: participantId,
        };
      },
    });
  }

  // =========================================================================
  // 4. B24-R02 + Negative Cases 2 & 3: Illustrative Non-Medical Annual Refresh
  //    Job with Revoked-Photo Cutoff & Cycle-Scoped Single-Charge Dedup Ledger
  // =========================================================================

  async createAnnualRefreshJob(
    actor: ActorContext,
    rawRitualId: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24AnnualRefreshJobRecord; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const ritualId = requireB24Identifier(rawRitualId, "ritualId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      [
        "cycleYear",
        "previousAssetId",
        "currentAssetId",
        "previousArtisticWorkId",
        "userReflectionNote",
        "observedVisualHighlights",
        "unitCostCredits",
        "outputContentSha256",
      ],
      "createAnnualRefreshJob",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.createAnnualRefreshJob",
      idempotencyKeyRaw,
      fingerprintPayload: { ritualId, ...(obj as JsonObject) },
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_REFRESH_JOBS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Annual refresh job not found on replay");
        }
        const orig = env.data as unknown as B24AnnualRefreshJobRecord;
        // P1-2: Preserve zero-charge deduplicated projection on idempotent replay!
        if (stored.metadata.deduplicatedZeroCharge === true) {
          return Object.freeze({
            ...orig,
            chargedCredits: 0,
            billingStatus: "deduplicated_zero_additional_charge",
          });
        }
        return orig;
      },
      onExecute: async (_actionId, nowIso) => {
        const ritEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_RITUALS_COLLECTION,
          ritualId,
        );
        if (ritEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B24 ritual '${ritualId}' was not found`);
        }
        const ritual = ritEnv.data as unknown as B24RitualSubscriptionRecord;
        this.assertOwnerOrPrivilegedReader(actor, ritual.ownerActorId, false);

        if (ritual.subscriptionStatus !== "active") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "Subscription is expired or cancelled; new annual refresh jobs are paused while all paid permanent works remain intact",
            { httpStatus: 422, details: { reasonCode: "SUBSCRIPTION_EXPIRED_NEW_REFRESH_PAUSED" } },
          );
        }

        const prelimPreviousAssetId = requireB24Identifier(obj.previousAssetId, "previousAssetId");
        const prelimCurrentAssetId = requireB24Identifier(obj.currentAssetId, "currentAssetId");
        const prelimWorkId =
          obj.previousArtisticWorkId === undefined || obj.previousArtisticWorkId === null
            ? null
            : requireB24Identifier(obj.previousArtisticWorkId, "previousArtisticWorkId");

        // P0-2 + Negative Case 2: Inspect ownership, discover any group-photo participantIds on referenced assets/works,
        // and detect withdrawn/deleted/quarantined photos BEFORE charging!
        const refInspection =
          await this.inspectReferencedAssetsOwnershipParticipantsAndRevocations({
            sys,
            ritualOwnerActorId: ritual.ownerActorId,
            ritualParticipantIds: ritual.participantIds,
            assetIds: [prelimPreviousAssetId, prelimCurrentAssetId],
            ...(prelimWorkId ? { workIds: [prelimWorkId] } : {}),
            enforceOwnershipThrow: true,
          });
        if (refInspection.revokedOrUnauthorizedRefIds.length > 0) {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            `B24 Negative Case 2: Annual refresh job references withdrawn, deleted, or quarantined photo/work (${refInspection.revokedOrUnauthorizedRefIds.join(", ")})`,
            {
              details: {
                reasonCode: "REFERENCED_ASSET_WITHDRAWN_OR_DELETED",
                revokedAssetIds: [...refInspection.revokedOrUnauthorizedRefIds],
              },
            },
          );
        }

        const allRefreshParticipantIds = Array.from(
          new Set([...ritual.participantIds, ...refInspection.discoveredParticipantIds]),
        );

        const comparison = evaluateB24AnnualComparisonSummary({
          tenantId: actor.tenantId,
          ritualId,
          cycleYear: obj.cycleYear as number,
          participantIds: allRefreshParticipantIds,
          previousAssetId: prelimPreviousAssetId,
          currentAssetId: prelimCurrentAssetId,
          previousArtisticWorkId: prelimWorkId,
          userReflectionNote: obj.userReflectionNote as string,
          ...(obj.observedVisualHighlights === undefined
            ? {}
            : { observedVisualHighlights: obj.observedVisualHighlights as readonly string[] }),
          unitCostCredits:
            obj.unitCostCredits === undefined ? 10 : (obj.unitCostCredits as number),
        });

        // Live per-participant authorization (including group-photo subjects!) + Constraint 2 majority check
        const authEval = await this.evaluateParticipantsAuthorization({
          sys,
          participantIds: allRefreshParticipantIds,
          acceptedPurposes: ["annual_archive", "age_transformation", "family_library"],
          nowIso,
          throwOnFailure: true,
        });
        if (authEval.containsMinor && actor.guardianVerified !== true) {
          throw new DomainError(
            "GUARDIAN_VERIFICATION_REQUIRED",
            "Verified guardian authority is required for annual refresh involving a minor",
          );
        }

        const outputContentSha256 =
          obj.outputContentSha256 === undefined
            ? b24Sha256(`${comparison.dedupCycleKey}:${nowIso}`)
            : requireB24Sha256(obj.outputContentSha256, "outputContentSha256");

        // P1-2 + Negative Case 3: Zero-fallthrough CAS single-charge dedup ledger!
        let isFirstChargeOwner = false;
        let claimedDedupVersion = 1;
        let claimNonce = "";
        const candidateJobId = `b24ref_${randomUUID().replace(/-/g, "").slice(0, 20)}`;

        for (let attempt = 0; attempt < 10; attempt += 1) {
          claimNonce = randomUUID();
          const curDedupEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B24_BILLING_DEDUP_LEDGER_COLLECTION,
            comparison.dedupCycleKey,
          );

          if (curDedupEnv === undefined) {
            const initialDedup: StoredB24BillingDedupRecord = Object.freeze({
              dedupCycleKey: comparison.dedupCycleKey,
              tenantId: actor.tenantId,
              ritualId,
              cycleYear: comparison.cycleYear,
              refreshJobId: candidateJobId,
              chargedCredits: comparison.unitCostCredits,
              claimedByNonce: claimNonce,
              status: "claiming",
              createdAt: nowIso,
              updatedAt: nowIso,
            });
            try {
              const createdDedup = await this.runtime.createRecord(sys, {
                collection: B24_BILLING_DEDUP_LEDGER_COLLECTION,
                id: comparison.dedupCycleKey,
                processingPurpose: "annual_archive",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: initialDedup as unknown as JsonObject,
                idempotencyKey: `b24-dedup-claim:${comparison.dedupCycleKey}:${claimNonce}`,
              });
              if (!createdDedup.replayed && createdDedup.value.data.claimedByNonce === claimNonce) {
                isFirstChargeOwner = true;
                claimedDedupVersion = createdDedup.value.version;
                break;
              }
            } catch (err) {
              if (
                !(
                  err instanceof DomainError &&
                  (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
                )
              ) {
                throw err;
              }
            }
            await delay(20);
            continue;
          }

          const storedDedup = curDedupEnv.data as unknown as StoredB24BillingDedupRecord;
          if (storedDedup.status === "settled") {
            const origJobEnv = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B24_REFRESH_JOBS_COLLECTION,
              storedDedup.refreshJobId,
            );
            if (origJobEnv !== undefined) {
              const origJob = origJobEnv.data as unknown as B24AnnualRefreshJobRecord;
              const dedupView: B24AnnualRefreshJobRecord = Object.freeze({
                ...origJob,
                chargedCredits: 0,
                billingStatus: "deduplicated_zero_additional_charge",
              });
              await this.runtime.appendAudit(sys, {
                action: "b24.annual_refresh.duplicate_charge_prevented",
                resourceType: B24_REFRESH_JOBS_COLLECTION,
                resourceId: origJob.refreshJobId,
                details: {
                  dedupCycleKey: comparison.dedupCycleKey,
                  additionalCreditsCharged: 0,
                },
              });
              return {
                result: dedupView,
                resultKind: "refresh_job_ref",
                refId: origJob.refreshJobId,
                metadata: { deduplicatedZeroCharge: true },
              };
            }
          }

          if (storedDedup.status === "claiming") {
            const ageMs = this.clock().getTime() - Date.parse(storedDedup.updatedAt);
            if (Number.isFinite(ageMs) && ageMs < STALE_CLAIM_TTL_MS) {
              await delay(25);
              continue;
            }
          }

          // Reclaim failed or stale (> STALE_CLAIM_TTL_MS) dedup entry via CAS updateRecord
          const reclaimDedup: StoredB24BillingDedupRecord = Object.freeze({
            ...storedDedup,
            refreshJobId: candidateJobId,
            chargedCredits: comparison.unitCostCredits,
            claimedByNonce: claimNonce,
            status: "claiming",
            updatedAt: this.clock().toISOString(),
          });
          try {
            const updatedDedup = await this.runtime.updateRecord(sys, {
              collection: B24_BILLING_DEDUP_LEDGER_COLLECTION,
              id: comparison.dedupCycleKey,
              expectedVersion: curDedupEnv.version,
              data: reclaimDedup as unknown as JsonObject,
              idempotencyKey: `b24-dedup-reclaim:${comparison.dedupCycleKey}:v${curDedupEnv.version}:${claimNonce}`,
            });
            if (!updatedDedup.replayed && updatedDedup.value.data.claimedByNonce === claimNonce) {
              isFirstChargeOwner = true;
              claimedDedupVersion = updatedDedup.value.version;
              break;
            }
          } catch (err) {
            if (
              !(
                err instanceof DomainError &&
                (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
              )
            ) {
              throw err;
            }
          }
          await delay(20);
        }

        if (!isFirstChargeOwner) {
          throw new DomainError(
            "VERSION_CONFLICT",
            "Concurrent annual refresh billing claim for this cycle is still settling; retry",
            { retryable: true },
          );
        }

        try {
          const jobRecord: B24AnnualRefreshJobRecord = Object.freeze({
            refreshJobId: candidateJobId,
            ritualId,
            tenantId: actor.tenantId,
            ownerActorId: actor.actorId,
            dedupCycleKey: comparison.dedupCycleKey,
            cycleYear: comparison.cycleYear,
            participantIds: Object.freeze(allRefreshParticipantIds),
            comparison,
            chargedCredits: comparison.unitCostCredits,
            billingStatus: "charged_once",
            outputWorkId: `b24work_${candidateJobId}`,
            outputContentSha256,
            visibleAiLabel: B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE,
            status: "completed",
            createdAt: nowIso,
          });

          await this.runtime.createRecord(sys, {
            collection: B24_REFRESH_JOBS_COLLECTION,
            id: candidateJobId,
            processingPurpose: "annual_archive",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: jobRecord as unknown as JsonObject,
            idempotencyKey: `b24-job-create:${candidateJobId}`,
          });

          const settledDedup: StoredB24BillingDedupRecord = Object.freeze({
            dedupCycleKey: comparison.dedupCycleKey,
            tenantId: actor.tenantId,
            ritualId,
            cycleYear: comparison.cycleYear,
            refreshJobId: candidateJobId,
            chargedCredits: comparison.unitCostCredits,
            claimedByNonce: claimNonce,
            status: "settled",
            createdAt: nowIso,
            updatedAt: this.clock().toISOString(),
          });
          await this.runtime.updateRecord(sys, {
            collection: B24_BILLING_DEDUP_LEDGER_COLLECTION,
            id: comparison.dedupCycleKey,
            expectedVersion: claimedDedupVersion,
            data: settledDedup as unknown as JsonObject,
            idempotencyKey: `b24-dedup-settle:${comparison.dedupCycleKey}:v${claimedDedupVersion}`,
          });

          await this.runtime.appendAudit(sys, {
            action: "b24.annual_refresh.completed",
            resourceType: B24_REFRESH_JOBS_COLLECTION,
            resourceId: candidateJobId,
            details: {
              ritualId,
              cycleYear: comparison.cycleYear,
              dedupCycleKey: comparison.dedupCycleKey,
              chargedCredits: comparison.unitCostCredits,
              medicalOrBiologicalDiagnosisApplied: false,
            },
          });

          return {
            result: jobRecord,
            resultKind: "refresh_job_ref",
            refId: candidateJobId,
            metadata: { deduplicatedZeroCharge: false },
          };
        } catch (err) {
          // Release dedup claim on failure so retries don't stall
          const curDedup = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B24_BILLING_DEDUP_LEDGER_COLLECTION,
            comparison.dedupCycleKey,
          );
          if (curDedup !== undefined && curDedup.data.claimedByNonce === claimNonce) {
            try {
              await this.runtime.updateRecord(sys, {
                collection: B24_BILLING_DEDUP_LEDGER_COLLECTION,
                id: comparison.dedupCycleKey,
                expectedVersion: curDedup.version,
                data: {
                  ...(curDedup.data as unknown as StoredB24BillingDedupRecord),
                  status: "failed",
                  updatedAt: this.clock().toISOString(),
                } as unknown as JsonObject,
                idempotencyKey: `b24-dedup-fail:${comparison.dedupCycleKey}:v${curDedup.version}`,
              });
            } catch {
              // Best-effort release
            }
          }
          throw err;
        }
      },
    });
  }

  // =========================================================================
  // 5. B24-R03: Family Yearbook, Growth Album, Memorial Video, Retirement
  //    Letter & Physical Gift Reorder with Full Version & Consent Inheritance
  // =========================================================================

  async createDeliverableOrGiftReorder(
    actor: ActorContext,
    rawRitualId: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24DeliverableRecord; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const ritualId = requireB24Identifier(rawRitualId, "ritualId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      [
        "deliverableId",
        "parentDeliverableId",
        "deliverableKind",
        "title",
        "dedicationNote",
        "referencedAssetIds",
        "referencedB20SceneId",
        "referencedB22NarrativeId",
        "sourceArtifactVersion",
        "sourceTemplateVersion",
        "sourcePolicyVersion",
        "sourceProvenanceSha256",
        "sourceVisibleAiLabel",
        "contentSha256",
        "containsMemorialDeceasedSubject",
        "paidPermanentEntitlement",
      ],
      "createDeliverableOrGiftReorder",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.createDeliverableOrGiftReorder",
      idempotencyKeyRaw,
      fingerprintPayload: { ritualId, ...(obj as JsonObject) },
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_DELIVERABLES_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Deliverable record not found on replay");
        }
        return env.data as unknown as B24DeliverableRecord;
      },
      onExecute: async (_actionId, nowIso) => {
        const ritEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_RITUALS_COLLECTION,
          ritualId,
        );
        if (ritEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B24 ritual '${ritualId}' was not found`);
        }
        const ritual = ritEnv.data as unknown as B24RitualSubscriptionRecord;
        this.assertOwnerOrPrivilegedReader(actor, ritual.ownerActorId, false);

        const deliverableId =
          obj.deliverableId !== undefined
            ? requireB24Identifier(obj.deliverableId, "deliverableId")
            : `b24deliv_${randomUUID().replace(/-/g, "").slice(0, 20)}`;

        // P2-2: Explicit duplicate deliverableId check before creation
        const existingDeliv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_DELIVERABLES_COLLECTION,
          deliverableId,
        );
        if (existingDeliv !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `B24 deliverable '${deliverableId}' already exists`,
          );
        }

        const parentDeliverableId =
          obj.parentDeliverableId === undefined || obj.parentDeliverableId === null
            ? null
            : requireB24Identifier(obj.parentDeliverableId, "parentDeliverableId");

        let parentRec: B24DeliverableRecord | null = null;
        if (parentDeliverableId !== null) {
          const pEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B24_DELIVERABLES_COLLECTION,
            parentDeliverableId,
          );
          if (pEnv === undefined) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Parent deliverable '${parentDeliverableId}' was not found for reorder`,
            );
          }
          parentRec = pEnv.data as unknown as B24DeliverableRecord;
          if (parentRec.ritualId !== ritualId || parentRec.ownerActorId !== ritual.ownerActorId) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Parent deliverable belongs to a different ritual or owner",
            );
          }
        }

        const deliverableKind = (obj.deliverableKind ??
          parentRec?.deliverableKind) as B24DeliverableKind;
        if (deliverableKind === "physical_gift_reorder" && parentRec === null) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "physical_gift_reorder requires parentDeliverableId so artifact version and participant consents are inherited",
          );
        }

        const title =
          obj.title !== undefined
            ? requireB24SafeText(obj.title, "title", 180)
            : (parentRec?.title ?? ritual.title);
        const dedicationNote =
          obj.dedicationNote === undefined
            ? (parentRec?.dedicationNote ?? null)
            : obj.dedicationNote === null
              ? null
              : requireB24SafeText(obj.dedicationNote, "dedicationNote", 400);

        const rawAssets =
          obj.referencedAssetIds !== undefined
            ? obj.referencedAssetIds
            : (parentRec?.referencedAssetIds ?? []);
        if (!Array.isArray(rawAssets) || rawAssets.length > 32) {
          throw new DomainError("VALIDATION_FAILED", "referencedAssetIds must be 0..32 asset IDs");
        }
        const referencedAssetIds = Array.from(
          new Set(rawAssets.map((a, i) => requireB24Identifier(a, `referencedAssetIds[${i}]`))),
        );

        const referencedB20SceneId =
          obj.referencedB20SceneId !== undefined
            ? obj.referencedB20SceneId === null
              ? null
              : requireB24Identifier(obj.referencedB20SceneId, "referencedB20SceneId")
            : (parentRec?.referencedB20SceneId ?? null);

        const referencedB22NarrativeId =
          obj.referencedB22NarrativeId !== undefined
            ? obj.referencedB22NarrativeId === null
              ? null
              : requireB24Identifier(obj.referencedB22NarrativeId, "referencedB22NarrativeId")
            : (parentRec?.referencedB22NarrativeId ?? null);

        // P0-2: Inspect cross-actor ownership on B22/B20/B11/B05/B17 AND union all discovered group-photo participantIds!
        const refInspection =
          await this.inspectReferencedAssetsOwnershipParticipantsAndRevocations({
            sys,
            ritualOwnerActorId: ritual.ownerActorId,
            ritualParticipantIds: ritual.participantIds,
            assetIds: referencedAssetIds,
            b20SceneId: referencedB20SceneId,
            b22NarrativeId: referencedB22NarrativeId,
            enforceOwnershipThrow: true,
          });

        const requiredParticipantSet = new Set<string>(ritual.participantIds);
        if (parentRec) {
          for (const pid of parentRec.participantIds) requiredParticipantSet.add(pid);
        }
        for (const pid of refInspection.discoveredParticipantIds) {
          requiredParticipantSet.add(pid);
        }
        const requiredParticipantIds = Array.from(requiredParticipantSet);

        const authEval = await this.evaluateParticipantsAuthorization({
          sys,
          participantIds: requiredParticipantIds,
          acceptedPurposes: [
            "annual_archive",
            "family_library",
            "family_scene",
            "future_self_narrative",
            "age_transformation",
          ],
          nowIso,
          throwOnFailure: false,
        });
        if (authEval.containsMinor && actor.guardianVerified !== true) {
          throw new DomainError(
            "GUARDIAN_VERIFICATION_REQUIRED",
            "Verified guardian authority is required for deliverables involving a minor",
          );
        }

        const sensitivityMap = await this.loadMemberSensitivityMap(
          sys,
          ritual.ownerActorId,
          requiredParticipantIds,
        );
        const containsMemorialDeceasedSubject =
          obj.containsMemorialDeceasedSubject !== undefined
            ? requireB24StrictBoolean(
                obj.containsMemorialDeceasedSubject,
                "containsMemorialDeceasedSubject",
              )
            : parentRec?.containsMemorialDeceasedSubject === true ||
              deliverableKind === "memorial_video" ||
              requiredParticipantIds.some(
                (pid) => sensitivityMap[pid] === "deceased_immediate_cutoff",
              );

        const defaultAiLabel = containsMemorialDeceasedSubject
          ? B24_MEMORIAL_VIDEO_AI_DISCLOSURE
          : B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE;

        // P2-2: Reorders inherit parent's paidPermanentEntitlement rather than escalating unpaid parent deliverables
        const requestedPaidPermanent =
          obj.paidPermanentEntitlement === undefined
            ? (parentRec?.paidPermanentEntitlement ?? true)
            : requireB24StrictBoolean(obj.paidPermanentEntitlement, "paidPermanentEntitlement");
        if (
          parentRec !== null &&
          !parentRec.paidPermanentEntitlement &&
          requestedPaidPermanent
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Reorder cannot escalate paidPermanentEntitlement above an unpaid parent deliverable",
            { details: { reasonCode: "REORDER_ENTITLEMENT_ESCALATION_FORBIDDEN" } },
          );
        }

        const inheritance = evaluateB24DeliverableAndReorderInheritance({
          deliverableKind,
          title,
          sourceArtifactVersion: String(
            parentRec?.inheritedArtifactVersion ?? obj.sourceArtifactVersion ?? "artifact.v1",
          ),
          sourceTemplateVersion: String(
            parentRec?.inheritedTemplateVersion ?? obj.sourceTemplateVersion ?? "tpl.b24.v1",
          ),
          sourcePolicyVersion: String(
            parentRec?.inheritedPolicyVersion ?? obj.sourcePolicyVersion ?? ritual.policyVersion,
          ),
          sourceProvenanceSha256: String(
            parentRec?.inheritedProvenanceSha256 ??
              obj.sourceProvenanceSha256 ??
              b24Sha256(`prov:${ritualId}:${deliverableKind}`),
          ),
          sourceVisibleAiLabel: String(
            obj.sourceVisibleAiLabel ?? parentRec?.visibleAiLabel ?? defaultAiLabel,
          ),
          containsMemorialDeceasedSubject,
          requiredParticipantIds,
          activeAuthorizedParticipantIds: authEval.activeAuthorizedParticipantIds,
          withdrawnOrDeletedAssetIds: refInspection.revokedOrUnauthorizedRefIds,
          unconfirmedCameOfAgeParticipantIds: authEval.unconfirmedCameOfAgeParticipantIds,
          paidPermanentEntitlement: requestedPaidPermanent,
          dedicationNote,
        });

        if (!inheritance.allowed) {
          const primaryReason = inheritance.blockingReasonCodes[0] ?? "DELIVERABLE_BLOCKED";
          const code =
            primaryReason === "PARTICIPANT_CONSENT_MISSING_OR_WITHDRAWN" ||
            primaryReason === "REFERENCED_ASSET_WITHDRAWN_OR_DELETED"
              ? "CONSENT_WITHDRAWN"
              : primaryReason === "ADULT_MAJORITY_RECONFIRMATION_REQUIRED"
                ? "CONSENT_REQUIRED"
                : "PROCESSING_RESTRICTED";
          throw new DomainError(
            code,
            `B24-R03 deliverable/reorder blocked (${inheritance.blockingReasonCodes.join(", ")})`,
            {
              httpStatus: code === "CONSENT_REQUIRED" ? 403 : 422,
              details: {
                reasonCode: primaryReason,
                blockingReasonCodes: [...inheritance.blockingReasonCodes],
              },
            },
          );
        }

        const contentSha256 =
          obj.contentSha256 !== undefined
            ? requireB24Sha256(obj.contentSha256, "contentSha256")
            : (parentRec?.contentSha256 ?? b24Sha256(`content:${deliverableId}:${nowIso}`));

        const record: B24DeliverableRecord = Object.freeze({
          deliverableId,
          ritualId,
          parentDeliverableId,
          reorderGenerationNumber: parentRec ? parentRec.reorderGenerationNumber + 1 : 1,
          tenantId: actor.tenantId,
          ownerActorId: ritual.ownerActorId,
          deliverableKind,
          title,
          dedicationNote,
          participantIds: inheritance.inheritedParticipantIds,
          referencedAssetIds: Object.freeze(referencedAssetIds),
          referencedB20SceneId,
          referencedB22NarrativeId,
          inheritedArtifactVersion: inheritance.inheritedArtifactVersion,
          inheritedTemplateVersion: inheritance.inheritedTemplateVersion,
          inheritedPolicyVersion: inheritance.inheritedPolicyVersion,
          inheritedProvenanceSha256: inheritance.inheritedProvenanceSha256,
          contentSha256,
          visibleAiLabel: inheritance.effectiveVisibleAiLabel,
          containsMemorialDeceasedSubject,
          paidPermanentEntitlement: inheritance.paidPermanentEntitlement,
          versionAndAuthorizationInherited: true,
          status: "active",
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B24_DELIVERABLES_COLLECTION,
          id: deliverableId,
          processingPurpose: "annual_archive",
          ownerActorId: ritual.ownerActorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b24-deliv-create:${deliverableId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b24.deliverable.created",
          resourceType: B24_DELIVERABLES_COLLECTION,
          resourceId: deliverableId,
          details: {
            ritualId,
            deliverableKind,
            parentDeliverableId,
            paidPermanentEntitlement: record.paidPermanentEntitlement,
            inheritedArtifactVersion: record.inheritedArtifactVersion,
          },
        });

        return {
          result: record,
          resultKind: "deliverable_ref",
          refId: deliverableId,
        };
      },
    });
  }

  // =========================================================================
  // 6. B24-R05 + Constraint 3: Legacy Contact & Account Closure Plan,
  //    Subscription Expiry Paid-Permanent Protection, and Open-Format Export
  // =========================================================================

  async configureLegacyContactAndClosurePlan(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24LegacyClosurePlanRecord; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      [
        "legacyStewardActorId",
        "stewardDisplayName",
        "stewardScope",
        "waitingPeriodDays",
        "closureDirective",
        "consentedTransferableDeliverableIds",
      ],
      "configureLegacyContactAndClosurePlan",
    );

    const planId = `b24leg_${b24Sha256(actor.actorId).slice(0, 28)}`;

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.configureLegacyContactAndClosurePlan",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onReplay: async () => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_LEGACY_PLANS_COLLECTION,
          planId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Legacy closure plan not found on replay");
        }
        return env.data as unknown as B24LegacyClosurePlanRecord;
      },
      onExecute: async (_actionId, nowIso) => {
        const validated = validateB24LegacyContactAndClosurePlan({
          ownerActorId: actor.actorId,
          legacyStewardActorId:
            obj.legacyStewardActorId === undefined || obj.legacyStewardActorId === null
              ? null
              : (obj.legacyStewardActorId as string),
          stewardDisplayName:
            obj.stewardDisplayName === undefined || obj.stewardDisplayName === null
              ? null
              : (obj.stewardDisplayName as string),
          stewardScope: obj.stewardScope as B24StewardScope,
          waitingPeriodDays: obj.waitingPeriodDays as number,
          closureDirective: obj.closureDirective as B24ClosureDirective,
          consentedTransferableDeliverableIds: Array.isArray(
            obj.consentedTransferableDeliverableIds,
          )
            ? (obj.consentedTransferableDeliverableIds as readonly string[])
            : [],
        });

        for (const delivId of validated.consentedTransferableDeliverableIds) {
          const dEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B24_DELIVERABLES_COLLECTION,
            delivId,
          );
          if (dEnv === undefined || dEnv.data.ownerActorId !== actor.actorId) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Transferable deliverable '${delivId}' is not owned by caller`,
            );
          }
        }

        const record: B24LegacyClosurePlanRecord = Object.freeze({
          planId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          plan: validated,
          updatedAt: nowIso,
        });

        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_LEGACY_PLANS_COLLECTION,
          planId,
        );
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B24_LEGACY_PLANS_COLLECTION,
            id: planId,
            processingPurpose: "annual_archive",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b24-leg-create:${planId}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B24_LEGACY_PLANS_COLLECTION,
            id: planId,
            expectedVersion: existing.version,
            data: record as unknown as JsonObject,
            idempotencyKey: `b24-leg-upd:${planId}:v${existing.version}`,
          });
        }

        await this.runtime.appendAudit(sys, {
          action: "b24.legacy_closure_plan.configured",
          resourceType: B24_LEGACY_PLANS_COLLECTION,
          resourceId: planId,
          details: {
            stewardScope: validated.stewardScope,
            closureDirective: validated.closureDirective,
            privateB23DialogueTransferAllowed: false,
            newAiGenerationByStewardAllowed: false,
          },
        });

        return {
          result: record,
          resultKind: "legacy_plan_ref",
          refId: planId,
        };
      },
    });
  }

  async applySubscriptionExpiryState(
    actor: ActorContext,
    rawRitualId: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24SubscriptionExpiryEvaluation; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const ritualId = requireB24Identifier(rawRitualId, "ritualId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload,
      ["subscriptionStatus", "requestedDeletePaidPermanentIds"],
      "applySubscriptionExpiryState",
    );

    const subscriptionStatus = obj.subscriptionStatus;
    if (
      subscriptionStatus !== "active" &&
      subscriptionStatus !== "expired" &&
      subscriptionStatus !== "cancelled"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "subscriptionStatus must be 'active', 'expired', or 'cancelled'",
      );
    }

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.applySubscriptionExpiryState",
      idempotencyKeyRaw,
      fingerprintPayload: { ritualId, ...(obj as JsonObject) },
      onReplay: async (stored) => stored.metadata as unknown as B24SubscriptionExpiryEvaluation,
      onExecute: async (_actionId, nowIso) => {
        const ritEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_RITUALS_COLLECTION,
          ritualId,
        );
        if (ritEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B24 ritual '${ritualId}' was not found`);
        }
        const ritual = ritEnv.data as unknown as B24RitualSubscriptionRecord;
        this.assertOwnerOrPrivilegedReader(actor, ritual.ownerActorId, false);

        const b24Delivs = await this.scanAllInCollection<B24DeliverableRecord>(
          sys,
          B24_DELIVERABLES_COLLECTION,
          (d) => d.ownerActorId === ritual.ownerActorId && d.paidPermanentEntitlement === true,
        );
        const b11PaidAssets = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B11_ASSETS_COLLECTION,
          (d, env) =>
            (d.ownerActorId === ritual.ownerActorId || env.ownerActorId === ritual.ownerActorId) &&
            typeof d.paidOrderStatus === "string" &&
            PAID_PERMANENT_ORDER_STATUSES.has(d.paidOrderStatus) &&
            d.lifecycleState !== "deleted",
        );

        const paidPermanentIds = [
          ...b24Delivs.map((e) => String(e.data.deliverableId)),
          ...b11PaidAssets.map((e) => e.id),
        ];

        const requestedDelete = Array.isArray(obj.requestedDeletePaidPermanentIds)
          ? obj.requestedDeletePaidPermanentIds.map((id, i) =>
              requireB24Identifier(id, `requestedDeletePaidPermanentIds[${i}]`),
            )
          : [];

        const evaluation = evaluateB24SubscriptionExpiryRetention({
          subscriptionStatus,
          paidPermanentDeliverableIds: paidPermanentIds,
          requestedDeletePaidPermanentIds: requestedDelete,
        });

        const updatedRitual: B24RitualSubscriptionRecord = Object.freeze({
          ...ritual,
          subscriptionStatus,
          paused: evaluation.proactiveRemindersPaused ? true : ritual.paused,
          updatedAt: nowIso,
        });

        await this.runtime.updateRecord(sys, {
          collection: B24_RITUALS_COLLECTION,
          id: ritualId,
          expectedVersion: ritEnv.version,
          data: updatedRitual as unknown as JsonObject,
          idempotencyKey: `b24-rit-exp:${ritualId}:v${ritEnv.version}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b24.subscription.expiry_evaluated",
          resourceType: B24_RITUALS_COLLECTION,
          resourceId: ritualId,
          details: {
            subscriptionStatus,
            paidPermanentRetainedCount: evaluation.paidPermanentDeliverablesRetainedIds.length,
            paidPermanentWorksDeletedCount: 0,
          },
        });

        return {
          result: evaluation,
          resultKind: "expiry_eval_json",
          refId: ritualId,
          metadata: evaluation as unknown as JsonObject,
        };
      },
    });
  }

  async exportOpenFormatFamilyArchive(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B24ArchiveExportRecord; readonly replayed: boolean }> {
    assertAuthenticatedB24Actor(actor, "mutate");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB24ClosedObjectKeys(
      rawPayload ?? {},
      ["ownerActorId", "policyVersion"],
      "exportOpenFormatFamilyArchive",
    );

    const targetOwnerActorId =
      obj.ownerActorId === undefined
        ? actor.actorId
        : requireB24Identifier(obj.ownerActorId, "ownerActorId");
    const policyVersion = parseB24PolicyVersion(obj.policyVersion);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b24.exportOpenFormatFamilyArchive",
      idempotencyKeyRaw,
      fingerprintPayload: { targetOwnerActorId, policyVersion },
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B24_ARCHIVE_EXPORTS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Archive export record not found on replay");
        }
        return env.data as unknown as B24ArchiveExportRecord;
      },
      onExecute: async (_actionId, nowIso) => {
        let exportedByRole: "owner" | "designated_legacy_steward" = "owner";
        let stewardTransferableAllowlist: ReadonlySet<string> | null = null;

        if (actor.actorId !== targetOwnerActorId) {
          const planId = `b24leg_${b24Sha256(targetOwnerActorId).slice(0, 28)}`;
          const planEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B24_LEGACY_PLANS_COLLECTION,
            planId,
          );
          const planRec =
            planEnv === undefined ? null : (planEnv.data as unknown as B24LegacyClosurePlanRecord);
          if (
            planRec === null ||
            planRec.plan.legacyStewardActorId !== actor.actorId ||
            planRec.plan.stewardScope !== "download_consented_open_archive_only"
          ) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Caller is neither the archive owner nor an authorized download-scoped legacy steward",
            );
          }
          exportedByRole = "designated_legacy_steward";
          stewardTransferableAllowlist = new Set(
            planRec.plan.consentedTransferableDeliverableIds,
          );
        }

        // Gather B24 deliverables, refresh reflections, and B11 paid permanent works (NEVER B23 private dialogues!)
        const items: B24OpenArchiveItemInput[] = [];

        const deliverables = await this.scanAllInCollection<B24DeliverableRecord>(
          sys,
          B24_DELIVERABLES_COLLECTION,
          (d) => d.ownerActorId === targetOwnerActorId,
        );

        for (const dEnv of deliverables) {
          const d = dEnv.data as unknown as B24DeliverableRecord;
          if (
            stewardTransferableAllowlist !== null &&
            !stewardTransferableAllowlist.has(d.deliverableId)
          ) {
            continue;
          }
          const refInspection =
            await this.inspectReferencedAssetsOwnershipParticipantsAndRevocations({
              sys,
              ritualOwnerActorId: targetOwnerActorId,
              ritualParticipantIds: d.participantIds,
              assetIds: d.referencedAssetIds,
              b20SceneId: d.referencedB20SceneId,
              b22NarrativeId: d.referencedB22NarrativeId,
              enforceOwnershipThrow: false,
              throwOnOpenSafetyCircuit: false,
            });
          const unionPids = Array.from(
            new Set([...d.participantIds, ...refInspection.discoveredParticipantIds]),
          );
          const authEval = await this.evaluateParticipantsAuthorization({
            sys,
            participantIds: unionPids,
            acceptedPurposes: [
              "annual_archive",
              "family_library",
              "family_scene",
              "future_self_narrative",
              "age_transformation",
            ],
            nowIso,
            throwOnFailure: false,
          });
          const allAuthorized =
            authEval.activeAuthorizedParticipantIds.length === unionPids.length &&
            refInspection.revokedOrUnauthorizedRefIds.length === 0;

          const openFormat: B24OpenArchiveItemInput["openMediaFormat"] =
            d.deliverableKind === "memorial_video"
              ? "MP4"
              : d.deliverableKind === "retirement_letter"
                ? "Markdown"
                : "JSON-LD";
          const ext =
            openFormat === "MP4" ? "mp4" : openFormat === "Markdown" ? "md" : "jsonld";

          items.push({
            itemId: d.deliverableId,
            itemKind: "family_deliverable",
            title: d.title,
            openMediaFormat: openFormat,
            relativeArchivePath: `data/deliverables/${d.deliverableId}.${ext}`,
            contentSha256: d.contentSha256,
            visibleAiLabel: d.visibleAiLabel,
            provenanceManifestSha256: d.inheritedProvenanceSha256,
            paidPermanent: d.paidPermanentEntitlement,
            participantIds: unionPids,
            activeAuthorized: allAuthorized,
            containsUnconfirmedCameOfAgeSubject:
              authEval.unconfirmedCameOfAgeParticipantIds.length > 0,
          });
        }

        if (exportedByRole === "owner") {
          const refreshJobs = await this.scanAllInCollection<B24AnnualRefreshJobRecord>(
            sys,
            B24_REFRESH_JOBS_COLLECTION,
            (d) => d.ownerActorId === targetOwnerActorId,
          );
          for (const jEnv of refreshJobs) {
            const j = jEnv.data as unknown as B24AnnualRefreshJobRecord;
            const refInspection =
              await this.inspectReferencedAssetsOwnershipParticipantsAndRevocations({
                sys,
                ritualOwnerActorId: targetOwnerActorId,
                ritualParticipantIds: j.participantIds,
                assetIds: [j.comparison.previousAssetId, j.comparison.currentAssetId],
                ...(j.comparison.previousArtisticWorkId
                  ? { workIds: [j.comparison.previousArtisticWorkId] }
                  : {}),
                enforceOwnershipThrow: false,
                throwOnOpenSafetyCircuit: false,
              });
            const unionPids = Array.from(
              new Set([...j.participantIds, ...refInspection.discoveredParticipantIds]),
            );
            const authEval = await this.evaluateParticipantsAuthorization({
              sys,
              participantIds: unionPids,
              acceptedPurposes: ["annual_archive", "age_transformation", "family_library"],
              nowIso,
              throwOnFailure: false,
            });
            items.push({
              itemId: j.refreshJobId,
              itemKind: "annual_comparison_reflection",
              title: `Annual Reflection ${j.cycleYear}`,
              openMediaFormat: "JSON-LD",
              relativeArchivePath: `data/reflections/${j.refreshJobId}.jsonld`,
              contentSha256: j.outputContentSha256,
              visibleAiLabel: j.visibleAiLabel,
              provenanceManifestSha256: null,
              paidPermanent: false,
              participantIds: unionPids,
              activeAuthorized:
                authEval.activeAuthorizedParticipantIds.length === unionPids.length &&
                refInspection.revokedOrUnauthorizedRefIds.length === 0,
              containsUnconfirmedCameOfAgeSubject:
                authEval.unconfirmedCameOfAgeParticipantIds.length > 0,
            });
          }

          // P2-1: Scan B11 paid permanent works AND exclude deletion_conflict_frozen / deletion-receipt-revoked works!
          const b11PaidAssets = await this.scanAllInCollection<Record<string, unknown>>(
            sys,
            B11_ASSETS_COLLECTION,
            (d, env) =>
              (d.ownerActorId === targetOwnerActorId || env.ownerActorId === targetOwnerActorId) &&
              typeof d.paidOrderStatus === "string" &&
              PAID_PERMANENT_ORDER_STATUSES.has(d.paidOrderStatus) &&
              d.lifecycleState !== "deleted" &&
              d.lifecycleState !== "pending_erasure",
          );
          for (const aEnv of b11PaidAssets) {
            const pids = Array.isArray(aEnv.data.participantIds)
              ? (aEnv.data.participantIds as string[])
              : [...aEnv.participantIds];
            const upstreamRefIds = [
              aEnv.id,
              ...(typeof aEnv.data.upstreamRefId === "string" ? [aEnv.data.upstreamRefId] : []),
            ];
            const refInspection =
              await this.inspectReferencedAssetsOwnershipParticipantsAndRevocations({
                sys,
                ritualOwnerActorId: targetOwnerActorId,
                ritualParticipantIds: pids,
                assetIds: upstreamRefIds,
                enforceOwnershipThrow: false,
                throwOnOpenSafetyCircuit: false,
              });
            const unionPids = Array.from(
              new Set([...pids, ...refInspection.discoveredParticipantIds]),
            );
            const authEval =
              unionPids.length === 0
                ? {
                    activeAuthorizedParticipantIds: [],
                    unconfirmedCameOfAgeParticipantIds: [] as readonly string[],
                  }
                : await this.evaluateParticipantsAuthorization({
                    sys,
                    participantIds: unionPids,
                    acceptedPurposes: ["family_library", "age_transformation", "annual_archive"],
                    nowIso,
                    throwOnFailure: false,
                  });
            const sha =
              typeof aEnv.data.contentSha256 === "string" &&
              /^[a-f0-9]{64}$/.test(aEnv.data.contentSha256)
                ? aEnv.data.contentSha256
                : b24Sha256(`b11-paid:${aEnv.id}`);
            items.push({
              itemId: aEnv.id,
              itemKind: "permanent_paid_work",
              title:
                typeof aEnv.data.displayTitle === "string" &&
                aEnv.data.displayTitle.trim().length > 0
                  ? aEnv.data.displayTitle
                  : `Paid Permanent Work ${aEnv.id}`,
              openMediaFormat: "PNG",
              relativeArchivePath: `data/permanent-works/${aEnv.id}.png`,
              contentSha256: sha,
              visibleAiLabel: B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE,
              provenanceManifestSha256: null,
              paidPermanent: true,
              participantIds: unionPids,
              activeAuthorized:
                authEval.activeAuthorizedParticipantIds.length === unionPids.length &&
                refInspection.revokedOrUnauthorizedRefIds.length === 0,
              containsUnconfirmedCameOfAgeSubject:
                authEval.unconfirmedCameOfAgeParticipantIds.length > 0,
            });
          }
        }

        const archivePackage = buildB24OpenFormatArchivePackage({
          exportedAt: nowIso,
          policyVersion,
          items,
        });

        const exportId = `b24exp_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
        const exportRecord: B24ArchiveExportRecord = Object.freeze({
          exportId,
          tenantId: actor.tenantId,
          ownerActorId: targetOwnerActorId,
          exportedByActorId: actor.actorId,
          exportedByRole,
          archivePackage,
          createdAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B24_ARCHIVE_EXPORTS_COLLECTION,
          id: exportId,
          processingPurpose: "annual_archive",
          ownerActorId: targetOwnerActorId,
          participantIds: [],
          data: exportRecord as unknown as JsonObject,
          idempotencyKey: `b24-exp-create:${exportId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b24.open_archive.exported",
          resourceType: B24_ARCHIVE_EXPORTS_COLLECTION,
          resourceId: exportId,
          details: {
            exportedByRole,
            includedCount: archivePackage.includedItems.length,
            excludedCount: archivePackage.excludedRevokedOrUnconfirmedItemIds.length,
            privateB23DialogueTranscriptsExcluded: true,
            manifestSha256: archivePackage.manifestSha256,
          },
        });

        return {
          result: exportRecord,
          resultKind: "archive_export_ref",
          refId: exportId,
        };
      },
    });
  }
}

export function createB24AnnualArchiveRitualsService(
  runtime: LifeTimeMachineRuntimePort,
  options: { readonly now?: () => Date } = {},
): B24AnnualArchiveRitualsService {
  return new B24AnnualArchiveRitualsService(runtime, options);
}
