import { randomUUID } from "node:crypto";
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
  B10_EXPORTS_COLLECTION,
  B10_SHARES_COLLECTION,
} from "./b10-export-share-service.js";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
} from "./b17-safety-provenance-service.js";
import {
  ALLOWED_B19_PURPOSES,
  B19FamilyGraphService,
  B19_FREEZES_COLLECTION,
  B19_GRAPHS_COLLECTION,
  B19_PROJECTS_COLLECTION,
  type B19FamilyGraphRecord,
  type B19FamilyProjectRecord,
  type B19FreezeRecord,
} from "./b19-family-graph-service.js";
import type { B19DeclaredRelationshipType } from "./b19-family-graph-engine.js";
import {
  B21_PROJECTS_COLLECTION,
  B21_SHARES_COLLECTION,
  type B21MinorSafeguardProjectRecord,
} from "./b21-child-safeguards-service.js";
import {
  B20_QUALITY_THRESHOLDS,
  B20_SCENE_ARCHETYPES,
  B20_SUPPORTED_POLICY_VERSIONS,
  assertB20ClosedObjectKeys,
  b20CanonicalJson,
  b20Sha256,
  buildAndVerifyB20SingleSlotLocalRedo,
  buildB20IllustrativeArtisticLabel,
  evaluateB20MultiPersonQualityGate,
  evaluateB20PublicShowcaseEligibility,
  parseB20PolicyVersion,
  parseB20SceneArchetype,
  requireB20IdempotencyKey,
  requireB20Identifier,
  requireB20SafeText,
  requireB20Sha256Hex,
  validateAndNormalizeB20ParticipantSlots,
  validateB20ChannelTemplateCompliance,
  validateB20RelationshipAndMinorSafetyBoundaries,
  type B20AuthoritativeB19EdgeHint,
  type B20ChannelTemplateSpec,
  type B20DeclaredPairRelationship,
  type B20IllustrativeArtisticLabel,
  type B20MultiPersonQualityEvaluationResult,
  type B20PairwiseRelationship,
  type B20ParticipantSlotRecord,
  type B20PolicyVersion,
  type B20PoseTag,
  type B20SceneArchetype,
  type B20SlotQualityMeasurementInput,
} from "./b20-multi-person-scenes-engine.js";

export const B20_TEMPLATES_COLLECTION = "family-scenes.b20-templates";
export const B20_SCENES_COLLECTION = "family-scenes.b20-scenes";
export const B20_QUALITY_REPORTS_COLLECTION = "family-scenes.b20-quality-reports";
export const B20_SHARES_COLLECTION = "family-scenes.b20-shares";
export const B20_PRODUCTION_ORDERS_COLLECTION = "family-scenes.b20-production-orders";
export const B20_SHOWCASE_CONSENTS_COLLECTION = "family-scenes.b20-showcase-consents";
export const B20_SHOWCASE_SAMPLES_COLLECTION = "family-scenes.b20-showcase-samples";
export const B20_WITHDRAWALS_COLLECTION = "family-scenes.b20-withdrawals";
export const B20_ACTIONS_COLLECTION = "family-scenes.b20-actions";

const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";
const MEDIA_INTAKE_RESULTS_COLLECTION = "media.intake-results";

export const B20_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B20_TEMPLATES_COLLECTION,
  B20_SCENES_COLLECTION,
  B20_QUALITY_REPORTS_COLLECTION,
  B20_SHARES_COLLECTION,
  B20_PRODUCTION_ORDERS_COLLECTION,
  B20_SHOWCASE_CONSENTS_COLLECTION,
  B20_SHOWCASE_SAMPLES_COLLECTION,
  B20_WITHDRAWALS_COLLECTION,
  B20_ACTIONS_COLLECTION,
]);

export const ALLOWED_B20_PURPOSES: ReadonlySet<string> = new Set([
  "family_scene",
  "age_transformation",
  "family_graph",
  "family_library",
  "sharing",
  "marketing",
  "child_safeguarding",
  "product_operation",
  "safety_moderation",
  "privacy_rights",
  "compliance_audit",
]);

const B20_CREATOR_SUBJECT_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "guardian",
  "household_admin",
  "studio_operator",
  "partner_employee",
  "partner_admin",
]);

const B20_TEMPLATE_MANAGER_ROLES: ReadonlySet<string> = new Set([
  "studio_operator",
  "partner_admin",
  "platform_admin",
]);

const B20_PRODUCTION_OPERATOR_ROLES: ReadonlySet<string> = new Set([
  "studio_operator",
  "partner_employee",
  "partner_admin",
  "platform_admin",
]);

const B20_PRIVILEGED_AUDIT_READ_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "privacy_officer",
  "moderator",
  "auditor",
]);

const MAX_CAS_RETRIES = 6;

export interface B20ChannelTemplateRecord extends B20ChannelTemplateSpec {
  readonly tenantId: string;
  readonly createdByActorId: string;
  readonly policyVersion: B20PolicyVersion;
  readonly status: "active" | "retired";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B20MultiPersonSceneRecord {
  readonly sceneId: string;
  readonly rootSceneId: string;
  readonly parentSceneId: string | null;
  readonly revisionNumber: number;
  readonly redoneSlotId: string | null;
  readonly untouchedSlotIds: readonly string[];
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly familyGraphId: string;
  readonly b19ProjectId: string | null;
  readonly channelTemplateId: string | null;
  readonly compositionPresetId: string;
  readonly brandWatermarkId: string | null;
  readonly archetype: B20SceneArchetype;
  readonly title: string;
  readonly narrativeNote: string;
  readonly policyVersion: B20PolicyVersion;
  readonly containsMinor: boolean;
  readonly participantIds: readonly string[];
  readonly participantSlots: readonly B20ParticipantSlotRecord[];
  readonly declaredRelationships: readonly B20DeclaredPairRelationship[];
  readonly sourceAssetIds: readonly string[];
  readonly workId: string;
  readonly illustrativeLabel: B20IllustrativeArtisticLabel;
  readonly qualityGateStatus: "pending_evaluation" | "passed" | "rejected";
  readonly latestQualityReportId: string | null;
  readonly withdrawnParticipantIds: readonly string[];
  readonly status: "active" | "quality_rejected" | "member_withdrawn_halted";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B20QualityReportRecord {
  readonly reportId: string;
  readonly sceneId: string;
  readonly rootSceneId: string;
  readonly revisionNumber: number;
  readonly tenantId: string;
  readonly evaluatedByActorId: string;
  readonly evaluation: B20MultiPersonQualityEvaluationResult;
  readonly createdAt: string;
}

export interface B20SceneShareRecord {
  readonly shareId: string;
  readonly sceneId: string;
  readonly rootSceneId: string;
  readonly workId: string;
  readonly tenantId: string;
  readonly createdByActorId: string;
  readonly visibility: "public_link" | "household_restricted";
  readonly participantIds: readonly string[];
  readonly containsMinor: boolean;
  readonly illustrativeLabel: B20IllustrativeArtisticLabel;
  readonly status: "active" | "revoked" | "revoked_member_withdrawn";
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
  readonly updatedAt: string;
}

export type B20PrintProductionOrderStatus =
  | "queued"
  | "in_physical_production"
  | "shipped"
  | "cancelled_member_withdrawn"
  | "production_intercept_quarantined";

export interface B20PrintProductionOrderRecord {
  readonly orderId: string;
  readonly sceneId: string;
  readonly rootSceneId: string;
  readonly workId: string;
  readonly tenantId: string;
  readonly orderedByActorId: string;
  readonly skuCode: string;
  readonly quantity: number;
  readonly participantIds: readonly string[];
  readonly status: B20PrintProductionOrderStatus;
  readonly shipmentBlocked: boolean;
  readonly reprintBlocked: boolean;
  readonly destructionRequired: boolean;
  readonly interceptReasonCode: string | null;
  readonly enteredProductionAt: string | null;
  readonly interceptedAt: string | null;
  readonly shippedAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B20ParticipantShowcaseConsentRecord {
  readonly showcaseConsentId: string;
  readonly rootSceneId: string;
  readonly sceneId: string;
  readonly tenantId: string;
  readonly participantId: string;
  readonly grantedByActorId: string;
  readonly channelId: string;
  readonly upstreamB04ConsentId: string;
  readonly status: "active" | "withdrawn";
  readonly grantedAt: string;
  readonly expiresAt: string | null;
  readonly withdrawnAt: string | null;
  readonly updatedAt: string;
}

export interface B20ChannelShowcaseSampleRecord {
  readonly sampleId: string;
  readonly sceneId: string;
  readonly rootSceneId: string;
  readonly templateId: string;
  readonly channelId: string;
  readonly tenantId: string;
  readonly publishedByActorId: string;
  readonly participantIds: readonly string[];
  readonly illustrativeLabel: B20IllustrativeArtisticLabel;
  readonly status: "published" | "revoked_member_withdrawn";
  readonly publishedAt: string;
  readonly revokedAt: string | null;
  readonly updatedAt: string;
}

export interface B20WithdrawalCascadeReceipt {
  readonly withdrawalId: string;
  readonly rootSceneId: string;
  readonly targetSceneId: string;
  readonly tenantId: string;
  readonly withdrawnParticipantId: string;
  readonly triggeredByActorId: string;
  readonly reason: string;
  readonly haltedSceneRevisionIds: readonly string[];
  readonly revokedB20ShareIds: readonly string[];
  readonly revokedB20ShowcaseSampleIds: readonly string[];
  readonly revokedB10ShareIds: readonly string[];
  readonly revokedB10ExportIds: readonly string[];
  readonly revokedB21RestrictedShareIds: readonly string[];
  readonly cancelledQueuedPrintOrderIds: readonly string[];
  readonly interceptedInProductionPrintOrderIds: readonly string[];
  readonly newProductionBlocked: true;
  readonly createdAt: string;
}

interface StoredB20ActionEnvelope {
  readonly actionId: string;
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly status: "in_progress" | "completed" | "failed";
  readonly claimNonce: string;
  readonly resultKind:
    | "in_progress"
    | "template_ref"
    | "scene_ref"
    | "quality_report_ref"
    | "share_ref"
    | "print_order_ref"
    | "showcase_consent_ref"
    | "showcase_sample_ref"
    | "withdrawal_ref";
  readonly refId: string | null;
  readonly secondaryRefId: string | null;
  readonly metadata: JsonObject;
  readonly startedAt: string;
  readonly updatedAt: string;
}

function systemActor(tenantId: string, requestId?: string): ActorContext {
  return {
    actorId: "system:b20-multi-person-scenes",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
    purpose: "family_scene",
    requestId: requestId ?? `req-b20-${randomUUID()}`,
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
  if (requiredPerm === "record:create" && perms.includes("record:write")) return true;
  return false;
}

function assertAuthenticatedB20Actor(
  actor: ActorContext,
  accessMode: "read" | "mutate" = "read",
): void {
  if (!actor.actorId || !actor.tenantId || actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B20 multi-person family scene endpoints",
    );
  }
  if (!ALLOWED_B20_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted on B20 multi-person family scene operations`,
    );
  }
  if (accessMode === "read") {
    if (!actorHasPermission(actor, "record:read")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller lacks 'record:read' permission for B20 multi-person family scenes",
      );
    }
  } else {
    if (actor.roles.includes("auditor") && !actor.roles.some((r) => r !== "auditor")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Read-only auditor role cannot execute B20 multi-person scene mutations",
      );
    }
    if (!actorHasPermission(actor, "record:create")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller lacks 'record:create' permission for B20 multi-person family scene mutations",
      );
    }
  }
}

function isValidStepUpSession(actor: ActorContext, now: Date): boolean {
  if (actor.stepUp !== true) return false;
  if (actor.stepUpExpiresAt !== undefined) {
    const expMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= now.getTime()) return false;
  }
  return true;
}

function assertValidAdminStepUp(actor: ActorContext, now: Date, operationLabel: string): void {
  if (!isValidStepUpSession(actor, now)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Valid non-expired step-up authentication is required for ${operationLabel}`,
    );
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

function canonicalPairKey(a: string, b: string): string {
  return a < b ? `${a}|${b}` : `${b}|${a}`;
}

function mapB19EdgeToCanonicalCategory(rel: B19DeclaredRelationshipType): B20PairwiseRelationship {
  switch (rel) {
    case "spouse":
      return "spouse_partner";
    case "parent":
    case "child":
      return "parent_child";
    case "grandparent":
    case "grandchild":
      return "grandparent_grandchild";
    case "sibling":
      return "sibling";
    case "guardian":
    case "co_guardian":
      return "guardian_ward";
    case "relative_declared":
      return "extended_kin";
    case "friend_collaborator":
      return "friend_collaborator";
  }
}

export class B20MultiPersonScenesService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly clock: () => Date;
  private readonly b19Service: B19FamilyGraphService;

  constructor(
    runtime: LifeTimeMachineRuntimePort,
    options: { readonly now?: () => Date } = {},
  ) {
    this.runtime = runtime;
    this.clock = options.now ?? (() => new Date());
    this.b19Service = new B19FamilyGraphService(runtime, options);
  }

  getPolicyDescriptor(actor?: ActorContext): JsonObject {
    if (actor !== undefined) {
      assertAuthenticatedB20Actor(actor, "read");
    }
    const desc = {
      batchId: "B20",
      supportedPolicyVersions: [...B20_SUPPORTED_POLICY_VERSIONS],
      supportedArchetypes: [...B20_SCENE_ARCHETYPES],
      qualityThresholds: { ...B20_QUALITY_THRESHOLDS },
      invariants: {
        illustrativeArtisticSimulationOnly: true,
        faceSwapAndFaceBlendForbidden: true,
        perParticipantConsentAndRevocationInheritedByRevisions: true,
        channelTemplateDefaultPublicShowcaseAllowed: false,
        inProductionPrintQuarantinedOnMemberWithdrawal: true,
      },
    };
    return Object.freeze(desc) as unknown as JsonObject;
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

  // =========================================================================
  // Claim-First Idempotency (Live Re-Verification on Replay)
  // =========================================================================

  private computeActionId(actor: ActorContext, actionName: string, idem: string): string {
    return b20Sha256(`${actor.tenantId}\0${actor.actorId}\0${actionName}\0${idem}`);
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: unknown;
    readonly onReplay: (stored: StoredB20ActionEnvelope, nowIso: string) => Promise<T>;
    readonly onExecute: (
      actionId: string,
      nowIso: string,
    ) => Promise<{
      readonly result: T;
      readonly resultKind: Exclude<StoredB20ActionEnvelope["resultKind"], "in_progress">;
      readonly refId: string | null;
      readonly secondaryRefId?: string | null;
      readonly metadata?: JsonObject;
    }>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idem = requireB20IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = this.computeActionId(params.actor, params.actionName, idem);
    const fingerprintSha256 = b20Sha256({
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
        B20_ACTIONS_COLLECTION,
        actionId,
      );

      if (existingEnv === undefined) {
        const claimData: StoredB20ActionEnvelope = Object.freeze({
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
            collection: B20_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "family_scene",
            ownerActorId: params.actor.actorId,
            participantIds: [],
            data: claimData as unknown as JsonObject,
            idempotencyKey: `b20-act-claim:${actionId}:${claimNonce}`,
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
        const stored = existingEnv.data as unknown as StoredB20ActionEnvelope;
        if (
          stored.fingerprintSha256 !== fingerprintSha256 ||
          stored.actionName !== params.actionName
        ) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idem}' was already used with a different B20 request payload`,
          );
        }
        if (stored.status === "completed") {
          const replayVal = await params.onReplay(stored, nowIso);
          return Object.freeze({ value: replayVal, replayed: true });
        }
        if (stored.status === "in_progress") {
          const startedMs = Date.parse(stored.startedAt);
          if (Number.isFinite(startedMs) && this.clock().getTime() - startedMs < 15_000) {
            await delay(25);
            continue;
          }
        }
        const reclaimData: StoredB20ActionEnvelope = Object.freeze({
          ...stored,
          status: "in_progress",
          claimNonce,
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const updated = await this.runtime.updateRecord(params.sys, {
            collection: B20_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existingEnv.version,
            data: reclaimData as unknown as JsonObject,
            idempotencyKey: `b20-act-reclaim:${actionId}:v${existingEnv.version}:${claimNonce}`,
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
        `Concurrent B20 idempotent action '${params.actionName}' is still in progress; retry`,
        { retryable: true },
      );
    }

    const execNowIso = this.clock().toISOString();
    try {
      const outcome = await params.onExecute(actionId, execNowIso);
      const completedData: StoredB20ActionEnvelope = Object.freeze({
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
        collection: B20_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimedVersion,
        data: completedData as unknown as JsonObject,
        idempotencyKey: `b20-act-done:${actionId}:v${claimedVersion}:${claimNonce}`,
      });
      return Object.freeze({ value: outcome.result, replayed: false });
    } catch (err) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B20_ACTIONS_COLLECTION,
        actionId,
      );
      if (curEnv !== undefined && curEnv.data.claimNonce === claimNonce) {
        const failedData: StoredB20ActionEnvelope = Object.freeze({
          ...(curEnv.data as unknown as StoredB20ActionEnvelope),
          status: "failed",
          updatedAt: this.clock().toISOString(),
        });
        try {
          await this.runtime.updateRecord(params.sys, {
            collection: B20_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: curEnv.version,
            data: failedData as unknown as JsonObject,
            idempotencyKey: `b20-act-fail:${actionId}:v${curEnv.version}:${claimNonce}`,
          });
        } catch {
          // Best-effort release
        }
      }
      throw err;
    }
  }

  // =========================================================================
  // Zero-Write B04 Live SQL Rollback Probes + Rights Requests + B19/B21/B17
  // =========================================================================

  private async probeLiveB04ParticipantState(
    sys: ActorContext,
    participantId: string,
    nowIso: string,
  ): Promise<{
    readonly participantKnown: boolean;
    readonly participantActive: boolean;
    readonly participantRevokedOrExpired: boolean;
    readonly minorStatus: "adult" | "minor" | "unknown";
  }> {
    try {
      await this.runtime.assertConsent(
        { ...sys, purpose: "family_scene" },
        {
          participantIds: [participantId],
          purpose: "family_scene",
          scope: { resource: "b20:identity-probe", action: "probe" },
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
            participantRevokedOrExpired: false,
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
            participantRevokedOrExpired: true,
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
      actorId: "b20_minor_status_probe",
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
        scope: { resource: `family-scene:${participantId}`, actions: ["process"] },
        policyVersion: "b20-minor-status-probe-sentinel",
        grantorCapacity: "guardian",
        isMinor: false,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b20-ms-probe-${randomUUID()}`,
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
            participantRevokedOrExpired: true,
            minorStatus: "unknown",
          });
        } else if (probeErr.code === "RESOURCE_NOT_FOUND") {
          return Object.freeze({
            participantKnown: false,
            participantActive: false,
            participantRevokedOrExpired: false,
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
      participantRevokedOrExpired: false,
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
        policyVersion: "b20-authority-probe-sentinel",
        grantorCapacity: "guardian",
        isMinor: true,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b20-ga-probe-${randomUUID()}`,
      });
      return false;
    } catch (err) {
      if (err instanceof DomainError) {
        if (
          err.code === "GUARDIAN_VERIFICATION_REQUIRED" ||
          err.code === "CONSENT_REQUIRED" ||
          err.code === "RESOURCE_NOT_FOUND" ||
          err.code === "AUTH_FORBIDDEN"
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
      purpose: "family_scene",
      requestId: sys.requestId,
    };
    try {
      await this.runtime.grantConsent(probeSelf, {
        participantId,
        purpose: "family_scene",
        scope: { resource: `family-scene:${participantId}`, actions: ["process"] },
        policyVersion: "b20-self-probe-sentinel",
        grantorCapacity: "self",
        isMinor: false,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b20-self-probe-${randomUUID()}`,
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

  private computeRightsSubjectRef(tenantId: string, subjectParticipantId: string): string {
    return `subject_${b20Sha256(`${tenantId}\n${subjectParticipantId}`).slice(0, 16)}`;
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

  private async assertNoBlockingB04RightsRequestsForParticipants(
    sys: ActorContext,
    participants: readonly { readonly participantId: string; readonly isMinor: boolean }[],
    basePurposes: readonly string[],
  ): Promise<void> {
    const sysReader: ActorContext = {
      ...sys,
      purpose: "privacy_rights",
      permissions: ["*", "rights-request:read:any"],
    };
    const allReqs = await this.paginateAllRightsRequests(sysReader);
    if (allReqs.length === 0) return;

    for (const p of participants) {
      const subjectRef = this.computeRightsSubjectRef(sys.tenantId, p.participantId);
      const purposes = new Set(basePurposes);
      if (p.isMinor) purposes.add("child_safeguarding");

      for (const req of allReqs) {
        if (
          (req.requestType !== "delete" && req.requestType !== "restrict_processing") ||
          req.status === "denied"
        ) {
          continue;
        }
        if (req.subjectReference !== subjectRef) continue;
        if (
          req.requestedProcessingPurpose === "all" ||
          purposes.has(req.requestedProcessingPurpose)
        ) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Multi-person scene processing is blocked by an active data-subject rights request for participant '${p.participantId}'`,
            {
              httpStatus: 422,
              details: {
                reasonCode: "PARTICIPANT_RIGHTS_REQUEST_ACTIVE",
                participantId: p.participantId,
                purpose: req.requestedProcessingPurpose,
              },
            },
          );
        }
      }
    }
  }

  private consentMatchesB20Resource(
    c: ConsentRecord,
    participantId: string,
    familyGraphId: string,
  ): boolean {
    const res = typeof c.scope?.resource === "string" ? c.scope.resource : "";
    return (
      res === `family-scene:${participantId}` ||
      res === `family-graph:${familyGraphId}` ||
      res === `participant:${participantId}` ||
      res === `child-safety:${participantId}` ||
      res === `privacy.subject:${participantId}` ||
      res === "*"
    );
  }

  private async verifyParticipantActiveB04Consent(params: {
    readonly sys: ActorContext;
    readonly participantId: string;
    readonly isMinor: boolean;
    readonly familyGraphId: string;
    readonly acceptedPurposes: readonly string[];
    readonly nowIso: string;
    readonly customResourceMatcher?: (c: ConsentRecord) => boolean;
  }): Promise<ConsentRecord> {
    const consents = await this.runtime.listConsents(
      { ...params.sys, purpose: "family_scene" },
      params.participantId,
    );
    const nowMs = Date.parse(params.nowIso);

    const activeCandidates = consents.filter((c) => {
      if (!params.acceptedPurposes.includes(c.purpose)) return false;
      const matchesResource = params.customResourceMatcher
        ? params.customResourceMatcher(c)
        : this.consentMatchesB20Resource(c, params.participantId, params.familyGraphId);
      if (!matchesResource) return false;
      if (c.status !== "active" || c.withdrawnAt !== null) return false;
      if (c.expiresAt !== null && Date.parse(c.expiresAt) <= nowMs) return false;
      return true;
    });

    if (activeCandidates.length === 0) {
      const hadWithdrawn = consents.some(
        (c) =>
          params.acceptedPurposes.includes(c.purpose) &&
          (c.status === "withdrawn" || c.withdrawnAt !== null),
      );
      if (hadWithdrawn) {
        throw new DomainError(
          "CONSENT_WITHDRAWN",
          `Authorization for participant '${params.participantId}' has been withdrawn`,
          { details: { participantId: params.participantId } },
        );
      }
      throw new DomainError(
        "CONSENT_REQUIRED",
        `Active per-participant authorization (${params.acceptedPurposes.join("|")}) is required for '${params.participantId}'`,
        { httpStatus: 403, details: { participantId: params.participantId } },
      );
    }

    for (const candidate of activeCandidates) {
      const firstAction = candidate.scope.actions[0] ?? "process";
      try {
        await this.runtime.assertConsent(
          { ...params.sys, purpose: candidate.purpose },
          {
            participantIds: [params.participantId],
            purpose: candidate.purpose,
            scope: { resource: candidate.scope.resource, action: firstAction },
            at: params.nowIso,
          },
        );
      } catch {
        continue;
      }

      if (params.isMinor) {
        if (candidate.grantorCapacity !== "guardian") continue;
        const liveGuardian = await this.probeLiveB04GuardianAuthorityForScope(
          params.sys,
          params.participantId,
          candidate.grantorActorId,
          candidate.scope,
        );
        if (!liveGuardian) continue;
      }
      return candidate;
    }

    throw new DomainError(
      "CONSENT_REQUIRED",
      `Verified active authorization is missing or guardian authority expired for participant '${params.participantId}'`,
      { httpStatus: 403, details: { participantId: params.participantId } },
    );
  }

  private async verifyUpstreamSourceAssetsAndWork(
    sys: ActorContext,
    sourceAssetIds: readonly string[],
    workId: string | null,
  ): Promise<void> {
    if (sourceAssetIds.length > 0) {
      const assetSet = new Set(sourceAssetIds);
      const delReceipts = await this.scanAllInCollection<Record<string, unknown>>(
        sys,
        MEDIA_DELETION_RECEIPTS_COLLECTION,
        (d, env) =>
          (typeof d.assetId === "string" && assetSet.has(d.assetId)) || assetSet.has(env.id),
      );
      if (delReceipts.length > 0) {
        throw new DomainError(
          "CONSENT_WITHDRAWN",
          "One or more source media assets referenced by the multi-person scene have been deleted",
          { details: { reasonCode: "UPSTREAM_SOURCE_MEDIA_DELETED" } },
        );
      }
    }

    const openCircuits = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B17_RISK_CIRCUITS_COLLECTION,
      (d) => typeof d.status !== "string" || d.status !== "closed",
    );
    if (openCircuits.length > 0) {
      throw new DomainError(
        "DEPENDENCY_UNAVAILABLE",
        "Upstream B17 safety risk circuit is open; multi-person scene generation and distribution are paused",
        { httpStatus: 503, retryable: true, details: { reasonCode: "B17_RISK_CIRCUIT_OPEN" } },
      );
    }

    if (workId) {
      const certEnvs = await this.scanAllInCollection<Record<string, unknown>>(
        sys,
        B17_CERTIFICATES_COLLECTION,
        (d, env) => d.workId === workId || env.id === workId,
      );
      for (const cEnv of certEnvs) {
        const ls = cEnv.data.lifecycleStatus;
        const st = cEnv.data.status;
        const takenDownByLifecycle = typeof ls === "string" && ls !== "certified_active";
        const takenDownByStatus =
          typeof st === "string" && st !== "certified_active" && st !== "active";
        if (takenDownByLifecycle || takenDownByStatus) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Upstream B17 work provenance certificate for '${workId}' is not active (${String(ls ?? st)})`,
            { httpStatus: 422, details: { reasonCode: "B17_CERTIFICATE_REVOKED_OR_QUARANTINED" } },
          );
        }
      }
    }
  }

  private recordAffiliatedWithAuthorizedSet(
    rec: Record<string, unknown>,
    authorizedActorIds: ReadonlySet<string>,
    authorizedParticipantIds: ReadonlySet<string>,
    env?: RecordEnvelope<JsonObject>,
  ): boolean {
    if (typeof rec.ownerActorId === "string" && authorizedActorIds.has(rec.ownerActorId)) {
      return true;
    }
    if (
      env !== undefined &&
      typeof env.ownerActorId === "string" &&
      authorizedActorIds.has(env.ownerActorId)
    ) {
      return true;
    }
    if (
      typeof rec.createdByGuardianActorId === "string" &&
      authorizedActorIds.has(rec.createdByGuardianActorId)
    ) {
      return true;
    }
    if (
      typeof rec.issuedByGuardianActorId === "string" &&
      authorizedActorIds.has(rec.issuedByGuardianActorId)
    ) {
      return true;
    }
    if (typeof rec.participantId === "string" && authorizedParticipantIds.has(rec.participantId)) {
      return true;
    }
    if (
      Array.isArray(rec.participantIds) &&
      rec.participantIds.length > 0 &&
      rec.participantIds.every(
        (pid) => typeof pid === "string" && authorizedParticipantIds.has(pid),
      )
    ) {
      return true;
    }
    if (
      env !== undefined &&
      Array.isArray(env.participantIds) &&
      env.participantIds.length > 0 &&
      env.participantIds.every(
        (pid) => typeof pid === "string" && authorizedParticipantIds.has(pid),
      )
    ) {
      return true;
    }
    return false;
  }

  private collectAuthorizedSceneActors(
    sceneOwnerActorId: string,
    graph: B19FamilyGraphRecord,
    sceneParticipantIds: ReadonlySet<string>,
  ): ReadonlySet<string> {
    const actors = new Set<string>([sceneOwnerActorId, graph.createdByActorId]);
    for (const p of graph.participants) {
      if (p.actorId !== null && p.status === "active" && sceneParticipantIds.has(p.participantId)) {
        actors.add(p.actorId);
      }
    }
    return actors;
  }

  private async verifyWorkAndSourceAssetOwnership(params: {
    readonly sys: ActorContext;
    readonly sceneOwnerActorId: string;
    readonly graph: B19FamilyGraphRecord;
    readonly sceneParticipantIds: readonly string[];
    readonly sourceAssetIds: readonly string[];
    readonly workId: string;
  }): Promise<void> {
    const pidSet = new Set(params.sceneParticipantIds);
    const actorSet = this.collectAuthorizedSceneActors(
      params.sceneOwnerActorId,
      params.graph,
      pidSet,
    );

    const existingScenesWithWork = await this.scanAllInCollection<B20MultiPersonSceneRecord>(
      params.sys,
      B20_SCENES_COLLECTION,
      (s) => s.workId === params.workId,
    );
    if (existingScenesWithWork.length > 0) {
      const other = existingScenesWithWork[0]!.data as unknown as B20MultiPersonSceneRecord;
      if (!actorSet.has(other.ownerActorId)) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `workId '${params.workId}' belongs to another user's B20 scene`,
          { details: { reasonCode: "CROSS_USER_WORK_ID_HIJACK_FORBIDDEN" } },
        );
      }
      throw new DomainError(
        "VERSION_CONFLICT",
        `workId '${params.workId}' is already bound to B20 scene '${other.sceneId}'`,
      );
    }

    for (const [col, matcher] of [
      [
        B17_CERTIFICATES_COLLECTION,
        (d: Record<string, unknown>, env: RecordEnvelope<JsonObject>) =>
          d.workId === params.workId || env.id === params.workId,
      ],
      [
        B10_EXPORTS_COLLECTION,
        (d: Record<string, unknown>) => d.workId === params.workId,
      ],
      [
        B10_SHARES_COLLECTION,
        (d: Record<string, unknown>) => d.workId === params.workId,
      ],
      [
        B21_PROJECTS_COLLECTION,
        (d: Record<string, unknown>) =>
          Array.isArray(d.generatedWorks) &&
          d.generatedWorks.some(
            (w) =>
              w !== null &&
              typeof w === "object" &&
              (w as Record<string, unknown>).workId === params.workId,
          ),
      ],
      [
        B21_SHARES_COLLECTION,
        (d: Record<string, unknown>) =>
          Array.isArray(d.workIds) && d.workIds.includes(params.workId),
      ],
    ] as const) {
      const matches = await this.scanAllInCollection<Record<string, unknown>>(
        params.sys,
        col,
        matcher,
      );
      for (const mEnv of matches) {
        if (!this.recordAffiliatedWithAuthorizedSet(mEnv.data, actorSet, pidSet, mEnv)) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `workId '${params.workId}' is already owned by an unrelated principal in '${col}'`,
            { details: { reasonCode: "CROSS_USER_WORK_ID_HIJACK_FORBIDDEN" } },
          );
        }
      }
    }

    if (params.sourceAssetIds.length > 0) {
      const assetSet = new Set(params.sourceAssetIds);
      const intakes = await this.scanAllInCollection<Record<string, unknown>>(
        params.sys,
        MEDIA_INTAKE_RESULTS_COLLECTION,
        (d, env) =>
          (typeof d.assetId === "string" && assetSet.has(d.assetId)) || assetSet.has(env.id),
      );
      for (const iEnv of intakes) {
        const intakeOwner =
          typeof iEnv.data.ownerActorId === "string"
            ? iEnv.data.ownerActorId
            : typeof iEnv.ownerActorId === "string"
              ? iEnv.ownerActorId
              : null;
        if (intakeOwner !== null && !actorSet.has(intakeOwner)) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "One or more sourceAssetIds belong to an unrelated principal",
            { details: { reasonCode: "CROSS_USER_SOURCE_ASSET_FORBIDDEN" } },
          );
        }
      }
    }
  }

  private async probeAnyLiveB04GuardianAuthority(
    sys: ActorContext,
    participantId: string,
    guardianActorId: string,
    familyGraphId: string,
  ): Promise<boolean> {
    for (const resource of [
      `family-scene:${participantId}`,
      `privacy.subject:${participantId}`,
      `child-safety:${participantId}`,
      `family-graph:${familyGraphId}`,
      `participant:${participantId}`,
    ]) {
      const ok = await this.probeLiveB04GuardianAuthorityForScope(sys, participantId, guardianActorId, {
        resource,
        actions: ["process"],
      });
      if (ok) return true;
    }
    return false;
  }

  private async loadGraphOrThrow(
    sys: ActorContext,
    familyGraphId: string,
  ): Promise<B19FamilyGraphRecord> {
    const gEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B19_GRAPHS_COLLECTION,
      familyGraphId,
    );
    if (gEnv === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Upstream B19 family graph '${familyGraphId}' not found`,
      );
    }
    return gEnv.data as unknown as B19FamilyGraphRecord;
  }

  private async verifyActorCanAccessScene(
    sys: ActorContext,
    actor: ActorContext,
    scene: B20MultiPersonSceneRecord,
    graph: B19FamilyGraphRecord,
    accessMode: "read" | "mutate" = "read",
  ): Promise<void> {
    const now = this.clock();
    if (
      accessMode === "read" &&
      actor.roles.some((r) => B20_PRIVILEGED_AUDIT_READ_ROLES.has(r)) &&
      isValidStepUpSession(actor, now)
    ) {
      return;
    }
    if (scene.ownerActorId === actor.actorId || graph.createdByActorId === actor.actorId) {
      return;
    }
    const scenePidSet = new Set(scene.participantIds);
    for (const p of graph.participants) {
      if (p.actorId === actor.actorId && p.status === "active" && scenePidSet.has(p.participantId)) {
        return;
      }
    }
    for (const slot of scene.participantSlots) {
      if (!slot.isMinor) {
        const ownsSelf = await this.probeLiveB04AdultSelfOwnership(
          sys,
          slot.participantId,
          actor.actorId,
        );
        if (ownsSelf) return;
      } else {
        const hasGuard = await this.probeAnyLiveB04GuardianAuthority(
          sys,
          slot.participantId,
          actor.actorId,
          scene.familyGraphId,
        );
        if (hasGuard) return;
      }
    }
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Caller is not authorized to access this B20 multi-person family scene",
    );
  }

  private async loadAndVerifyLiveSceneContext(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly familyGraphId: string;
    readonly b19ProjectId: string | null;
    readonly slots: readonly B20ParticipantSlotRecord[];
    readonly declaredRelationshipsRaw?: unknown;
    readonly requiredB19Stage: "generation" | "public_sharing" | "marketing" | "print_fulfillment";
    readonly requiredB04Purposes: readonly string[];
    readonly nowIso: string;
  }): Promise<{
    readonly graph: B19FamilyGraphRecord;
    readonly enrichedSlots: readonly B20ParticipantSlotRecord[];
    readonly validatedRelationships: readonly B20DeclaredPairRelationship[] | null;
  }> {
    const gEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      params.sys,
      B19_GRAPHS_COLLECTION,
      params.familyGraphId,
    );
    if (gEnv === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Upstream B19 family graph '${params.familyGraphId}' not found`,
      );
    }
    const graph = gEnv.data as unknown as B19FamilyGraphRecord;

    if (graph.status === "high_risk_frozen") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Upstream B19 family graph '${graph.graphId}' is under high_risk_frozen hold`,
        { httpStatus: 422, details: { reasonCode: "UPSTREAM_B19_GRAPH_FROZEN" } },
      );
    }

    const slotPidSet = new Set(params.slots.map((s) => s.participantId));
    const activeFreezes = await this.scanAllInCollection<B19FreezeRecord>(
      params.sys,
      B19_FREEZES_COLLECTION,
      (f) => f.graphId === graph.graphId && f.status === "active_frozen",
    );
    for (const fEnv of activeFreezes) {
      const f = fEnv.data as unknown as B19FreezeRecord;
      const hitsParticipant =
        f.affectedParticipantIds.length === 0 ||
        f.affectedParticipantIds.some((pid) => slotPidSet.has(pid));
      const hitsProject =
        params.b19ProjectId !== null && f.affectedProjectIds.includes(params.b19ProjectId);
      if (hitsParticipant || hitsProject) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Active B19 dispute/lifecycle freeze '${f.freezeId}' blocks multi-person scene stage '${params.requiredB19Stage}'`,
          {
            httpStatus: 422,
            details: { reasonCode: "UPSTREAM_B19_FREEZE_ACTIVE", freezeId: f.freezeId },
          },
        );
      }
    }

    // Load B21 minor safeguard projects for any participant in the scene
    const b21ProjectEnvs = await this.scanAllInCollection<B21MinorSafeguardProjectRecord>(
      params.sys,
      B21_PROJECTS_COLLECTION,
      (p) => slotPidSet.has(p.participantId),
    );
    const b21ByParticipant = new Map<string, B21MinorSafeguardProjectRecord[]>();
    for (const env of b21ProjectEnvs) {
      const rec = env.data as unknown as B21MinorSafeguardProjectRecord;
      const list = b21ByParticipant.get(rec.participantId) ?? [];
      list.push(rec);
      b21ByParticipant.set(rec.participantId, list);
    }

    const graphNodeByPid = new Map(graph.participants.map((p) => [p.participantId, p]));
    const enrichedSlots: B20ParticipantSlotRecord[] = [];

    for (const slot of params.slots) {
      const gNode = graphNodeByPid.get(slot.participantId);
      if (!gNode) {
        throw new DomainError(
          "CONSENT_REQUIRED",
          `Participant '${slot.participantId}' is not registered in B19 family graph '${graph.graphId}'`,
          { httpStatus: 403, details: { reasonCode: "PARTICIPANT_NOT_IN_B19_GRAPH" } },
        );
      }
      if (gNode.status !== "active") {
        throw new DomainError(
          "CONSENT_REQUIRED",
          `Participant '${slot.participantId}' has B19 graph status '${gNode.status}' (must be active)`,
          {
            httpStatus: 403,
            details: {
              reasonCode: "B19_PARTICIPANT_NOT_ACTIVE",
              participantId: slot.participantId,
              b19Status: gNode.status,
            },
          },
        );
      }

      const b04Probe = await this.probeLiveB04ParticipantState(
        params.sys,
        slot.participantId,
        params.nowIso,
      );
      if (!b04Probe.participantKnown || !b04Probe.participantActive || b04Probe.participantRevokedOrExpired) {
        throw new DomainError(
          "CONSENT_REQUIRED",
          `B04 participant registry entry for '${slot.participantId}' is missing, inactive, or expired`,
          { httpStatus: 403, details: { participantId: slot.participantId } },
        );
      }

      const b21List = b21ByParticipant.get(slot.participantId) ?? [];
      for (const b21Proj of b21List) {
        if (b21Proj.status === "frozen_escalation" || b21Proj.status === "purged_by_guardian") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B21 minor safeguard project '${b21Proj.projectId}' for '${slot.participantId}' is '${b21Proj.status}'`,
            {
              httpStatus: 422,
              details: {
                reasonCode: "UPSTREAM_B21_MINOR_PROJECT_FROZEN_OR_PURGED",
                participantId: slot.participantId,
              },
            },
          );
        }
      }

      const b21IndicatesMinor = b21List.some(
        (p) => p.resolvedSubjectAgeBand !== "adult_18_plus",
      );
      const authoritativeIsMinor =
        slot.isMinor ||
        gNode.ageStatus === "minor" ||
        b04Probe.minorStatus === "minor" ||
        b21IndicatesMinor;

      if (
        (gNode.ageStatus === "minor" || b04Probe.minorStatus === "minor" || b21IndicatesMinor) &&
        (!slot.isMinor || slot.sourceAgeYears >= 18)
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `Participant '${slot.participantId}' is registered as a minor in B04/B19/B21; spoofing adult isMinor=false or sourceAgeYears>=18 is forbidden`,
          { details: { reasonCode: "MINOR_STATUS_SPOOF_FORBIDDEN", participantId: slot.participantId } },
        );
      }

      enrichedSlots.push(
        Object.freeze({
          ...slot,
          isMinor: authoritativeIsMinor,
        }),
      );
    }

    // Verify per-participant B04 active consents & minor child_safeguarding consents
    for (const slot of enrichedSlots) {
      await this.verifyParticipantActiveB04Consent({
        sys: params.sys,
        participantId: slot.participantId,
        isMinor: slot.isMinor,
        familyGraphId: graph.graphId,
        acceptedPurposes: params.requiredB04Purposes,
        nowIso: params.nowIso,
      });
      if (slot.isMinor) {
        await this.verifyParticipantActiveB04Consent({
          sys: params.sys,
          participantId: slot.participantId,
          isMinor: true,
          familyGraphId: graph.graphId,
          acceptedPurposes: ["child_safeguarding"],
          nowIso: params.nowIso,
        });
      }
    }

    // Check active B04 rights requests across all participants BEFORE proceeding
    await this.assertNoBlockingB04RightsRequestsForParticipants(
      params.sys,
      enrichedSlots.map((s) => ({ participantId: s.participantId, isMinor: s.isMinor })),
      ["family_scene", "age_transformation", ...params.requiredB04Purposes],
    );

    // If b19ProjectId is linked, enforce full B19 stage authorization matrix!
    if (params.b19ProjectId !== null) {
      const pEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B19_PROJECTS_COLLECTION,
        params.b19ProjectId,
      );
      if (pEnv === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Upstream B19 family project '${params.b19ProjectId}' not found`,
        );
      }
      const b19Proj = pEnv.data as unknown as B19FamilyProjectRecord;
      if (b19Proj.graphId !== graph.graphId) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `B19 project '${params.b19ProjectId}' does not belong to family graph '${graph.graphId}'`,
        );
      }
      for (const s of enrichedSlots) {
        if (!b19Proj.participantIds.includes(s.participantId)) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            `Participant '${s.participantId}' is not enrolled in B19 project '${params.b19ProjectId}'`,
            { httpStatus: 403 },
          );
        }
      }
      const b19Actor: ActorContext = {
        ...params.actor,
        purpose: ALLOWED_B19_PURPOSES.has(params.actor.purpose)
          ? params.actor.purpose
          : "family_scene",
      };
      const matrix = await this.b19Service.evaluateProjectStageMatrix(
        b19Actor,
        params.b19ProjectId,
        params.requiredB19Stage,
      );
      if (!matrix.allowed) {
        throw new DomainError(
          "CONSENT_REQUIRED",
          `B19 per-participant stage matrix rejected '${params.requiredB19Stage}': ${matrix.blockingReasonCodes.join(", ")}`,
          {
            httpStatus: 403,
            details: {
              reasonCode: "B19_STAGE_MATRIX_BLOCKED",
              stage: params.requiredB19Stage,
              blockingReasonCodes: [...matrix.blockingReasonCodes],
            },
          },
        );
      }
    }

    return Object.freeze({
      graph,
      enrichedSlots: Object.freeze(enrichedSlots),
      validatedRelationships: null,
    });
  }

  private assertDeclaredPairsBackedByActiveB19Edges(
    slots: readonly B20ParticipantSlotRecord[],
    declaredPairs: readonly B20DeclaredPairRelationship[],
    graph: B19FamilyGraphRecord,
  ): void {
    // 1. Every participant in the scene must be connected in declaredRelationships (connected component)
    const adj = new Map<string, Set<string>>();
    for (const s of slots) adj.set(s.participantId, new Set());
    for (const rel of declaredPairs) {
      adj.get(rel.participantAId)?.add(rel.participantBId);
      adj.get(rel.participantBId)?.add(rel.participantAId);
    }
    const startPid = slots[0]!.participantId;
    const visited = new Set<string>([startPid]);
    const queue = [startPid];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      for (const nxt of adj.get(cur) ?? []) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    if (visited.size !== slots.length) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "All participantSlots in a B20 multi-person scene must be connected by explicit declaredRelationships",
        { details: { reasonCode: "DISCONNECTED_PARTICIPANT_SLOT_IN_SCENE" } },
      );
    }

    // 2. Every declared pair must be backed by an active_confirmed B19 edge with matching relationship meaning
    const activeEdgeCategoriesByPair = new Map<string, Set<B20PairwiseRelationship>>();
    for (const edge of graph.edges) {
      if (edge.status !== "active_confirmed") continue;
      const key = canonicalPairKey(edge.fromParticipantId, edge.toParticipantId);
      const set = activeEdgeCategoriesByPair.get(key) ?? new Set<B20PairwiseRelationship>();
      set.add(mapB19EdgeToCanonicalCategory(edge.relationshipType));
      activeEdgeCategoriesByPair.set(key, set);
    }

    for (const rel of declaredPairs) {
      const key = canonicalPairKey(rel.participantAId, rel.participantBId);
      const activeCats = activeEdgeCategoriesByPair.get(key);
      if (!activeCats || activeCats.size === 0) {
        throw new DomainError(
          "CONSENT_REQUIRED",
          `B20-R01 & Constraint 1: Pair '${rel.participantAId}' <-> '${rel.participantBId}' lacks an active_confirmed relationship edge in B19 family graph '${graph.graphId}'`,
          {
            httpStatus: 403,
            details: {
              reasonCode: "B19_ACTIVE_CONFIRMED_RELATIONSHIP_REQUIRED",
              participantAId: rel.participantAId,
              participantBId: rel.participantBId,
            },
          },
        );
      }
      if (!activeCats.has(rel.relationship)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B20 Constraint 1: Scene relationship '${rel.relationship}' alters user-declared B19 relationship meaning`,
          {
            httpStatus: 422,
            details: { reasonCode: "DECLARED_RELATIONSHIP_MEANING_ALTERED_FORBIDDEN" },
          },
        );
      }
    }
  }

  private async getRootAndLineageScenes(
    sys: ActorContext,
    rootSceneId: string,
  ): Promise<readonly RecordEnvelope<JsonObject>[]> {
    return this.scanAllInCollection<B20MultiPersonSceneRecord>(
      sys,
      B20_SCENES_COLLECTION,
      (s) => s.rootSceneId === rootSceneId,
    );
  }

  private async collectLineageWithdrawnSet(
    sys: ActorContext,
    rootSceneId: string,
  ): Promise<ReadonlySet<string>> {
    const lineage = await this.getRootAndLineageScenes(sys, rootSceneId);
    const withdrawn = new Set<string>();
    for (const env of lineage) {
      const rec = env.data as unknown as B20MultiPersonSceneRecord;
      for (const pid of rec.withdrawnParticipantIds) withdrawn.add(pid);
    }
    const wEnvs = await this.scanAllInCollection<B20WithdrawalCascadeReceipt>(
      sys,
      B20_WITHDRAWALS_COLLECTION,
      (w) => w.rootSceneId === rootSceneId,
    );
    for (const wEnv of wEnvs) {
      const w = wEnv.data as unknown as B20WithdrawalCascadeReceipt;
      withdrawn.add(w.withdrawnParticipantId);
    }
    return withdrawn;
  }

  // =========================================================================
  // 1. Channel Template Registration (B20-R05)
  // =========================================================================

  async registerChannelTemplate(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20ChannelTemplateRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (!actor.roles.some((r) => B20_TEMPLATE_MANAGER_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only studio_operator, partner_admin, or step-up platform_admin can register B20 channel templates",
      );
    }
    if (actor.roles.includes("platform_admin")) {
      assertValidAdminStepUp(actor, this.clock(), "registerChannelTemplate");
    }

    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      [
        "templateId",
        "channelId",
        "partnerId",
        "title",
        "allowedArchetypes",
        "compositionPresetId",
        "lockComposition",
        "brandWatermarkId",
        "lockBrandWatermark",
        "minParticipants",
        "maxParticipants",
        "defaultPublicShowcaseAllowed",
        "policyVersion",
      ],
      "registerChannelTemplate",
    );

    if (obj.defaultPublicShowcaseAllowed === true) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "B20-R05: Channel templates must never enable defaultPublicShowcaseAllowed=true; showcase requires separate per-person authorization",
        { details: { reasonCode: "CHANNEL_TEMPLATE_DEFAULT_SHOWCASE_FORBIDDEN" } },
      );
    }

    const templateId =
      obj.templateId === undefined
        ? `b20tpl_${randomUUID().replace(/-/g, "").slice(0, 20)}`
        : requireB20Identifier(obj.templateId, "templateId", 96);
    const channelId = requireB20Identifier(obj.channelId, "channelId", 96);
    const partnerId =
      obj.partnerId === undefined || obj.partnerId === null
        ? null
        : requireB20Identifier(obj.partnerId, "partnerId", 96);
    const title = requireB20SafeText(obj.title, "title", 140);
    const policyVersion = parseB20PolicyVersion(obj.policyVersion);

    if (!Array.isArray(obj.allowedArchetypes) || obj.allowedArchetypes.length === 0) {
      throw new DomainError("VALIDATION_FAILED", "allowedArchetypes must be a non-empty array");
    }
    const allowedArchetypes = Array.from(
      new Set(obj.allowedArchetypes.map((a) => parseB20SceneArchetype(a))),
    );
    const compositionPresetId = requireB20Identifier(
      obj.compositionPresetId,
      "compositionPresetId",
      96,
    );
    const lockComposition = obj.lockComposition !== false;
    const brandWatermarkId = requireB20Identifier(obj.brandWatermarkId, "brandWatermarkId", 96);
    const lockBrandWatermark = obj.lockBrandWatermark !== false;
    const minParticipants = obj.minParticipants === undefined ? 2 : Number(obj.minParticipants);
    const maxParticipants = obj.maxParticipants === undefined ? 8 : Number(obj.maxParticipants);
    if (
      !Number.isInteger(minParticipants) ||
      !Number.isInteger(maxParticipants) ||
      minParticipants < 2 ||
      maxParticipants > 12 ||
      minParticipants > maxParticipants
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "Channel template participant bounds must satisfy 2 <= minParticipants <= maxParticipants <= 12",
      );
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20ChannelTemplateRecord>({
      sys,
      actor,
      actionName: "b20.register_channel_template",
      idempotencyKeyRaw,
      fingerprintPayload: {
        templateId: obj.templateId ?? null,
        channelId,
        partnerId,
        title,
        allowedArchetypes,
        compositionPresetId,
        lockComposition,
        brandWatermarkId,
        lockBrandWatermark,
        minParticipants,
        maxParticipants,
        policyVersion,
      },
      onReplay: async (stored) => {
        const tEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_TEMPLATES_COLLECTION,
          String(stored.refId),
        );
        if (tEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored B20 channel template not found");
        }
        return tEnv.data as unknown as B20ChannelTemplateRecord;
      },
      onExecute: async (_actionId, nowIso) => {
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_TEMPLATES_COLLECTION,
          templateId,
        );
        if (existing !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `B20 channel template '${templateId}' already exists`,
          );
        }

        const record: B20ChannelTemplateRecord = Object.freeze({
          templateId,
          tenantId: actor.tenantId,
          channelId,
          partnerId,
          title,
          allowedArchetypes: Object.freeze(allowedArchetypes),
          compositionPresetId,
          lockComposition,
          brandWatermarkId,
          lockBrandWatermark,
          minParticipants,
          maxParticipants,
          defaultPublicShowcaseAllowed: false,
          createdByActorId: actor.actorId,
          policyVersion,
          status: "active",
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B20_TEMPLATES_COLLECTION,
          id: templateId,
          processingPurpose: "family_scene",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b20-tpl-create:${templateId}:${_actionId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "family-scenes.b20.template_registered",
          resourceType: B20_TEMPLATES_COLLECTION,
          resourceId: templateId,
          details: {
            actorId: actor.actorId,
            channelId,
            lockComposition,
            lockBrandWatermark,
          },
        });

        return {
          result: record,
          resultKind: "template_ref",
          refId: templateId,
        };
      },
    });
  }

  // =========================================================================
  // 2. Create Multi-Person Family Scene (B20-R01, B20-R02, B20-R05, Constraints 1-2)
  // =========================================================================

  async createMultiPersonScene(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20MultiPersonSceneRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (!actor.roles.some((r) => B20_CREATOR_SUBJECT_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller role is not permitted to create consumer/studio B20 multi-person family scenes",
      );
    }

    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      [
        "sceneId",
        "familyGraphId",
        "b19ProjectId",
        "channelTemplateId",
        "compositionPresetId",
        "brandWatermarkId",
        "autoPublishShowcase",
        "archetype",
        "title",
        "narrativeNote",
        "participantSlots",
        "declaredRelationships",
        "sourceAssetIds",
        "workId",
        "policyVersion",
      ],
      "createMultiPersonScene",
    );

    const familyGraphId = requireB20Identifier(obj.familyGraphId, "familyGraphId", 128);
    const b19ProjectId =
      obj.b19ProjectId === undefined || obj.b19ProjectId === null
        ? null
        : requireB20Identifier(obj.b19ProjectId, "b19ProjectId", 128);
    const channelTemplateId =
      obj.channelTemplateId === undefined || obj.channelTemplateId === null
        ? null
        : requireB20Identifier(obj.channelTemplateId, "channelTemplateId", 96);
    const requestedCompositionPresetId =
      obj.compositionPresetId === undefined || obj.compositionPresetId === null
        ? null
        : requireB20Identifier(obj.compositionPresetId, "compositionPresetId", 96);
    const requestedBrandWatermarkId =
      obj.brandWatermarkId === undefined || obj.brandWatermarkId === null
        ? null
        : requireB20Identifier(obj.brandWatermarkId, "brandWatermarkId", 96);
    const requestedAutoPublicShowcase = obj.autoPublishShowcase === true;
    const archetype = parseB20SceneArchetype(obj.archetype);
    const title = requireB20SafeText(obj.title, "title", 140);
    const narrativeNote =
      obj.narrativeNote === undefined
        ? "家庭共同纪念艺术场景"
        : requireB20SafeText(obj.narrativeNote, "narrativeNote", 400);
    const policyVersion = parseB20PolicyVersion(obj.policyVersion);

    const normalizedSlots = validateAndNormalizeB20ParticipantSlots(
      obj.participantSlots,
      archetype,
    );

    const sourceAssetIds: string[] = [];
    if (obj.sourceAssetIds !== undefined) {
      if (!Array.isArray(obj.sourceAssetIds) || obj.sourceAssetIds.length > 24) {
        throw new DomainError("VALIDATION_FAILED", "sourceAssetIds must be an array of 0..24 IDs");
      }
      for (const a of obj.sourceAssetIds) {
        sourceAssetIds.push(requireB20Identifier(a, "sourceAssetIds[]", 128));
      }
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20MultiPersonSceneRecord>({
      sys,
      actor,
      actionName: "b20.create_multi_person_scene",
      idempotencyKeyRaw,
      fingerprintPayload: {
        sceneId: obj.sceneId ?? null,
        familyGraphId,
        b19ProjectId,
        channelTemplateId,
        requestedCompositionPresetId,
        requestedBrandWatermarkId,
        requestedAutoPublicShowcase,
        archetype,
        title,
        narrativeNote,
        participantSlots: normalizedSlots,
        declaredRelationships: obj.declaredRelationships,
        sourceAssetIds,
        workId: obj.workId ?? null,
        policyVersion,
      },
      onReplay: async (stored, nowIso) => {
        const sEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SCENES_COLLECTION,
          String(stored.refId),
        );
        if (sEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored B20 scene not found");
        }
        const scene = sEnv.data as unknown as B20MultiPersonSceneRecord;
        const graphPre = await this.loadGraphOrThrow(sys, scene.familyGraphId);
        await this.verifyActorCanAccessScene(sys, actor, scene, graphPre, "mutate");
        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (withdrawn.size > 0 || scene.status === "member_withdrawn_halted") {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            "Scene has been halted due to participant withdrawal",
            { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN" } },
          );
        }
        await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId: scene.familyGraphId,
          b19ProjectId: scene.b19ProjectId,
          slots: scene.participantSlots,
          requiredB19Stage: "generation",
          requiredB04Purposes: ["family_scene", "age_transformation"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
        return scene;
      },
      onExecute: async (actionId, nowIso) => {
        if (requestedAutoPublicShowcase && channelTemplateId === null) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "B20-R05: Customer photos cannot be auto-published as public showcase samples",
            { details: { reasonCode: "CHANNEL_TEMPLATE_UNAUTHORIZED_SHOWCASE_FORBIDDEN" } },
          );
        }

        let effectiveCompositionPresetId = requestedCompositionPresetId ?? "family_standard_v1";
        let effectiveBrandWatermarkId: string | null = requestedBrandWatermarkId;
        let loadedTpl: B20ChannelTemplateRecord | null = null;

        if (channelTemplateId !== null) {
          const tplEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B20_TEMPLATES_COLLECTION,
            channelTemplateId,
          );
          if (tplEnv === undefined) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `B20 channel template '${channelTemplateId}' not found`,
            );
          }
          const tpl = tplEnv.data as unknown as B20ChannelTemplateRecord;
          if (tpl.status !== "active") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `B20 channel template '${channelTemplateId}' is retired`,
              { httpStatus: 422 },
            );
          }
          const resolvedTpl = validateB20ChannelTemplateCompliance({
            template: tpl,
            archetype,
            participantCount: normalizedSlots.length,
            requestedCompositionPresetId,
            requestedBrandWatermarkId,
            requestedAutoPublicShowcase,
          });
          effectiveCompositionPresetId = resolvedTpl.effectiveCompositionPresetId;
          effectiveBrandWatermarkId = resolvedTpl.effectiveBrandWatermarkId;
          loadedTpl = tpl;
        }

        // Pre-authorize caller against B19 family graph or owned studio template BEFORE running participant DSR/freeze checks
        const graphPre = await this.loadGraphOrThrow(sys, familyGraphId);
        const slotPidSetPre = new Set(normalizedSlots.map((s) => s.participantId));
        const callerIsGraphMember =
          graphPre.createdByActorId === actor.actorId ||
          graphPre.participants.some(
            (p) =>
              p.actorId === actor.actorId &&
              p.status === "active" &&
              slotPidSetPre.has(p.participantId),
          );
        const callerIsStudioWithOwnTemplate =
          loadedTpl !== null &&
          loadedTpl.createdByActorId === actor.actorId &&
          (actor.roles.includes("studio_operator") ||
            actor.roles.includes("partner_employee") ||
            actor.roles.includes("partner_admin"));
        if (!callerIsGraphMember && !callerIsStudioWithOwnTemplate) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Caller must be an active scene member/creator of the B19 family graph (or the studio operator owning the registered channel template)",
          );
        }

        const liveCtx = await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId,
          b19ProjectId,
          slots: normalizedSlots,
          requiredB19Stage: "generation",
          requiredB04Purposes: ["family_scene", "age_transformation"],
          nowIso,
        });

        const b19EdgeHints: B20AuthoritativeB19EdgeHint[] = liveCtx.graph.edges.map((e) => ({
          fromParticipantId: e.fromParticipantId,
          toParticipantId: e.toParticipantId,
          relationshipType: e.relationshipType,
          status: e.status,
        }));

        const declaredRelationships = validateB20RelationshipAndMinorSafetyBoundaries({
          archetype,
          sceneTitle: title,
          sceneNarrativeNote: narrativeNote,
          slots: liveCtx.enrichedSlots,
          declaredRelationshipsRaw: obj.declaredRelationships,
          authoritativeB19Edges: b19EdgeHints,
        });

        this.assertDeclaredPairsBackedByActiveB19Edges(
          liveCtx.enrichedSlots,
          declaredRelationships,
          liveCtx.graph,
        );

        const sceneId =
          obj.sceneId === undefined
            ? `b20scn_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB20Identifier(obj.sceneId, "sceneId", 96);
        const existingScene = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SCENES_COLLECTION,
          sceneId,
        );
        if (existingScene !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `B20 scene '${sceneId}' already exists`);
        }

        const workId =
          obj.workId === undefined || obj.workId === null
            ? `b20wrk_${b20Sha256(`${actor.tenantId}:${sceneId}:r1`).slice(0, 24)}`
            : requireB20Identifier(obj.workId, "workId", 128);

        const participantIds = liveCtx.enrichedSlots.map((s) => s.participantId);
        await this.verifyWorkAndSourceAssetOwnership({
          sys,
          sceneOwnerActorId: actor.actorId,
          graph: liveCtx.graph,
          sceneParticipantIds: participantIds,
          sourceAssetIds,
          workId,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, sourceAssetIds, workId);

        const illustrativeLabel = buildB20IllustrativeArtisticLabel({
          archetype,
          sceneId,
          revisionNumber: 1,
          slots: liveCtx.enrichedSlots,
        });

        const containsMinor = liveCtx.enrichedSlots.some((s) => s.isMinor);

        const sceneRecord: B20MultiPersonSceneRecord = Object.freeze({
          sceneId,
          rootSceneId: sceneId,
          parentSceneId: null,
          revisionNumber: 1,
          redoneSlotId: null,
          untouchedSlotIds: Object.freeze([]),
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          familyGraphId,
          b19ProjectId,
          channelTemplateId,
          compositionPresetId: effectiveCompositionPresetId,
          brandWatermarkId: effectiveBrandWatermarkId,
          archetype,
          title,
          narrativeNote,
          policyVersion,
          containsMinor,
          participantIds: Object.freeze(participantIds),
          participantSlots: liveCtx.enrichedSlots,
          declaredRelationships,
          sourceAssetIds: Object.freeze(sourceAssetIds),
          workId,
          illustrativeLabel,
          qualityGateStatus: "pending_evaluation",
          latestQualityReportId: null,
          withdrawnParticipantIds: Object.freeze([]),
          status: "active",
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B20_SCENES_COLLECTION,
          id: sceneId,
          processingPurpose: "family_scene",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: sceneRecord as unknown as JsonObject,
          idempotencyKey: `b20-scn-create:${sceneId}:${actionId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "family-scenes.b20.scene_created",
          resourceType: B20_SCENES_COLLECTION,
          resourceId: sceneId,
          details: {
            actorId: actor.actorId,
            familyGraphId,
            archetype,
            participantCount: participantIds.length,
            containsMinor,
          },
        });

        return {
          result: sceneRecord,
          resultKind: "scene_ref",
          refId: sceneId,
        };
      },
    });
  }

  async getMultiPersonScene(
    actor: ActorContext,
    sceneIdRaw: unknown,
  ): Promise<B20MultiPersonSceneRecord> {
    assertAuthenticatedB20Actor(actor, "read");
    const sceneId = requireB20Identifier(sceneIdRaw, "sceneId", 96);
    const sys = systemActor(actor.tenantId, actor.requestId);

    const sEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B20_SCENES_COLLECTION,
      sceneId,
    );
    if (sEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${sceneId}' not found`);
    }
    const scene = sEnv.data as unknown as B20MultiPersonSceneRecord;

    const gEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B19_GRAPHS_COLLECTION,
      scene.familyGraphId,
    );
    if (gEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Upstream B19 graph '${scene.familyGraphId}' not found`);
    }
    const graph = gEnv.data as unknown as B19FamilyGraphRecord;

    await this.verifyActorCanAccessScene(sys, actor, scene, graph, "read");
    return scene;
  }

  // =========================================================================
  // 3. Evaluate 6-Axis Multi-Person Quality Gate (B20-R03, Negative Cases 1-2)
  // =========================================================================

  async evaluateMultiPersonSceneQuality(
    actor: ActorContext,
    sceneIdRaw: unknown,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly report: B20QualityReportRecord;
      readonly scene: B20MultiPersonSceneRecord;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (
      !actor.roles.some((r) => B20_CREATOR_SUBJECT_ROLES.has(r)) &&
      !actor.roles.some((r) => B20_PRODUCTION_OPERATOR_ROLES.has(r))
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller role is not authorized to evaluate B20 multi-person scene quality",
      );
    }
    if (
      actor.roles.includes("platform_admin") &&
      !actor.roles.some((r) => B20_CREATOR_SUBJECT_ROLES.has(r))
    ) {
      assertValidAdminStepUp(actor, this.clock(), "evaluateMultiPersonSceneQuality");
    }
    const sceneId = requireB20Identifier(sceneIdRaw, "sceneId", 96);

    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      [
        "detectedPersonCount",
        "slotMeasurements",
        "handInteractionScore",
        "anatomicalHandFusionDetected",
        "heightProportionScore",
        "relativeHeightOrderConsistent",
        "relationshipPoseScore",
        "poseMatchesDeclaredRelationship",
        "b15ClarityScore",
        "b15ArtifactsScore",
        "b15AestheticScore",
      ],
      "evaluateMultiPersonSceneQuality",
    );

    const detectedPersonCount = Number(obj.detectedPersonCount);
    if (!Number.isInteger(detectedPersonCount) || detectedPersonCount < 0 || detectedPersonCount > 50) {
      throw new DomainError("VALIDATION_FAILED", "detectedPersonCount must be an integer 0..50");
    }
    if (!Array.isArray(obj.slotMeasurements)) {
      throw new DomainError("VALIDATION_FAILED", "slotMeasurements must be an array");
    }

    const slotMeasurements: B20SlotQualityMeasurementInput[] = obj.slotMeasurements.map(
      (rawM, idx) => {
        const mObj = assertB20ClosedObjectKeys(
          rawM,
          [
            "slotId",
            "detectedParticipantAnchorId",
            "selfAnchorSimilarity",
            "crossAnchorSimilarities",
            "faceBlendRatio",
            "targetAgeYears",
            "estimatedAgeYears",
            "faceOcclusionRatio",
            "bodyOcclusionRatio",
          ],
          `slotMeasurements[${idx}]`,
        );
        const slotId = requireB20Identifier(mObj.slotId, `slotMeasurements[${idx}].slotId`, 64);
        const detectedParticipantAnchorId =
          mObj.detectedParticipantAnchorId === undefined || mObj.detectedParticipantAnchorId === null
            ? undefined
            : requireB20Identifier(
                mObj.detectedParticipantAnchorId,
                `slotMeasurements[${idx}].detectedParticipantAnchorId`,
                128,
              );
        const selfAnchorSimilarity = Number(mObj.selfAnchorSimilarity);
        const faceBlendRatio = Number(mObj.faceBlendRatio);
        const targetAgeYears = Number(mObj.targetAgeYears);
        const estimatedAgeYears = Number(mObj.estimatedAgeYears);
        const faceOcclusionRatio = Number(mObj.faceOcclusionRatio);
        const bodyOcclusionRatio = Number(mObj.bodyOcclusionRatio);

        for (const [n, val] of [
          ["selfAnchorSimilarity", selfAnchorSimilarity],
          ["faceBlendRatio", faceBlendRatio],
          ["faceOcclusionRatio", faceOcclusionRatio],
          ["bodyOcclusionRatio", bodyOcclusionRatio],
        ] as const) {
          if (!Number.isFinite(val) || val < 0 || val > 1) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `slotMeasurements[${idx}].${n} must be a number in [0, 1]`,
            );
          }
        }
        if (
          !Number.isFinite(targetAgeYears) ||
          !Number.isFinite(estimatedAgeYears) ||
          targetAgeYears < 0 ||
          targetAgeYears > 110 ||
          estimatedAgeYears < 0 ||
          estimatedAgeYears > 110
        ) {
          throw new DomainError("VALIDATION_FAILED", `slotMeasurements[${idx}] ages must be in [0, 110]`);
        }

        const crossRaw = mObj.crossAnchorSimilarities;
        if (crossRaw === null || typeof crossRaw !== "object" || Array.isArray(crossRaw)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `slotMeasurements[${idx}].crossAnchorSimilarities must be an object`,
          );
        }
        const crossAnchorSimilarities: Record<string, number> = {};
        for (const [k, v] of Object.entries(crossRaw as Record<string, unknown>)) {
          const num = Number(v);
          if (!Number.isFinite(num) || num < 0 || num > 1) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `slotMeasurements[${idx}].crossAnchorSimilarities['${k}'] must be in [0, 1]`,
            );
          }
          crossAnchorSimilarities[k] = num;
        }

        return Object.freeze({
          slotId,
          detectedParticipantAnchorId,
          selfAnchorSimilarity,
          crossAnchorSimilarities: Object.freeze(crossAnchorSimilarities),
          faceBlendRatio,
          targetAgeYears,
          estimatedAgeYears,
          faceOcclusionRatio,
          bodyOcclusionRatio,
        });
      },
    );

    const parseUnitScore = (raw: unknown, label: string): number => {
      const n = Number(raw);
      if (!Number.isFinite(n) || n < 0 || n > 1) {
        throw new DomainError("VALIDATION_FAILED", `${label} must be a number in [0, 1]`);
      }
      return n;
    };

    const requireStrictBoolean = (raw: unknown, label: string): boolean => {
      if (typeof raw !== "boolean") {
        throw new DomainError("VALIDATION_FAILED", `${label} must be an explicit boolean`);
      }
      return raw;
    };

    const handInteractionScore = parseUnitScore(obj.handInteractionScore, "handInteractionScore");
    const anatomicalHandFusionDetected = requireStrictBoolean(
      obj.anatomicalHandFusionDetected,
      "anatomicalHandFusionDetected",
    );
    const heightProportionScore = parseUnitScore(obj.heightProportionScore, "heightProportionScore");
    const relativeHeightOrderConsistent = requireStrictBoolean(
      obj.relativeHeightOrderConsistent,
      "relativeHeightOrderConsistent",
    );
    const relationshipPoseScore = parseUnitScore(obj.relationshipPoseScore, "relationshipPoseScore");
    const poseMatchesDeclaredRelationship = requireStrictBoolean(
      obj.poseMatchesDeclaredRelationship,
      "poseMatchesDeclaredRelationship",
    );
    const b15ClarityScore = parseUnitScore(obj.b15ClarityScore, "b15ClarityScore");
    const b15ArtifactsScore = parseUnitScore(obj.b15ArtifactsScore, "b15ArtifactsScore");
    const b15AestheticScore = parseUnitScore(obj.b15AestheticScore, "b15AestheticScore");

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b20.evaluate_scene_quality",
      idempotencyKeyRaw,
      fingerprintPayload: {
        sceneId,
        detectedPersonCount,
        slotMeasurements,
        handInteractionScore,
        anatomicalHandFusionDetected,
        heightProportionScore,
        relativeHeightOrderConsistent,
        relationshipPoseScore,
        poseMatchesDeclaredRelationship,
        b15ClarityScore,
        b15ArtifactsScore,
        b15AestheticScore,
      },
      onReplay: async (stored, nowIso) => {
        const sEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        const rEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_QUALITY_REPORTS_COLLECTION,
          String(stored.refId),
        );
        if (sEnv === undefined || rEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored B20 quality report or scene not found");
        }
        const scene = sEnv.data as unknown as B20MultiPersonSceneRecord;
        const graphPre = await this.loadGraphOrThrow(sys, scene.familyGraphId);
        await this.verifyActorCanAccessScene(sys, actor, scene, graphPre, "mutate");
        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (withdrawn.size > 0 || scene.status === "member_withdrawn_halted") {
          throw new DomainError("CONSENT_WITHDRAWN", "Scene halted by member withdrawal");
        }
        await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId: scene.familyGraphId,
          b19ProjectId: scene.b19ProjectId,
          slots: scene.participantSlots,
          requiredB19Stage: "generation",
          requiredB04Purposes: ["family_scene", "age_transformation"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
        return Object.freeze({
          report: rEnv.data as unknown as B20QualityReportRecord,
          scene,
        });
      },
      onExecute: async (actionId, nowIso) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const sEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B20_SCENES_COLLECTION,
            sceneId,
          );
          if (sEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${sceneId}' not found`);
          }
          const scene = sEnv.data as unknown as B20MultiPersonSceneRecord;
          const graphPre = await this.loadGraphOrThrow(sys, scene.familyGraphId);
          await this.verifyActorCanAccessScene(sys, actor, scene, graphPre, "mutate");
          const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
          if (withdrawn.size > 0 || scene.status === "member_withdrawn_halted") {
            throw new DomainError(
              "CONSENT_WITHDRAWN",
              "B20 Constraint 3: Scene has been halted by participant withdrawal",
              { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN" } },
            );
          }

          await this.loadAndVerifyLiveSceneContext({
            sys,
            actor,
            familyGraphId: scene.familyGraphId,
            b19ProjectId: scene.b19ProjectId,
            slots: scene.participantSlots,
            requiredB19Stage: "generation",
            requiredB04Purposes: ["family_scene", "age_transformation"],
            nowIso,
          });
          await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);

          const evaluation = evaluateB20MultiPersonQualityGate({
            expectedSlots: scene.participantSlots,
            archetype: scene.archetype,
            detectedPersonCount,
            slotMeasurements,
            handInteractionScore,
            anatomicalHandFusionDetected,
            heightProportionScore,
            relativeHeightOrderConsistent,
            relationshipPoseScore,
            poseMatchesDeclaredRelationship,
            b15ClarityScore,
            b15ArtifactsScore,
            b15AestheticScore,
          });

          const reportId = `b20qr_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
          const report: B20QualityReportRecord = Object.freeze({
            reportId,
            sceneId: scene.sceneId,
            rootSceneId: scene.rootSceneId,
            revisionNumber: scene.revisionNumber,
            tenantId: actor.tenantId,
            evaluatedByActorId: actor.actorId,
            evaluation,
            createdAt: nowIso,
          });

          const updatedScene: B20MultiPersonSceneRecord = Object.freeze({
            ...scene,
            qualityGateStatus: evaluation.passed ? "passed" : "rejected",
            latestQualityReportId: reportId,
            status: evaluation.passed ? "active" : "quality_rejected",
            updatedAt: nowIso,
          });

          try {
            await this.runtime.createRecord(sys, {
              collection: B20_QUALITY_REPORTS_COLLECTION,
              id: reportId,
              processingPurpose: "family_scene",
              ownerActorId: scene.ownerActorId,
              participantIds: [],
              data: report as unknown as JsonObject,
              idempotencyKey: `b20-qr-create:${reportId}:${actionId}`,
            });
            await this.runtime.updateRecord(sys, {
              collection: B20_SCENES_COLLECTION,
              id: sceneId,
              expectedVersion: sEnv.version,
              data: updatedScene as unknown as JsonObject,
              idempotencyKey: `b20-scn-qr:${sceneId}:v${sEnv.version}`,
            });
            await this.runtime.appendAudit(sys, {
              action: "family-scenes.b20.quality_evaluated",
              resourceType: B20_SCENES_COLLECTION,
              resourceId: sceneId,
              details: {
                actorId: actor.actorId,
                reportId,
                decision: evaluation.decision,
                primaryReasonCode: evaluation.primaryReasonCode,
              },
            });
            return {
              result: Object.freeze({ report, scene: updatedScene }),
              resultKind: "quality_report_ref",
              refId: reportId,
              secondaryRefId: sceneId,
            };
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        throw new DomainError("VERSION_CONFLICT", "Concurrent update evaluating B20 scene quality", {
          retryable: true,
        });
      },
    });
  }

  // =========================================================================
  // 4. Single-Person Local Node Redo (B20-R04)
  // =========================================================================

  async redoSingleParticipantSlot(
    actor: ActorContext,
    parentSceneIdRaw: unknown,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20MultiPersonSceneRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (!actor.roles.some((r) => B20_CREATOR_SUBJECT_ROLES.has(r))) {
      throw new DomainError("AUTH_FORBIDDEN", "Caller role cannot redo B20 scene slots");
    }

    const parentSceneId = requireB20Identifier(parentSceneIdRaw, "parentSceneId", 96);
    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      [
        "newSceneId",
        "targetSlotId",
        "updatedTargetAges",
        "updatedPoseTag",
        "updatedWardrobeOrStylingNote",
        "newSlotOutputSha256",
        "workId",
      ],
      "redoSingleParticipantSlot",
    );

    const targetSlotId = requireB20Identifier(obj.targetSlotId, "targetSlotId", 64);
    const updatedPoseTag =
      obj.updatedPoseTag === undefined ? undefined : (String(obj.updatedPoseTag) as B20PoseTag);
    const updatedWardrobeOrStylingNote =
      obj.updatedWardrobeOrStylingNote === undefined
        ? undefined
        : requireB20SafeText(obj.updatedWardrobeOrStylingNote, "updatedWardrobeOrStylingNote", 240);
    const newSlotOutputSha256 =
      obj.newSlotOutputSha256 === undefined
        ? undefined
        : requireB20Sha256Hex(obj.newSlotOutputSha256, "newSlotOutputSha256");

    let updatedTargetAges: readonly number[] | undefined;
    if (obj.updatedTargetAges !== undefined) {
      if (!Array.isArray(obj.updatedTargetAges) || obj.updatedTargetAges.length === 0) {
        throw new DomainError("VALIDATION_FAILED", "updatedTargetAges must be a non-empty array");
      }
      updatedTargetAges = obj.updatedTargetAges.map((a) => Number(a));
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20MultiPersonSceneRecord>({
      sys,
      actor,
      actionName: "b20.redo_single_participant_slot",
      idempotencyKeyRaw,
      fingerprintPayload: {
        parentSceneId,
        newSceneId: obj.newSceneId ?? null,
        targetSlotId,
        updatedTargetAges: updatedTargetAges ?? null,
        updatedPoseTag: updatedPoseTag ?? null,
        updatedWardrobeOrStylingNote: updatedWardrobeOrStylingNote ?? null,
        newSlotOutputSha256: newSlotOutputSha256 ?? null,
        workId: obj.workId ?? null,
      },
      onReplay: async (stored, nowIso) => {
        const sEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SCENES_COLLECTION,
          String(stored.refId),
        );
        if (sEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored derived B20 scene revision not found");
        }
        const derived = sEnv.data as unknown as B20MultiPersonSceneRecord;
        const graphPre = await this.loadGraphOrThrow(sys, derived.familyGraphId);
        await this.verifyActorCanAccessScene(sys, actor, derived, graphPre, "mutate");
        const withdrawn = await this.collectLineageWithdrawnSet(sys, derived.rootSceneId);
        if (withdrawn.size > 0 || derived.status === "member_withdrawn_halted") {
          throw new DomainError("CONSENT_WITHDRAWN", "Derived scene halted by participant withdrawal");
        }
        await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId: derived.familyGraphId,
          b19ProjectId: derived.b19ProjectId,
          slots: derived.participantSlots,
          requiredB19Stage: "generation",
          requiredB04Purposes: ["family_scene", "age_transformation"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, derived.sourceAssetIds, derived.workId);
        return derived;
      },
      onExecute: async (actionId, nowIso) => {
        const pEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SCENES_COLLECTION,
          parentSceneId,
        );
        if (pEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Parent B20 scene '${parentSceneId}' not found`);
        }
        const parent = pEnv.data as unknown as B20MultiPersonSceneRecord;
        const graphPre = await this.loadGraphOrThrow(sys, parent.familyGraphId);
        await this.verifyActorCanAccessScene(sys, actor, parent, graphPre, "mutate");

        const withdrawnSet = await this.collectLineageWithdrawnSet(sys, parent.rootSceneId);
        if (withdrawnSet.size > 0 || parent.status === "member_withdrawn_halted") {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            "B20-R04 & Constraint 3: Scene lineage has been halted by participant withdrawal; derived local redo is prohibited",
            { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN" } },
          );
        }

        const liveCtx = await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId: parent.familyGraphId,
          b19ProjectId: parent.b19ProjectId,
          slots: parent.participantSlots,
          requiredB19Stage: "generation",
          requiredB04Purposes: ["family_scene", "age_transformation"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, parent.sourceAssetIds, parent.workId);

        const redoResult = buildAndVerifyB20SingleSlotLocalRedo({
          parentSlots: liveCtx.enrichedSlots,
          targetSlotId,
          updatedTargetAges,
          updatedPoseTag,
          updatedWardrobeOrStylingNote,
          newSlotOutputSha256,
          withdrawnParticipantIds: withdrawnSet,
        });

        // Re-validate relationship & child-growth safety boundaries on the updated slot styling/pose!
        const b19EdgeHints: B20AuthoritativeB19EdgeHint[] = liveCtx.graph.edges.map((e) => ({
          fromParticipantId: e.fromParticipantId,
          toParticipantId: e.toParticipantId,
          relationshipType: e.relationshipType,
          status: e.status,
        }));
        validateB20RelationshipAndMinorSafetyBoundaries({
          archetype: parent.archetype,
          sceneTitle: parent.title,
          sceneNarrativeNote: parent.narrativeNote,
          slots: redoResult.nextSlots,
          declaredRelationshipsRaw: parent.declaredRelationships,
          authoritativeB19Edges: b19EdgeHints,
        });

        const newSceneId =
          obj.newSceneId === undefined
            ? `b20scn_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB20Identifier(obj.newSceneId, "newSceneId", 96);
        const existingNewScene = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SCENES_COLLECTION,
          newSceneId,
        );
        if (existingNewScene !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `B20 scene '${newSceneId}' already exists`);
        }

        const nextRevisionNumber = parent.revisionNumber + 1;
        const workId =
          obj.workId === undefined || obj.workId === null
            ? `b20wrk_${b20Sha256(`${actor.tenantId}:${newSceneId}:r${nextRevisionNumber}`).slice(0, 24)}`
            : requireB20Identifier(obj.workId, "workId", 128);

        await this.verifyWorkAndSourceAssetOwnership({
          sys,
          sceneOwnerActorId: parent.ownerActorId,
          graph: liveCtx.graph,
          sceneParticipantIds: parent.participantIds,
          sourceAssetIds: parent.sourceAssetIds,
          workId,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, parent.sourceAssetIds, workId);

        const illustrativeLabel = buildB20IllustrativeArtisticLabel({
          archetype: parent.archetype,
          sceneId: newSceneId,
          revisionNumber: nextRevisionNumber,
          slots: redoResult.nextSlots,
        });

        const untouchedSlotIds = redoResult.nextSlots
          .filter((s) => s.slotId !== targetSlotId)
          .map((s) => s.slotId);

        const derivedScene: B20MultiPersonSceneRecord = Object.freeze({
          ...parent,
          sceneId: newSceneId,
          rootSceneId: parent.rootSceneId,
          parentSceneId: parent.sceneId,
          revisionNumber: nextRevisionNumber,
          redoneSlotId: targetSlotId,
          untouchedSlotIds: Object.freeze(untouchedSlotIds),
          containsMinor: redoResult.nextSlots.some((s) => s.isMinor),
          participantSlots: redoResult.nextSlots,
          workId,
          illustrativeLabel,
          qualityGateStatus: "pending_evaluation",
          latestQualityReportId: null,
          withdrawnParticipantIds: Object.freeze(Array.from(withdrawnSet)),
          status: "active",
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B20_SCENES_COLLECTION,
          id: newSceneId,
          processingPurpose: "family_scene",
          ownerActorId: parent.ownerActorId,
          participantIds: [],
          data: derivedScene as unknown as JsonObject,
          idempotencyKey: `b20-scn-redo:${newSceneId}:${actionId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "family-scenes.b20.slot_redone",
          resourceType: B20_SCENES_COLLECTION,
          resourceId: newSceneId,
          details: {
            actorId: actor.actorId,
            parentSceneId: parent.sceneId,
            rootSceneId: parent.rootSceneId,
            redoneSlotId: targetSlotId,
            revisionNumber: nextRevisionNumber,
          },
        });

        return {
          result: derivedScene,
          resultKind: "scene_ref",
          refId: newSceneId,
          secondaryRefId: parent.sceneId,
        };
      },
    });
  }

  // =========================================================================
  // 5. Scene Sharing & Physical Print Production Orders (Constraint 3, Neg Case 3)
  // =========================================================================

  async createSceneShare(
    actor: ActorContext,
    sceneIdRaw: unknown,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20SceneShareRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (!actor.roles.some((r) => B20_CREATOR_SUBJECT_ROLES.has(r))) {
      throw new DomainError("AUTH_FORBIDDEN", "Caller role cannot create B20 scene shares");
    }
    const sceneId = requireB20Identifier(sceneIdRaw, "sceneId", 96);
    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      ["shareId", "visibility", "ttlSeconds"],
      "createSceneShare",
    );
    const visibilityRaw = obj.visibility ?? "public_link";
    if (visibilityRaw !== "public_link" && visibilityRaw !== "household_restricted") {
      throw new DomainError(
        "VALIDATION_FAILED",
        "visibility must be 'public_link' or 'household_restricted'",
      );
    }
    const visibility = visibilityRaw;
    const ttlSeconds = obj.ttlSeconds === undefined ? 86_400 : Number(obj.ttlSeconds);
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > 30 * 86_400) {
      throw new DomainError("VALIDATION_FAILED", "ttlSeconds must be an integer between 60 and 2592000");
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20SceneShareRecord>({
      sys,
      actor,
      actionName: "b20.create_scene_share",
      idempotencyKeyRaw,
      fingerprintPayload: { sceneId, shareId: obj.shareId ?? null, visibility, ttlSeconds },
      onReplay: async (stored, nowIso) => {
        const shEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SHARES_COLLECTION,
          String(stored.refId),
        );
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (shEnv === undefined || scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored B20 share or scene not found");
        }
        const share = shEnv.data as unknown as B20SceneShareRecord;
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        const graphPre = await this.loadGraphOrThrow(sys, scene.familyGraphId);
        await this.verifyActorCanAccessScene(sys, actor, scene, graphPre, "mutate");
        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (
          withdrawn.size > 0 ||
          share.status !== "active" ||
          scene.status === "member_withdrawn_halted"
        ) {
          throw new DomainError("CONSENT_WITHDRAWN", "Share has been revoked due to member withdrawal");
        }
        if (Date.parse(share.expiresAt) <= Date.parse(nowIso)) {
          throw new DomainError("CONSENT_WITHDRAWN", "B20 scene share has expired", {
            details: { reasonCode: "SHARE_EXPIRED" },
          });
        }
        const baseCtx = await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId: scene.familyGraphId,
          b19ProjectId: scene.b19ProjectId,
          slots: scene.participantSlots,
          requiredB19Stage: "generation",
          requiredB04Purposes: ["family_scene", "age_transformation", "sharing"],
          nowIso,
        });
        if (visibility === "public_link") {
          if (baseCtx.enrichedSlots.some((s) => s.isMinor)) {
            throw new DomainError("AUTH_FORBIDDEN", "Minor scene public_link share forbidden", {
              details: { reasonCode: "MINOR_PUBLIC_SHARE_FORBIDDEN" },
            });
          }
          await this.loadAndVerifyLiveSceneContext({
            sys,
            actor,
            familyGraphId: scene.familyGraphId,
            b19ProjectId: scene.b19ProjectId,
            slots: baseCtx.enrichedSlots,
            requiredB19Stage: "public_sharing",
            requiredB04Purposes: ["sharing"],
            nowIso,
          });
        }
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
        return share;
      },
      onExecute: async (actionId, nowIso) => {
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${sceneId}' not found`);
        }
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        const graphPre = await this.loadGraphOrThrow(sys, scene.familyGraphId);
        await this.verifyActorCanAccessScene(sys, actor, scene, graphPre, "mutate");

        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (withdrawn.size > 0 || scene.status === "member_withdrawn_halted") {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            "B20 Constraint 3: Public sharing and distribution are blocked after member withdrawal",
            { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN" } },
          );
        }
        if (scene.qualityGateStatus !== "passed") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "B20-R03: Multi-person scene must pass the 6-axis quality gate before sharing",
            { httpStatus: 422, details: { reasonCode: "QUALITY_GATE_NOT_PASSED" } },
          );
        }

        const baseCtx = await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId: scene.familyGraphId,
          b19ProjectId: scene.b19ProjectId,
          slots: scene.participantSlots,
          requiredB19Stage: "generation",
          requiredB04Purposes: ["family_scene", "age_transformation", "sharing"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);

        const anyMinor = baseCtx.enrichedSlots.some((s) => s.isMinor);
        if (visibility === "public_link" && anyMinor) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "B21 & B20: Scenes containing minor participants cannot create public_link shares; use household_restricted or B21 restricted sharing",
            { details: { reasonCode: "MINOR_PUBLIC_SHARE_FORBIDDEN" } },
          );
        }

        if (visibility === "public_link") {
          await this.loadAndVerifyLiveSceneContext({
            sys,
            actor,
            familyGraphId: scene.familyGraphId,
            b19ProjectId: scene.b19ProjectId,
            slots: baseCtx.enrichedSlots,
            requiredB19Stage: "public_sharing",
            requiredB04Purposes: ["sharing"],
            nowIso,
          });
        }

        const shareId =
          obj.shareId === undefined
            ? `b20shr_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB20Identifier(obj.shareId, "shareId", 96);
        const existingShare = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SHARES_COLLECTION,
          shareId,
        );
        if (existingShare !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `B20 scene share '${shareId}' already exists`);
        }

        const expiresAt = new Date(Date.parse(nowIso) + ttlSeconds * 1000).toISOString();

        const record: B20SceneShareRecord = Object.freeze({
          shareId,
          sceneId: scene.sceneId,
          rootSceneId: scene.rootSceneId,
          workId: scene.workId,
          tenantId: actor.tenantId,
          createdByActorId: actor.actorId,
          visibility,
          participantIds: scene.participantIds,
          containsMinor: anyMinor,
          illustrativeLabel: scene.illustrativeLabel,
          status: "active",
          createdAt: nowIso,
          expiresAt,
          revokedAt: null,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord({ ...sys, purpose: "sharing" }, {
          collection: B20_SHARES_COLLECTION,
          id: shareId,
          processingPurpose: "sharing",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b20-shr-create:${shareId}:${actionId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "family-scenes.b20.share_created",
          resourceType: B20_SHARES_COLLECTION,
          resourceId: shareId,
          details: {
            actorId: actor.actorId,
            sceneId,
            visibility,
            containsMinor: anyMinor,
          },
        });

        return {
          result: record,
          resultKind: "share_ref",
          refId: shareId,
        };
      },
    });
  }

  async submitPrintProductionOrder(
    actor: ActorContext,
    sceneIdRaw: unknown,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20PrintProductionOrderRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (!actor.roles.some((r) => B20_CREATOR_SUBJECT_ROLES.has(r))) {
      throw new DomainError("AUTH_FORBIDDEN", "Caller role cannot submit B20 print orders");
    }
    const sceneId = requireB20Identifier(sceneIdRaw, "sceneId", 96);
    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      ["orderId", "skuCode", "quantity"],
      "submitPrintProductionOrder",
    );
    const skuCode = requireB20Identifier(obj.skuCode, "skuCode", 64);
    const quantity = obj.quantity === undefined ? 1 : Number(obj.quantity);
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
      throw new DomainError("VALIDATION_FAILED", "quantity must be an integer 1..100");
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20PrintProductionOrderRecord>({
      sys,
      actor,
      actionName: "b20.submit_print_order",
      idempotencyKeyRaw,
      fingerprintPayload: { sceneId, orderId: obj.orderId ?? null, skuCode, quantity },
      onReplay: async (stored, nowIso) => {
        const oEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_PRODUCTION_ORDERS_COLLECTION,
          String(stored.refId),
        );
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (oEnv === undefined || scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored B20 print order or scene not found");
        }
        const order = oEnv.data as unknown as B20PrintProductionOrderRecord;
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        const graphPre = await this.loadGraphOrThrow(sys, scene.familyGraphId);
        await this.verifyActorCanAccessScene(sys, actor, scene, graphPre, "mutate");
        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (
          withdrawn.size > 0 ||
          order.status === "cancelled_member_withdrawn" ||
          order.status === "production_intercept_quarantined"
        ) {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            "Print order has been cancelled or quarantined due to participant withdrawal",
          );
        }
        await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId: scene.familyGraphId,
          b19ProjectId: scene.b19ProjectId,
          slots: scene.participantSlots,
          requiredB19Stage: "print_fulfillment",
          requiredB04Purposes: ["family_scene", "age_transformation", "product_operation"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
        return order;
      },
      onExecute: async (actionId, nowIso) => {
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${sceneId}' not found`);
        }
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        const graphPre = await this.loadGraphOrThrow(sys, scene.familyGraphId);
        await this.verifyActorCanAccessScene(sys, actor, scene, graphPre, "mutate");

        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (withdrawn.size > 0 || scene.status === "member_withdrawn_halted") {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            "B20 Constraint 3: New print production is strictly prohibited after any participant withdrawal",
            { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN" } },
          );
        }
        if (scene.qualityGateStatus !== "passed") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "B20-R03: Multi-person scene must pass the 6-axis quality gate before entering print production",
            { httpStatus: 422, details: { reasonCode: "QUALITY_GATE_NOT_PASSED" } },
          );
        }

        await this.loadAndVerifyLiveSceneContext({
          sys,
          actor,
          familyGraphId: scene.familyGraphId,
          b19ProjectId: scene.b19ProjectId,
          slots: scene.participantSlots,
          requiredB19Stage: "print_fulfillment",
          requiredB04Purposes: ["family_scene", "age_transformation", "product_operation"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);

        const orderId =
          obj.orderId === undefined
            ? `b20prt_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB20Identifier(obj.orderId, "orderId", 96);
        const existingOrder = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_PRODUCTION_ORDERS_COLLECTION,
          orderId,
        );
        if (existingOrder !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `B20 print order '${orderId}' already exists`);
        }

        const order: B20PrintProductionOrderRecord = Object.freeze({
          orderId,
          sceneId: scene.sceneId,
          rootSceneId: scene.rootSceneId,
          workId: scene.workId,
          tenantId: actor.tenantId,
          orderedByActorId: actor.actorId,
          skuCode,
          quantity,
          participantIds: scene.participantIds,
          status: "queued",
          shipmentBlocked: false,
          reprintBlocked: false,
          destructionRequired: false,
          interceptReasonCode: null,
          enteredProductionAt: null,
          interceptedAt: null,
          shippedAt: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B20_PRODUCTION_ORDERS_COLLECTION,
          id: orderId,
          processingPurpose: "family_scene",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: order as unknown as JsonObject,
          idempotencyKey: `b20-prt-create:${orderId}:${actionId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "family-scenes.b20.print_order_submitted",
          resourceType: B20_PRODUCTION_ORDERS_COLLECTION,
          resourceId: orderId,
          details: {
            actorId: actor.actorId,
            sceneId,
            skuCode,
            quantity,
          },
        });

        return {
          result: order,
          resultKind: "print_order_ref",
          refId: orderId,
        };
      },
    });
  }

  private async verifyPrintOperatorAuthorityForScene(
    sys: ActorContext,
    actor: ActorContext,
    scene: B20MultiPersonSceneRecord,
    operationLabel: string,
  ): Promise<void> {
    const now = this.clock();
    const isAdminOnly =
      actor.roles.includes("platform_admin") &&
      !actor.roles.some((r) => r !== "platform_admin" && B20_PRODUCTION_OPERATOR_ROLES.has(r));
    if (isAdminOnly) {
      assertValidAdminStepUp(actor, now, operationLabel);
      return;
    }
    if (actor.roles.includes("platform_admin") && isValidStepUpSession(actor, now)) {
      return;
    }
    if (scene.channelTemplateId !== null) {
      const tplEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B20_TEMPLATES_COLLECTION,
        scene.channelTemplateId,
      );
      if (tplEnv !== undefined) {
        const tpl = tplEnv.data as unknown as B20ChannelTemplateRecord;
        if (tpl.createdByActorId !== actor.actorId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `Print fulfillment operator '${actor.actorId}' does not own channel template '${tpl.templateId}'`,
            { details: { reasonCode: "CHANNEL_TEMPLATE_OPERATOR_MISMATCH" } },
          );
        }
      }
    }
  }

  private async durablyQuarantineOrCancelPrintOrder(
    sys: ActorContext,
    actorId: string,
    orderId: string,
    nowIso: string,
  ): Promise<B20PrintProductionOrderRecord | null> {
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const cur = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B20_PRODUCTION_ORDERS_COLLECTION,
        orderId,
      );
      if (cur === undefined) return null;
      const ord = cur.data as unknown as B20PrintProductionOrderRecord;
      if (ord.status !== "queued" && ord.status !== "in_physical_production") {
        return ord;
      }
      const wasInProd = ord.status === "in_physical_production";
      const updatedOrder: B20PrintProductionOrderRecord = Object.freeze({
        ...ord,
        status: wasInProd ? "production_intercept_quarantined" : "cancelled_member_withdrawn",
        shipmentBlocked: true,
        reprintBlocked: true,
        destructionRequired: wasInProd,
        interceptReasonCode: wasInProd
          ? "MEMBER_WITHDRAWN_DURING_PHYSICAL_PRODUCTION"
          : "MEMBER_WITHDRAWN_BEFORE_PRODUCTION",
        interceptedAt: nowIso,
        updatedAt: nowIso,
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B20_PRODUCTION_ORDERS_COLLECTION,
          id: orderId,
          expectedVersion: cur.version,
          data: updatedOrder as unknown as JsonObject,
          idempotencyKey: `b20-prt-autoquar:${orderId}:v${cur.version}`,
        });
        await this.runtime.appendAudit(sys, {
          action: wasInProd
            ? "family-scenes.b20.print_order_quarantined"
            : "family-scenes.b20.print_order_cancelled",
          resourceType: B20_PRODUCTION_ORDERS_COLLECTION,
          resourceId: orderId,
          details: {
            actorId,
            status: updatedOrder.status,
            destructionRequired: updatedOrder.destructionRequired,
          },
        });
        return updatedOrder;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
    return null;
  }

  async markPrintOrderEnteredProduction(
    actor: ActorContext,
    orderIdRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20PrintProductionOrderRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (!actor.roles.some((r) => B20_PRODUCTION_OPERATOR_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only authorized print/studio fulfillment operators can advance print orders into physical production",
      );
    }
    const orderId = requireB20Identifier(orderIdRaw, "orderId", 96);
    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20PrintProductionOrderRecord>({
      sys,
      actor,
      actionName: "b20.mark_print_entered_production",
      idempotencyKeyRaw,
      fingerprintPayload: { orderId },
      onReplay: async (_stored, nowIso) => {
        const oEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_PRODUCTION_ORDERS_COLLECTION,
          orderId,
        );
        if (oEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Print order '${orderId}' not found`);
        }
        const order = oEnv.data as unknown as B20PrintProductionOrderRecord;
        const scEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SCENES_COLLECTION,
          order.sceneId,
        );
        if (scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${order.sceneId}' not found`);
        }
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        await this.verifyPrintOperatorAuthorityForScene(
          sys,
          actor,
          scene,
          "markPrintOrderEnteredProduction",
        );
        const withdrawn = await this.collectLineageWithdrawnSet(sys, order.rootSceneId);
        if (
          withdrawn.size > 0 ||
          scene.status === "member_withdrawn_halted" ||
          order.status === "cancelled_member_withdrawn" ||
          order.status === "production_intercept_quarantined"
        ) {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            "Print order was cancelled or quarantined due to member withdrawal",
          );
        }
        await this.loadAndVerifyLiveSceneContext({
          sys,
          actor: { ...sys, purpose: "family_scene" },
          familyGraphId: scene.familyGraphId,
          b19ProjectId: scene.b19ProjectId,
          slots: scene.participantSlots,
          requiredB19Stage: "print_fulfillment",
          requiredB04Purposes: ["family_scene", "age_transformation", "product_operation"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
        return order;
      },
      onExecute: async (_actionId, nowIso) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const oEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B20_PRODUCTION_ORDERS_COLLECTION,
            orderId,
          );
          if (oEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Print order '${orderId}' not found`);
          }
          const order = oEnv.data as unknown as B20PrintProductionOrderRecord;
          const scEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B20_SCENES_COLLECTION,
            order.sceneId,
          );
          if (scEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${order.sceneId}' not found`);
          }
          const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
          await this.verifyPrintOperatorAuthorityForScene(
            sys,
            actor,
            scene,
            "markPrintOrderEnteredProduction",
          );

          const withdrawn = await this.collectLineageWithdrawnSet(sys, order.rootSceneId);
          if (
            withdrawn.size > 0 ||
            scene.status === "member_withdrawn_halted" ||
            order.status === "cancelled_member_withdrawn" ||
            order.status === "production_intercept_quarantined"
          ) {
            if (order.status === "queued") {
              await this.durablyQuarantineOrCancelPrintOrder(sys, actor.actorId, orderId, nowIso);
            }
            throw new DomainError(
              "CONSENT_WITHDRAWN",
              "B20 Constraint 3: Print order cannot enter production because a participant withdrew authorization",
              { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN" } },
            );
          }
          if (order.status !== "queued") {
            throw new DomainError(
              "VALIDATION_FAILED",
              `Print order '${orderId}' cannot enter production from status '${order.status}'`,
            );
          }

          try {
            await this.loadAndVerifyLiveSceneContext({
              sys,
              actor: {
                ...sys,
                purpose: "family_scene",
              },
              familyGraphId: scene.familyGraphId,
              b19ProjectId: scene.b19ProjectId,
              slots: scene.participantSlots,
              requiredB19Stage: "print_fulfillment",
              requiredB04Purposes: ["family_scene", "age_transformation", "product_operation"],
              nowIso,
            });
            await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
          } catch (liveErr) {
            if (
              liveErr instanceof DomainError &&
              (liveErr.code === "CONSENT_WITHDRAWN" ||
                liveErr.code === "CONSENT_REQUIRED" ||
                liveErr.code === "PROCESSING_RESTRICTED")
            ) {
              await this.durablyQuarantineOrCancelPrintOrder(sys, actor.actorId, orderId, nowIso);
            }
            throw liveErr;
          }

          const updated: B20PrintProductionOrderRecord = Object.freeze({
            ...order,
            status: "in_physical_production",
            enteredProductionAt: nowIso,
            updatedAt: nowIso,
          });

          try {
            await this.runtime.updateRecord(sys, {
              collection: B20_PRODUCTION_ORDERS_COLLECTION,
              id: orderId,
              expectedVersion: oEnv.version,
              data: updated as unknown as JsonObject,
              idempotencyKey: `b20-prt-prod:${orderId}:v${oEnv.version}`,
            });
            await this.runtime.appendAudit(sys, {
              action: "family-scenes.b20.print_order_entered_production",
              resourceType: B20_PRODUCTION_ORDERS_COLLECTION,
              resourceId: orderId,
              details: {
                actorId: actor.actorId,
                sceneId: scene.sceneId,
              },
            });
            return {
              result: updated,
              resultKind: "print_order_ref",
              refId: orderId,
            };
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        throw new DomainError("VERSION_CONFLICT", "Concurrent update marking print order in production", {
          retryable: true,
        });
      },
    });
  }

  async shipPrintProductionOrder(
    actor: ActorContext,
    orderIdRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20PrintProductionOrderRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (!actor.roles.some((r) => B20_PRODUCTION_OPERATOR_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only authorized print/studio fulfillment operators can ship B20 print orders",
      );
    }
    const orderId = requireB20Identifier(orderIdRaw, "orderId", 96);
    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20PrintProductionOrderRecord>({
      sys,
      actor,
      actionName: "b20.ship_print_order",
      idempotencyKeyRaw,
      fingerprintPayload: { orderId },
      onReplay: async (_stored, nowIso) => {
        const oEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_PRODUCTION_ORDERS_COLLECTION,
          orderId,
        );
        if (oEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Print order '${orderId}' not found`);
        }
        const order = oEnv.data as unknown as B20PrintProductionOrderRecord;
        const scEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SCENES_COLLECTION,
          order.sceneId,
        );
        if (scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${order.sceneId}' not found`);
        }
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        await this.verifyPrintOperatorAuthorityForScene(
          sys,
          actor,
          scene,
          "shipPrintProductionOrder",
        );
        const withdrawn = await this.collectLineageWithdrawnSet(sys, order.rootSceneId);
        if (withdrawn.size > 0 || order.shipmentBlocked || order.status !== "shipped") {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            "Print order shipment is blocked due to participant withdrawal",
          );
        }
        await this.loadAndVerifyLiveSceneContext({
          sys,
          actor: { ...sys, purpose: "family_scene" },
          familyGraphId: scene.familyGraphId,
          b19ProjectId: scene.b19ProjectId,
          slots: scene.participantSlots,
          requiredB19Stage: "print_fulfillment",
          requiredB04Purposes: ["family_scene", "age_transformation", "product_operation"],
          nowIso,
        });
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
        return order;
      },
      onExecute: async (_actionId, nowIso) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const oEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B20_PRODUCTION_ORDERS_COLLECTION,
            orderId,
          );
          if (oEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Print order '${orderId}' not found`);
          }
          const order = oEnv.data as unknown as B20PrintProductionOrderRecord;
          const scEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B20_SCENES_COLLECTION,
            order.sceneId,
          );
          if (scEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${order.sceneId}' not found`);
          }
          const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
          await this.verifyPrintOperatorAuthorityForScene(
            sys,
            actor,
            scene,
            "shipPrintProductionOrder",
          );

          const withdrawn = await this.collectLineageWithdrawnSet(sys, order.rootSceneId);
          if (
            withdrawn.size > 0 ||
            order.shipmentBlocked ||
            order.status === "production_intercept_quarantined" ||
            order.status === "cancelled_member_withdrawn"
          ) {
            const quar =
              order.status === "in_physical_production" || order.status === "queued"
                ? await this.durablyQuarantineOrCancelPrintOrder(
                    sys,
                    actor.actorId,
                    orderId,
                    nowIso,
                  )
                : order;
            throw new DomainError(
              "CONSENT_WITHDRAWN",
              "B20 Negative Case 3: Print order entered physical production before member withdrawal and is quarantined; outbound shipment and reprint are strictly blocked",
              {
                details: {
                  reasonCode: "PRINT_PRODUCTION_INTERCEPTED_SHIPMENT_BLOCKED",
                  orderId,
                  status: quar?.status ?? order.status,
                  destructionRequired: quar?.destructionRequired ?? order.destructionRequired,
                },
              },
            );
          }

          if (order.status !== "in_physical_production") {
            throw new DomainError(
              "VALIDATION_FAILED",
              `Print order '${orderId}' must be 'in_physical_production' before shipping (current: '${order.status}')`,
            );
          }

          try {
            await this.loadAndVerifyLiveSceneContext({
              sys,
              actor: { ...sys, purpose: "family_scene" },
              familyGraphId: scene.familyGraphId,
              b19ProjectId: scene.b19ProjectId,
              slots: scene.participantSlots,
              requiredB19Stage: "print_fulfillment",
              requiredB04Purposes: ["family_scene", "age_transformation", "product_operation"],
              nowIso,
            });
            await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
          } catch (liveErr) {
            if (
              liveErr instanceof DomainError &&
              (liveErr.code === "CONSENT_WITHDRAWN" ||
                liveErr.code === "CONSENT_REQUIRED" ||
                liveErr.code === "PROCESSING_RESTRICTED")
            ) {
              const quar = await this.durablyQuarantineOrCancelPrintOrder(
                sys,
                actor.actorId,
                orderId,
                nowIso,
              );
              throw new DomainError(
                "CONSENT_WITHDRAWN",
                "B20 Negative Case 3: Upstream authorization withdrawn or work taken down while print order was in physical production; order is quarantined and outbound shipment is blocked",
                {
                  details: {
                    reasonCode: "PRINT_PRODUCTION_INTERCEPTED_SHIPMENT_BLOCKED",
                    orderId,
                    status: quar?.status ?? "production_intercept_quarantined",
                    destructionRequired: quar?.destructionRequired ?? true,
                  },
                },
              );
            }
            throw liveErr;
          }

          const updated: B20PrintProductionOrderRecord = Object.freeze({
            ...order,
            status: "shipped",
            shippedAt: nowIso,
            updatedAt: nowIso,
          });

          try {
            await this.runtime.updateRecord(sys, {
              collection: B20_PRODUCTION_ORDERS_COLLECTION,
              id: orderId,
              expectedVersion: oEnv.version,
              data: updated as unknown as JsonObject,
              idempotencyKey: `b20-prt-ship:${orderId}:v${oEnv.version}`,
            });
            await this.runtime.appendAudit(sys, {
              action: "family-scenes.b20.print_order_shipped",
              resourceType: B20_PRODUCTION_ORDERS_COLLECTION,
              resourceId: orderId,
              details: {
                actorId: actor.actorId,
                sceneId: scene.sceneId,
              },
            });
            return {
              result: updated,
              resultKind: "print_order_ref",
              refId: orderId,
            };
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        throw new DomainError("VERSION_CONFLICT", "Concurrent update shipping B20 print order", {
          retryable: true,
        });
      },
    });
  }

  // =========================================================================
  // 6. Per-Participant Separate Showcase Authorization & Sample Publish (B20-R05)
  // =========================================================================

  async grantParticipantShowcaseConsent(
    actor: ActorContext,
    sceneIdRaw: unknown,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20ParticipantShowcaseConsentRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    const sceneId = requireB20Identifier(sceneIdRaw, "sceneId", 96);
    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      ["participantId", "channelId", "upstreamB04ConsentId", "expiresAt"],
      "grantParticipantShowcaseConsent",
    );
    const participantId = requireB20Identifier(obj.participantId, "participantId", 128);
    const channelId = requireB20Identifier(obj.channelId, "channelId", 96);
    const upstreamB04ConsentId = requireB20Identifier(
      obj.upstreamB04ConsentId,
      "upstreamB04ConsentId",
      128,
    );
    let expiresAt: string | null = null;
    if (obj.expiresAt !== undefined && obj.expiresAt !== null) {
      if (typeof obj.expiresAt !== "string" || !Number.isFinite(Date.parse(obj.expiresAt))) {
        throw new DomainError("VALIDATION_FAILED", "expiresAt must be an ISO-8601 timestamp");
      }
      expiresAt = new Date(Date.parse(obj.expiresAt)).toISOString();
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20ParticipantShowcaseConsentRecord>({
      sys,
      actor,
      actionName: "b20.grant_showcase_consent",
      idempotencyKeyRaw,
      fingerprintPayload: {
        sceneId,
        participantId,
        channelId,
        upstreamB04ConsentId,
        expiresAt,
      },
      onReplay: async (stored, nowIso) => {
        const cEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SHOWCASE_CONSENTS_COLLECTION,
          String(stored.refId),
        );
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (cEnv === undefined || scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored B20 showcase consent not found");
        }
        const rec = cEnv.data as unknown as B20ParticipantShowcaseConsentRecord;
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        const ownsSelf = await this.probeLiveB04AdultSelfOwnership(sys, participantId, actor.actorId);
        if (!ownsSelf) {
          throw new DomainError("AUTH_FORBIDDEN", "Caller is not the adult owner of participantId");
        }
        if (rec.status !== "active" || rec.withdrawnAt !== null) {
          throw new DomainError("CONSENT_WITHDRAWN", "Showcase consent has been withdrawn");
        }
        if (rec.expiresAt !== null && Date.parse(rec.expiresAt) <= Date.parse(nowIso)) {
          throw new DomainError("CONSENT_WITHDRAWN", "Showcase consent has expired");
        }
        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (withdrawn.size > 0 || scene.status === "member_withdrawn_halted") {
          throw new DomainError("CONSENT_WITHDRAWN", "Scene halted due to member withdrawal");
        }
        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
        await this.verifyParticipantActiveB04Consent({
          sys,
          participantId,
          isMinor: false,
          familyGraphId: scene.familyGraphId,
          acceptedPurposes: ["marketing", "sharing"],
          nowIso,
          customResourceMatcher: (c) =>
            c.id === upstreamB04ConsentId &&
            (c.purpose === "marketing" || c.purpose === "sharing") &&
            (c.scope?.resource === `public-showcase:${participantId}` ||
              c.scope?.resource === `public-showcase:${rec.rootSceneId}` ||
              c.scope?.resource === `public-showcase:${sceneId}`),
        });
        return rec;
      },
      onExecute: async (actionId, nowIso) => {
        if (expiresAt !== null && Date.parse(expiresAt) <= Date.parse(nowIso)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "expiresAt for B20 showcase consent must be in the future",
          );
        }
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${sceneId}' not found`);
        }
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        const slot = scene.participantSlots.find((s) => s.participantId === participantId);
        if (!slot) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Participant '${participantId}' is not a member of B20 scene '${sceneId}'`,
          );
        }

        const b04Probe = await this.probeLiveB04ParticipantState(sys, participantId, nowIso);
        if (slot.isMinor || b04Probe.minorStatus === "minor") {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "B20-R05 & B21: Minor participants can never grant public channel showcase authorization",
            { details: { reasonCode: "MINOR_PUBLIC_SHOWCASE_FORBIDDEN", participantId } },
          );
        }

        // Only the adult participant themselves can grant separate public showcase consent (no proxy by partner/studio/household_admin!)
        const ownsSelf = await this.probeLiveB04AdultSelfOwnership(sys, participantId, actor.actorId);
        if (!ownsSelf) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `B20-R05: Only adult participant '${participantId}' themselves can grant separate public showcase authorization (channel/partner/household proxy forbidden)`,
            { details: { reasonCode: "SHOWCASE_PROXY_CONSENT_FORBIDDEN", participantId } },
          );
        }

        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (withdrawn.size > 0 || scene.status === "member_withdrawn_halted") {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            "Scene lineage has been halted by member withdrawal; showcase consent cannot be granted",
            { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN" } },
          );
        }

        if (scene.channelTemplateId !== null) {
          const tplEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B20_TEMPLATES_COLLECTION,
            scene.channelTemplateId,
          );
          if (tplEnv !== undefined) {
            const tpl = tplEnv.data as unknown as B20ChannelTemplateRecord;
            if (tpl.channelId !== channelId) {
              throw new DomainError(
                "VALIDATION_FAILED",
                `channelId '${channelId}' does not match scene channel template channelId '${tpl.channelId}'`,
              );
            }
          }
        }

        await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
        await this.assertNoBlockingB04RightsRequestsForParticipants(
          sys,
          [{ participantId, isMinor: false }],
          ["marketing", "sharing", "family_scene"],
        );

        await this.verifyParticipantActiveB04Consent({
          sys,
          participantId,
          isMinor: false,
          familyGraphId: scene.familyGraphId,
          acceptedPurposes: ["marketing", "sharing"],
          nowIso,
          customResourceMatcher: (c) =>
            c.id === upstreamB04ConsentId &&
            (c.purpose === "marketing" || c.purpose === "sharing") &&
            (c.scope?.resource === `public-showcase:${participantId}` ||
              c.scope?.resource === `public-showcase:${scene.rootSceneId}` ||
              c.scope?.resource === `public-showcase:${sceneId}`),
        });

        const showcaseConsentId = `b20shc_${b20Sha256(`${scene.rootSceneId}:${participantId}:${channelId}`).slice(0, 24)}`;
        const record: B20ParticipantShowcaseConsentRecord = Object.freeze({
          showcaseConsentId,
          rootSceneId: scene.rootSceneId,
          sceneId: scene.sceneId,
          tenantId: actor.tenantId,
          participantId,
          grantedByActorId: actor.actorId,
          channelId,
          upstreamB04ConsentId,
          status: "active",
          grantedAt: nowIso,
          expiresAt,
          withdrawnAt: null,
          updatedAt: nowIso,
        });

        const prevEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SHOWCASE_CONSENTS_COLLECTION,
          showcaseConsentId,
        );
        if (prevEnv === undefined) {
          await this.runtime.createRecord({ ...sys, purpose: "marketing" }, {
            collection: B20_SHOWCASE_CONSENTS_COLLECTION,
            id: showcaseConsentId,
            processingPurpose: "marketing",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b20-shc-create:${showcaseConsentId}:${actionId}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B20_SHOWCASE_CONSENTS_COLLECTION,
            id: showcaseConsentId,
            expectedVersion: prevEnv.version,
            data: record as unknown as JsonObject,
            idempotencyKey: `b20-shc-upd:${showcaseConsentId}:v${prevEnv.version}`,
          });
        }
        await this.runtime.appendAudit(sys, {
          action: "family-scenes.b20.showcase_consent_granted",
          resourceType: B20_SHOWCASE_CONSENTS_COLLECTION,
          resourceId: showcaseConsentId,
          details: {
            actorId: actor.actorId,
            sceneId,
            participantId,
            channelId,
          },
        });

        return {
          result: record,
          resultKind: "showcase_consent_ref",
          refId: showcaseConsentId,
        };
      },
    });
  }

  async publishChannelShowcaseSample(
    actor: ActorContext,
    sceneIdRaw: unknown,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20ChannelShowcaseSampleRecord; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    if (!actor.roles.some((r) => B20_TEMPLATE_MANAGER_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only authorized channel/studio template managers can publish B20 channel showcase samples",
      );
    }

    const sceneId = requireB20Identifier(sceneIdRaw, "sceneId", 96);
    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      ["sampleId", "templateId"],
      "publishChannelShowcaseSample",
    );
    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20ChannelShowcaseSampleRecord>({
      sys,
      actor,
      actionName: "b20.publish_channel_showcase",
      idempotencyKeyRaw,
      fingerprintPayload: {
        sceneId,
        sampleId: obj.sampleId ?? null,
        templateId: obj.templateId ?? null,
      },
      onReplay: async (stored, nowIso) => {
        const smEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SHOWCASE_SAMPLES_COLLECTION,
          String(stored.refId),
        );
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (smEnv === undefined || scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored B20 showcase sample or scene not found");
        }
        const sample = smEnv.data as unknown as B20ChannelShowcaseSampleRecord;
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        const tplEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_TEMPLATES_COLLECTION,
          sample.templateId,
        );
        if (tplEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Channel template '${sample.templateId}' not found`);
        }
        const tpl = tplEnv.data as unknown as B20ChannelTemplateRecord;
        this.assertTemplateOperatorAuthority(actor, tpl, "publishChannelShowcaseSample");
        if (tpl.status !== "active") {
          throw new DomainError("PROCESSING_RESTRICTED", "Channel template is retired", {
            httpStatus: 422,
          });
        }
        const withdrawn = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
        if (withdrawn.size > 0 || sample.status !== "published") {
          throw new DomainError("CONSENT_WITHDRAWN", "Showcase sample revoked due to member withdrawal");
        }
        await this.verifyLiveShowcaseEligibilityForAllParticipants(sys, actor, scene, sample.channelId, nowIso);
        return sample;
      },
      onExecute: async (actionId, nowIso) => {
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${sceneId}' not found`);
        }
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;

        if (scene.channelTemplateId === null) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "B20-R05: Private consumer scenes created without a channel template cannot be published as channel showcase samples",
            { details: { reasonCode: "PRIVATE_SCENE_SHOWCASE_FORBIDDEN" } },
          );
        }

        const templateId =
          obj.templateId !== undefined && obj.templateId !== null
            ? requireB20Identifier(obj.templateId, "templateId", 96)
            : scene.channelTemplateId;
        if (scene.channelTemplateId !== templateId) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Scene belongs to channelTemplateId '${scene.channelTemplateId}', not '${templateId}'`,
          );
        }

        const tplEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_TEMPLATES_COLLECTION,
          templateId,
        );
        if (tplEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Channel template '${templateId}' not found`);
        }
        const tpl = tplEnv.data as unknown as B20ChannelTemplateRecord;
        this.assertTemplateOperatorAuthority(actor, tpl, "publishChannelShowcaseSample");
        if (tpl.status !== "active") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B20 channel template '${templateId}' is retired`,
            { httpStatus: 422 },
          );
        }

        await this.verifyLiveShowcaseEligibilityForAllParticipants(
          sys,
          actor,
          scene,
          tpl.channelId,
          nowIso,
        );

        const sampleId =
          obj.sampleId === undefined
            ? `b20smp_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB20Identifier(obj.sampleId, "sampleId", 96);
        const existingSample = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_SHOWCASE_SAMPLES_COLLECTION,
          sampleId,
        );
        if (existingSample !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `B20 showcase sample '${sampleId}' already exists`);
        }

        const sample: B20ChannelShowcaseSampleRecord = Object.freeze({
          sampleId,
          sceneId: scene.sceneId,
          rootSceneId: scene.rootSceneId,
          templateId,
          channelId: tpl.channelId,
          tenantId: actor.tenantId,
          publishedByActorId: actor.actorId,
          participantIds: scene.participantIds,
          illustrativeLabel: scene.illustrativeLabel,
          status: "published",
          publishedAt: nowIso,
          revokedAt: null,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord({ ...sys, purpose: "marketing" }, {
          collection: B20_SHOWCASE_SAMPLES_COLLECTION,
          id: sampleId,
          processingPurpose: "marketing",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: sample as unknown as JsonObject,
          idempotencyKey: `b20-smp-create:${sampleId}:${actionId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "family-scenes.b20.showcase_sample_published",
          resourceType: B20_SHOWCASE_SAMPLES_COLLECTION,
          resourceId: sampleId,
          details: {
            actorId: actor.actorId,
            sceneId: scene.sceneId,
            templateId,
            channelId: tpl.channelId,
          },
        });

        return {
          result: sample,
          resultKind: "showcase_sample_ref",
          refId: sampleId,
        };
      },
    });
  }

  private assertTemplateOperatorAuthority(
    actor: ActorContext,
    tpl: B20ChannelTemplateRecord,
    operationLabel: string,
  ): void {
    const now = this.clock();
    if (tpl.createdByActorId === actor.actorId) return;
    if (actor.roles.includes("platform_admin")) {
      assertValidAdminStepUp(actor, now, operationLabel);
      return;
    }
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Caller '${actor.actorId}' does not own B20 channel template '${tpl.templateId}'`,
      { details: { reasonCode: "CHANNEL_TEMPLATE_OPERATOR_MISMATCH" } },
    );
  }

  private async verifyLiveShowcaseEligibilityForAllParticipants(
    sys: ActorContext,
    actor: ActorContext,
    scene: B20MultiPersonSceneRecord,
    channelId: string,
    nowIso: string,
  ): Promise<void> {
    const withdrawnSet = await this.collectLineageWithdrawnSet(sys, scene.rootSceneId);
    const liveCtx = await this.loadAndVerifyLiveSceneContext({
      sys,
      actor,
      familyGraphId: scene.familyGraphId,
      b19ProjectId: scene.b19ProjectId,
      slots: scene.participantSlots,
      requiredB19Stage: "marketing",
      requiredB04Purposes: ["family_scene", "age_transformation"],
      nowIso,
    });
    await this.verifyUpstreamSourceAssetsAndWork(sys, scene.sourceAssetIds, scene.workId);
    await this.assertNoBlockingB04RightsRequestsForParticipants(
      sys,
      liveCtx.enrichedSlots.map((s) => ({ participantId: s.participantId, isMinor: s.isMinor })),
      ["marketing", "sharing", "family_scene"],
    );

    const nowMs = Date.parse(nowIso);
    const showcaseConsentedIds = new Set<string>();
    for (const slot of liveCtx.enrichedSlots) {
      if (slot.isMinor) continue;
      const shcId = `b20shc_${b20Sha256(`${scene.rootSceneId}:${slot.participantId}:${channelId}`).slice(0, 24)}`;
      const shcEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B20_SHOWCASE_CONSENTS_COLLECTION,
        shcId,
      );
      if (shcEnv === undefined) continue;
      const shc = shcEnv.data as unknown as B20ParticipantShowcaseConsentRecord;
      if (shc.status !== "active" || shc.withdrawnAt !== null) continue;
      if (shc.expiresAt !== null && Date.parse(shc.expiresAt) <= nowMs) continue;

      try {
        await this.verifyParticipantActiveB04Consent({
          sys,
          participantId: slot.participantId,
          isMinor: false,
          familyGraphId: scene.familyGraphId,
          acceptedPurposes: ["marketing", "sharing"],
          nowIso,
          customResourceMatcher: (c) =>
            c.id === shc.upstreamB04ConsentId &&
            (c.purpose === "marketing" || c.purpose === "sharing") &&
            (c.scope?.resource === `public-showcase:${slot.participantId}` ||
              c.scope?.resource === `public-showcase:${scene.rootSceneId}` ||
              c.scope?.resource === `public-showcase:${scene.sceneId}`),
        });
        showcaseConsentedIds.add(slot.participantId);
      } catch {
        // Missing or revoked upstream B04 showcase consent -> do not add to consented set
      }
    }

    evaluateB20PublicShowcaseEligibility({
      slots: liveCtx.enrichedSlots,
      qualityPassed: scene.qualityGateStatus === "passed",
      withdrawnParticipantIds: withdrawnSet,
      showcaseConsentedParticipantIds: showcaseConsentedIds,
    });
  }

  // =========================================================================
  // 7. Member Withdrawal & Full Lineage + In-Production Print Cascade
  //    (B20-R04, Constraint 3, Negative Case 3)
  // =========================================================================

  async withdrawParticipantFromScene(
    actor: ActorContext,
    sceneIdRaw: unknown,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B20WithdrawalCascadeReceipt; readonly replayed: boolean }> {
    assertAuthenticatedB20Actor(actor, "mutate");
    const sceneId = requireB20Identifier(sceneIdRaw, "sceneId", 96);
    const obj = assertB20ClosedObjectKeys(
      payloadRaw,
      ["participantId", "reason"],
      "withdrawParticipantFromScene",
    );
    const participantId = requireB20Identifier(obj.participantId, "participantId", 128);
    const reason =
      obj.reason === undefined
        ? "成员撤回多人家庭场景授权"
        : requireB20SafeText(obj.reason, "reason", 280);

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction<B20WithdrawalCascadeReceipt>({
      sys,
      actor,
      actionName: "b20.withdraw_participant_from_scene",
      idempotencyKeyRaw,
      fingerprintPayload: { sceneId, participantId, reason },
      onReplay: async (stored) => {
        const wEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B20_WITHDRAWALS_COLLECTION,
          String(stored.refId),
        );
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (wEnv === undefined || scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Stored B20 withdrawal receipt not found");
        }
        const scene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        await this.assertActorCanWithdrawParticipant(sys, actor, scene, participantId);
        return wEnv.data as unknown as B20WithdrawalCascadeReceipt;
      },
      onExecute: async (_actionId, nowIso) => {
        const scEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B20_SCENES_COLLECTION, sceneId);
        if (scEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B20 scene '${sceneId}' not found`);
        }
        const targetScene = scEnv.data as unknown as B20MultiPersonSceneRecord;
        if (!targetScene.participantIds.includes(participantId)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Participant '${participantId}' is not a member of B20 scene '${sceneId}'`,
          );
        }

        await this.assertActorCanWithdrawParticipant(sys, actor, targetScene, participantId);

        // 1. Halt root scene AND every derived local-redo revision in the lineage (B20-R04)
        const lineageEnvs = await this.getRootAndLineageScenes(sys, targetScene.rootSceneId);
        const haltedSceneRevisionIds: string[] = [];
        const lineageWorkIds = new Set<string>();

        for (const lEnv of lineageEnvs) {
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const cur = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B20_SCENES_COLLECTION,
              lEnv.id,
            );
            if (cur === undefined) break;
            const rec = cur.data as unknown as B20MultiPersonSceneRecord;
            lineageWorkIds.add(rec.workId);
            const nextWithdrawn = Array.from(
              new Set([...rec.withdrawnParticipantIds, participantId]),
            );
            const updatedScene: B20MultiPersonSceneRecord = Object.freeze({
              ...rec,
              withdrawnParticipantIds: Object.freeze(nextWithdrawn),
              status: "member_withdrawn_halted",
              updatedAt: nowIso,
            });
            try {
              await this.runtime.updateRecord(sys, {
                collection: B20_SCENES_COLLECTION,
                id: lEnv.id,
                expectedVersion: cur.version,
                data: updatedScene as unknown as JsonObject,
                idempotencyKey: `b20-wdr-scn:${lEnv.id}:${participantId}:v${cur.version}`,
              });
              haltedSceneRevisionIds.push(lEnv.id);
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }

        // 2. Revoke any showcase consent granted by this participant on this lineage
        const shcEnvs = await this.scanAllInCollection<B20ParticipantShowcaseConsentRecord>(
          sys,
          B20_SHOWCASE_CONSENTS_COLLECTION,
          (c) =>
            c.rootSceneId === targetScene.rootSceneId &&
            c.participantId === participantId &&
            c.status === "active",
        );
        for (const cEnv of shcEnvs) {
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const cur = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B20_SHOWCASE_CONSENTS_COLLECTION,
              cEnv.id,
            );
            if (cur === undefined || cur.data.status === "withdrawn") break;
            try {
              await this.runtime.updateRecord(sys, {
                collection: B20_SHOWCASE_CONSENTS_COLLECTION,
                id: cEnv.id,
                expectedVersion: cur.version,
                data: {
                  ...cur.data,
                  status: "withdrawn",
                  withdrawnAt: nowIso,
                  updatedAt: nowIso,
                },
                idempotencyKey: `b20-wdr-shc:${cEnv.id}:v${cur.version}`,
              });
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }

        // 3. Revoke all B20 public/household shares across the lineage
        const revokedB20ShareIds: string[] = [];
        const b20ShareEnvs = await this.scanAllInCollection<B20SceneShareRecord>(
          sys,
          B20_SHARES_COLLECTION,
          (s) => s.rootSceneId === targetScene.rootSceneId && s.status === "active",
        );
        for (const sEnv of b20ShareEnvs) {
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const cur = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B20_SHARES_COLLECTION,
              sEnv.id,
            );
            if (cur === undefined || cur.data.status !== "active") break;
            try {
              await this.runtime.updateRecord(sys, {
                collection: B20_SHARES_COLLECTION,
                id: sEnv.id,
                expectedVersion: cur.version,
                data: {
                  ...cur.data,
                  status: "revoked_member_withdrawn",
                  revokedAt: nowIso,
                  updatedAt: nowIso,
                },
                idempotencyKey: `b20-wdr-shr:${sEnv.id}:v${cur.version}`,
              });
              revokedB20ShareIds.push(sEnv.id);
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }

        // 4. Revoke all published B20 channel showcase samples across the lineage (B20-R05)
        const revokedB20ShowcaseSampleIds: string[] = [];
        const smpEnvs = await this.scanAllInCollection<B20ChannelShowcaseSampleRecord>(
          sys,
          B20_SHOWCASE_SAMPLES_COLLECTION,
          (s) => s.rootSceneId === targetScene.rootSceneId && s.status === "published",
        );
        for (const smpEnv of smpEnvs) {
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const cur = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B20_SHOWCASE_SAMPLES_COLLECTION,
              smpEnv.id,
            );
            if (cur === undefined || cur.data.status !== "published") break;
            try {
              await this.runtime.updateRecord(sys, {
                collection: B20_SHOWCASE_SAMPLES_COLLECTION,
                id: smpEnv.id,
                expectedVersion: cur.version,
                data: {
                  ...cur.data,
                  status: "revoked_member_withdrawn",
                  revokedAt: nowIso,
                  updatedAt: nowIso,
                },
                idempotencyKey: `b20-wdr-smp:${smpEnv.id}:v${cur.version}`,
              });
              revokedB20ShowcaseSampleIds.push(smpEnv.id);
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }

        // 5. Cascade-revoke linked B10 shares/exports and B21 restricted shares for any workId in lineage (scoped strictly to authorized scene owners/participants)
        const revokedB10ShareIds: string[] = [];
        const revokedB10ExportIds: string[] = [];
        const revokedB21RestrictedShareIds: string[] = [];

        if (lineageWorkIds.size > 0) {
          const graphForCascade = await this.loadGraphOrThrow(sys, targetScene.familyGraphId);
          const scenePidSetForCascade = new Set(targetScene.participantIds);
          const authorizedCascadeActors = this.collectAuthorizedSceneActors(
            targetScene.ownerActorId,
            graphForCascade,
            scenePidSetForCascade,
          );

          const b10ShareEnvs = await this.scanAllInCollection<Record<string, unknown>>(
            sys,
            B10_SHARES_COLLECTION,
            (s, env) =>
              typeof s.workId === "string" &&
              lineageWorkIds.has(s.workId) &&
              s.status !== "revoked" &&
              this.recordAffiliatedWithAuthorizedSet(
                s,
                authorizedCascadeActors,
                scenePidSetForCascade,
                env,
              ),
          );
          for (const b10Env of b10ShareEnvs) {
            for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
              const cur = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B10_SHARES_COLLECTION,
                b10Env.id,
              );
              if (cur === undefined || cur.data.status === "revoked") break;
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B10_SHARES_COLLECTION,
                  id: b10Env.id,
                  expectedVersion: cur.version,
                  data: {
                    ...cur.data,
                    status: "revoked",
                    revokedAt: nowIso,
                    updatedAt: nowIso,
                  },
                  idempotencyKey: `b20-b10-shr-rev:${b10Env.id}:v${cur.version}`,
                });
                revokedB10ShareIds.push(b10Env.id);
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }
          }

          const b10ExportEnvs = await this.scanAllInCollection<Record<string, unknown>>(
            sys,
            B10_EXPORTS_COLLECTION,
            (e, env) =>
              typeof e.workId === "string" &&
              lineageWorkIds.has(e.workId) &&
              e.status !== "revoked" &&
              this.recordAffiliatedWithAuthorizedSet(
                e,
                authorizedCascadeActors,
                scenePidSetForCascade,
                env,
              ),
          );
          for (const expEnv of b10ExportEnvs) {
            for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
              const cur = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B10_EXPORTS_COLLECTION,
                expEnv.id,
              );
              if (cur === undefined || cur.data.status === "revoked") break;
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B10_EXPORTS_COLLECTION,
                  id: expEnv.id,
                  expectedVersion: cur.version,
                  data: {
                    ...cur.data,
                    status: "revoked",
                    updatedAt: nowIso,
                  },
                  idempotencyKey: `b20-b10-exp-rev:${expEnv.id}:v${cur.version}`,
                });
                revokedB10ExportIds.push(expEnv.id);
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }
          }

          const b21ShareEnvs = await this.scanAllInCollection<Record<string, unknown>>(
            sys,
            B21_SHARES_COLLECTION,
            (s, env) =>
              s.status === "active" &&
              Array.isArray(s.workIds) &&
              s.workIds.some((wid) => typeof wid === "string" && lineageWorkIds.has(wid)) &&
              this.recordAffiliatedWithAuthorizedSet(
                s,
                authorizedCascadeActors,
                scenePidSetForCascade,
                env,
              ),
          );
          for (const b21Env of b21ShareEnvs) {
            for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
              const cur = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B21_SHARES_COLLECTION,
                b21Env.id,
              );
              if (cur === undefined || cur.data.status !== "active") break;
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B21_SHARES_COLLECTION,
                  id: b21Env.id,
                  expectedVersion: cur.version,
                  data: {
                    ...cur.data,
                    status: "revoked",
                    revokedAt: nowIso,
                  },
                  idempotencyKey: `b20-b21-shr-rev:${b21Env.id}:v${cur.version}`,
                });
                revokedB21RestrictedShareIds.push(b21Env.id);
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }
          }
        }

        // 6. Cancel queued print orders AND intercept/quarantine in-physical-production orders (Negative Case 3!)
        const cancelledQueuedPrintOrderIds: string[] = [];
        const interceptedInProductionPrintOrderIds: string[] = [];

        const prtEnvs = await this.scanAllInCollection<B20PrintProductionOrderRecord>(
          sys,
          B20_PRODUCTION_ORDERS_COLLECTION,
          (o) =>
            o.rootSceneId === targetScene.rootSceneId &&
            (o.status === "queued" || o.status === "in_physical_production"),
        );
        for (const pEnv of prtEnvs) {
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const cur = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B20_PRODUCTION_ORDERS_COLLECTION,
              pEnv.id,
            );
            if (cur === undefined) break;
            const ord = cur.data as unknown as B20PrintProductionOrderRecord;
            if (ord.status !== "queued" && ord.status !== "in_physical_production") break;

            const wasInProduction = ord.status === "in_physical_production";
            const updatedOrder: B20PrintProductionOrderRecord = Object.freeze({
              ...ord,
              status: wasInProduction
                ? "production_intercept_quarantined"
                : "cancelled_member_withdrawn",
              shipmentBlocked: true,
              reprintBlocked: true,
              destructionRequired: wasInProduction,
              interceptReasonCode: wasInProduction
                ? "MEMBER_WITHDRAWN_DURING_PHYSICAL_PRODUCTION"
                : "MEMBER_WITHDRAWN_BEFORE_PRODUCTION",
              interceptedAt: nowIso,
              updatedAt: nowIso,
            });

            try {
              await this.runtime.updateRecord(sys, {
                collection: B20_PRODUCTION_ORDERS_COLLECTION,
                id: pEnv.id,
                expectedVersion: cur.version,
                data: updatedOrder as unknown as JsonObject,
                idempotencyKey: `b20-wdr-prt:${pEnv.id}:v${cur.version}`,
              });
              if (wasInProduction) {
                interceptedInProductionPrintOrderIds.push(pEnv.id);
              } else {
                cancelledQueuedPrintOrderIds.push(pEnv.id);
              }
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }

        const withdrawalId = `b20wdr_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
        const receipt: B20WithdrawalCascadeReceipt = Object.freeze({
          withdrawalId,
          rootSceneId: targetScene.rootSceneId,
          targetSceneId: targetScene.sceneId,
          tenantId: actor.tenantId,
          withdrawnParticipantId: participantId,
          triggeredByActorId: actor.actorId,
          reason,
          haltedSceneRevisionIds: Object.freeze(haltedSceneRevisionIds),
          revokedB20ShareIds: Object.freeze(revokedB20ShareIds),
          revokedB20ShowcaseSampleIds: Object.freeze(revokedB20ShowcaseSampleIds),
          revokedB10ShareIds: Object.freeze(revokedB10ShareIds),
          revokedB10ExportIds: Object.freeze(revokedB10ExportIds),
          revokedB21RestrictedShareIds: Object.freeze(revokedB21RestrictedShareIds),
          cancelledQueuedPrintOrderIds: Object.freeze(cancelledQueuedPrintOrderIds),
          interceptedInProductionPrintOrderIds: Object.freeze(interceptedInProductionPrintOrderIds),
          newProductionBlocked: true,
          createdAt: nowIso,
        });

        await this.runtime.createRecord({ ...sys, purpose: "privacy_rights" }, {
          collection: B20_WITHDRAWALS_COLLECTION,
          id: withdrawalId,
          processingPurpose: "privacy_rights",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: receipt as unknown as JsonObject,
          idempotencyKey: `b20-wdr-create:${withdrawalId}:${_actionId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "family-scenes.b20.participant_withdrawn",
          resourceType: B20_WITHDRAWALS_COLLECTION,
          resourceId: withdrawalId,
          details: {
            actorId: actor.actorId,
            rootSceneId: targetScene.rootSceneId,
            withdrawnParticipantId: participantId,
            haltedRevisionsCount: haltedSceneRevisionIds.length,
            interceptedInProductionOrdersCount: interceptedInProductionPrintOrderIds.length,
          },
        });

        return {
          result: receipt,
          resultKind: "withdrawal_ref",
          refId: withdrawalId,
        };
      },
    });
  }

  private async assertActorCanWithdrawParticipant(
    sys: ActorContext,
    actor: ActorContext,
    scene: B20MultiPersonSceneRecord,
    participantId: string,
  ): Promise<void> {
    if (
      (actor.roles.includes("privacy_officer") || actor.roles.includes("platform_admin")) &&
      isValidStepUpSession(actor, this.clock())
    ) {
      return;
    }

    const slot = scene.participantSlots.find((s) => s.participantId === participantId);
    const b04Probe = await this.probeLiveB04ParticipantState(
      sys,
      participantId,
      this.clock().toISOString(),
    );
    const isMinor = (slot?.isMinor ?? false) || b04Probe.minorStatus === "minor";

    if (!isMinor) {
      const ownsSelf = await this.probeLiveB04AdultSelfOwnership(sys, participantId, actor.actorId);
      if (ownsSelf) return;

      // Also check B19 graph node actorId binding for adult participant
      const gEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B19_GRAPHS_COLLECTION,
        scene.familyGraphId,
      );
      if (gEnv !== undefined) {
        const g = gEnv.data as unknown as B19FamilyGraphRecord;
        const pNode = g.participants.find((p) => p.participantId === participantId);
        if (pNode?.actorId === actor.actorId) return;
      }
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Caller '${actor.actorId}' is not authorized to withdraw adult participant '${participantId}'`,
      );
    }

    // Minor withdrawal: requires verified live B04 guardian authority (plus actor.guardianVerified)
    if (!actor.guardianVerified) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "Verified guardian session (guardianVerified=true) is required to withdraw a minor participant",
      );
    }
    const liveGuardian = await this.probeAnyLiveB04GuardianAuthority(
      sys,
      participantId,
      actor.actorId,
      scene.familyGraphId,
    );
    if (!liveGuardian) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Caller '${actor.actorId}' lacks active verified guardian authority for minor '${participantId}'`,
      );
    }
  }
}

export function createB20MultiPersonScenesService(
  runtime: LifeTimeMachineRuntimePort,
  options?: { readonly now?: () => Date },
): B20MultiPersonScenesService {
  return new B20MultiPersonScenesService(runtime, options);
}

export { b20CanonicalJson };
