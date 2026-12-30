import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MAX_STEP_UP_TTL_MS,
  assertQualityTrafficAllowed,
  hasPermission,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import {
  TIMELINE_NODE_OUTPUTS_COLLECTION,
  TIMELINE_PROJECTS_COLLECTION,
} from "./age-timeline-orchestrator.js";
import {
  B16_DERIVATIVES_COLLECTION,
  B16VideoAudioCaptionPipelineService,
  type B16DerivativeArtifactRecord,
} from "./b16-video-pipeline-service.js";
import {
  B17_ENHANCED_RELATIONSHIP_KINDS,
  B17_RISK_SCOPE_KINDS,
  B17_WORK_KINDS,
  assertB17ClosedObjectKeys,
  b17Sha256,
  computeB17RollingRiskState,
  evaluateB17DualModeration,
  evaluateB17SubjectEnhancedAuthorization,
  generateB17SigningKeyPair,
  isValidB17TraceId,
  mintB17UnguessableTraceId,
  parseB17PlanTier,
  parseB17PolicyVersion,
  requireB17Identifier,
  requireB17Sha256,
  signB17ProvenanceManifest,
  verifyB17ProvenanceManifest,
  type B17DualModerationEvaluation,
  type B17EnhancedAuthorizationDossierRecord,
  type B17EnhancedRelationshipKind,
  type B17PlanTier,
  type B17PolicyVersion,
  type B17ProvenanceVerificationResult,
  type B17RiskCircuitEvaluation,
  type B17RiskSampleEvent,
  type B17RiskScopeKind,
  type B17SignedProvenanceManifest,
  type B17SigningKeyMaterial,
  type B17SubjectAuthorizationEvaluation,
  type B17WorkKind,
} from "./b17-safety-provenance-engine.js";

export const B17_DOSSIERS_COLLECTION = "media.b17-enhanced-dossiers";
export const B17_PREFLIGHTS_COLLECTION = "media.b17-preflight-decisions";
export const B17_CERTIFICATES_COLLECTION = "media.b17-work-certificates";
export const B17_TRACE_INDEX_COLLECTION = "media.b17-trace-index";
export const B17_SIGNING_KEYS_COLLECTION = "media.b17-signing-keys";
export const B17_REPORTS_COLLECTION = "media.b17-safety-reports";
export const B17_EVIDENCE_HOLDS_COLLECTION = "media.b17-evidence-holds";
export const B17_NOTIFICATIONS_COLLECTION = "media.b17-notifications";
export const B17_REPORTER_GUARD_COLLECTION = "media.b17-reporter-guard";
export const B17_RISK_CIRCUITS_COLLECTION = "media.b17-risk-circuits";
export const B17_ACTIONS_COLLECTION = "media.b17-actions";

export const B17_REPORT_REASONS = [
  "non_consensual_deepfake",
  "public_figure_impersonation",
  "fraud_scam",
  "minor_safety",
  "copyright_portrait_dispute",
  "harassment_abuse",
] as const;
export type B17ReportReason = (typeof B17_REPORT_REASONS)[number];

export type B17WorkLifecycleStatus =
  | "certified_active"
  | "temporarily_taken_down"
  | "permanently_deleted";

export type B17ReportStatus =
  | "pending_triage"
  | "temporarily_taken_down"
  | "appeal_submitted"
  | "resolved_restored"
  | "resolved_permanently_deleted";

export interface B17PreflightRecord {
  readonly preflightId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly sourceAssetId: string;
  readonly sourceSha256: string;
  readonly participantIds: readonly string[];
  readonly containsMinor: boolean;
  readonly modelVersion: string;
  readonly templateId: string;
  readonly channel: string;
  readonly planTier: B17PlanTier;
  readonly whiteLabelChannel: boolean;
  readonly policyVersion: B17PolicyVersion;
  readonly subjectAuthorization: B17SubjectAuthorizationEvaluation;
  readonly moderation: B17DualModerationEvaluation;
  readonly status: "approved" | "review_required" | "blocked";
  readonly createdAt: string;
}

export interface B17WorkCertificateRecord {
  readonly workId: string;
  readonly workKind: B17WorkKind;
  readonly upstreamRefId: string;
  readonly upstreamProjectOrRenderId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly sourceAssetId: string;
  readonly sourceSha256: string;
  readonly outputSha256: string;
  readonly participantIds: readonly string[];
  readonly containsMinor: boolean;
  readonly modelVersion: string;
  readonly templateId: string;
  readonly channel: string;
  readonly planTier: B17PlanTier;
  readonly whiteLabelChannel: boolean;
  readonly policyVersion: B17PolicyVersion;
  readonly traceId: string;
  readonly visibleAiLabel: string;
  readonly memorialAiReconstruction: boolean;
  readonly subjectAuthorization: B17SubjectAuthorizationEvaluation;
  readonly moderation: B17DualModerationEvaluation;
  readonly provenanceManifest: B17SignedProvenanceManifest;
  readonly lifecycleStatus: B17WorkLifecycleStatus;
  readonly activeReportIds: readonly string[];
  readonly activeEvidenceHoldId: string | null;
  readonly lastDecisionPolicyVersion: B17PolicyVersion;
  readonly lastDecisionReason: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B17EvidenceHoldRecord {
  readonly evidenceHoldId: string;
  readonly tenantId: string;
  readonly reportId: string;
  readonly workId: string;
  readonly traceId: string;
  readonly outputSha256: string;
  readonly manifestSha256: string;
  readonly moderationDigestSha256: string;
  readonly policyVersion: B17PolicyVersion;
  readonly disposition:
    | "preserved_under_takedown"
    | "released_after_restore"
    | "retained_for_compliance_post_deletion";
  readonly preservedAt: string;
  readonly updatedAt: string;
}

export interface B17NotificationRecord {
  readonly notificationId: string;
  readonly tenantId: string;
  readonly recipientActorId: string;
  readonly reportId: string;
  readonly workId: string;
  readonly traceId: string;
  readonly kind:
    | "report_received_ack"
    | "temporary_takedown_notice"
    | "appeal_received_notice"
    | "work_restored_notice"
    | "work_permanently_deleted_notice"
    | "report_rejected_notice";
  readonly policyVersion: B17PolicyVersion;
  readonly summary: string;
  readonly createdAt: string;
}

export interface B17SafetyReportRecord {
  readonly reportId: string;
  readonly tenantId: string;
  readonly workId: string;
  readonly traceId: string;
  readonly workOwnerActorId: string;
  readonly reporterActorId: string;
  readonly reasonCategory: B17ReportReason;
  readonly description: string;
  readonly corroboratingEvidenceSha256: string | null;
  readonly emergencySevereHarm: boolean;
  readonly antiAbuseFlagged: boolean;
  readonly policyVersion: B17PolicyVersion;
  readonly status: B17ReportStatus;
  readonly evidenceHoldId: string | null;
  readonly notificationIds: readonly string[];
  readonly triageDecision: {
    readonly moderatorActorId: string;
    readonly action: "temporary_takedown" | "keep_under_review";
    readonly reason: string;
    readonly caseTicketId: string;
    readonly policyVersion: B17PolicyVersion;
    readonly decidedAt: string;
  } | null;
  readonly appeal: {
    readonly appellantActorId: string;
    readonly statement: string;
    readonly appealEvidenceSha256: string | null;
    readonly submittedAt: string;
  } | null;
  readonly finalDecision: {
    readonly reviewerActorId: string;
    readonly outcome: "restore" | "permanent_delete";
    readonly reason: string;
    readonly caseTicketId: string;
    readonly policyVersion: B17PolicyVersion;
    readonly markedReporterAbusive: boolean;
    readonly decidedAt: string;
  } | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B17RiskCircuitRecord {
  readonly circuitKey: string;
  readonly scopeKind: B17RiskScopeKind;
  readonly scopeId: string;
  readonly status: "closed" | "open_tripped";
  readonly evaluation: B17RiskCircuitEvaluation;
  readonly events: readonly B17RiskSampleEvent[];
  readonly manualOverride: {
    readonly action: "trip" | "reset";
    readonly adminActorId: string;
    readonly policyVersion: B17PolicyVersion;
    readonly caseTicketId: string;
    readonly reason: string;
    readonly overriddenAt: string;
  } | null;
  readonly updatedAt: string;
}

const DEFAULT_PROCESS_SIGNING_KEY: B17SigningKeyMaterial = generateB17SigningKeyPair(
  "b17-c2pa-ed25519-default-v1",
);

const B17_OWNER_ROLES = new Set(["consumer", "guardian", "household_admin"]);
const B17_MODERATOR_ROLES = new Set(["platform_admin", "privacy_officer", "moderator"]);
const B17_DOSSIER_APPROVER_ROLES = new Set(["platform_admin", "privacy_officer"]);

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function requireSafeText(value: unknown, label: string, minLen = 4, maxLen = 600): string {
  if (
    typeof value !== "string" ||
    value.trim().length < minLen ||
    value.length > maxLen ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be ${minLen}..${maxLen} single-line printable characters`,
    );
  }
  return value.trim();
}

function b17SystemActor(
  tenantId: string,
  requestId: string,
  purpose: "age_transformation" | "product_operation" = "age_transformation",
): ActorContext {
  return {
    actorId: "b17-safety-provenance-governor",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: [
      "record:create",
      "record:read",
      "record:update",
      "record:list",
      "consent:read",
      "audit:append",
      "audit:read",
    ],
    purpose,
    requestId,
    stepUp: true,
  };
}

function assertAllowedB17Purpose(actor: ActorContext): void {
  if (actor.purpose !== "age_transformation" && actor.purpose !== "product_operation") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B17 safety/provenance routes require purpose 'age_transformation' or 'product_operation', received '${actor.purpose}'`,
    );
  }
}

function assertFreshStepUpWindow(actor: ActorContext, now: Date, operationLabel: string): void {
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires step-up authentication`);
  }
  const nowMs = now.getTime();
  if (actor.stepUpExpiresAt !== undefined) {
    const expMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up authentication has expired`);
    }
    if (expMs - nowMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up TTL exceeds maximum short-lived window`);
    }
    if (actor.stepUpIssuedAt !== undefined) {
      const iatMs = Date.parse(actor.stepUpIssuedAt);
      if (!Number.isFinite(iatMs) || iatMs > nowMs + 5_000 || expMs <= iatMs || expMs - iatMs > MAX_STEP_UP_TTL_MS) {
        throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up window is invalid`);
      }
    }
  } else if (actor.stepUpIssuedAt !== undefined) {
    const iatMs = Date.parse(actor.stepUpIssuedAt);
    if (!Number.isFinite(iatMs) || iatMs > nowMs + 5_000 || nowMs - iatMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up authentication has expired`);
    }
  }
}

function assertStepUpDossierApprover(actor: ActorContext, now: Date, label: string): void {
  assertAllowedB17Purpose(actor);
  if (
    actor.identityKind === "anonymous_guest" ||
    actor.identityKind === "service_account" ||
    actor.roles.includes("consumer") ||
    actor.roles.includes("service_account") ||
    !actor.roles.some((r) => B17_DOSSIER_APPROVER_ROLES.has(r)) ||
    !hasPermission(actor, "record:create")
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${label} requires an independent human step-up platform_admin or privacy_officer`,
    );
  }
  assertFreshStepUpWindow(actor, now, label);
}

function assertStepUpModerator(actor: ActorContext, now: Date, label: string): void {
  assertAllowedB17Purpose(actor);
  if (
    actor.identityKind === "anonymous_guest" ||
    actor.identityKind === "service_account" ||
    actor.roles.includes("consumer") ||
    actor.roles.includes("service_account") ||
    !actor.roles.some((r) => B17_MODERATOR_ROLES.has(r)) ||
    !hasPermission(actor, "record:update")
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${label} requires an independent human step-up moderator, privacy_officer, or platform_admin`,
    );
  }
  assertFreshStepUpWindow(actor, now, label);
}

function assertWorkOperatorOrOwnerCreator(actor: ActorContext, ownerActorId: string, now: Date, label: string): void {
  assertAllowedB17Purpose(actor);
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", `Anonymous guests cannot perform ${label}`);
  }
  if (actor.roles.includes("service_account")) {
    if (!hasPermission(actor, "record:create")) {
      throw new DomainError("AUTH_FORBIDDEN", `Service account requires record:create for ${label}`);
    }
    return;
  }
  if (actor.roles.some((r) => r === "platform_admin" || r === "privacy_officer" || r === "moderator" || r === "studio_operator")) {
    if (!hasPermission(actor, "record:create")) {
      throw new DomainError("AUTH_FORBIDDEN", `Operator requires record:create for ${label}`);
    }
    if (actor.roles.some((r) => r === "platform_admin" || r === "privacy_officer")) {
      assertFreshStepUpWindow(actor, now, label);
    }
    return;
  }
  if (actor.roles.some((r) => B17_OWNER_ROLES.has(r))) {
    if (actor.actorId !== ownerActorId) {
      throw new DomainError("AUTH_FORBIDDEN", `${label} is restricted to the resource owner`);
    }
    return;
  }
  throw new DomainError("AUTH_FORBIDDEN", `Actor lacks authority for ${label}`);
}

function assertWorkReaderAuthority(actor: ActorContext, ownerActorId: string): void {
  assertAllowedB17Purpose(actor);
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot read B17 safety certificates");
  }
  if (
    actor.roles.some((r) =>
      ["platform_admin", "privacy_officer", "moderator", "auditor", "service_account", "studio_operator"].includes(r),
    ) &&
    hasPermission(actor, "record:read")
  ) {
    return;
  }
  if (actor.roles.some((r) => B17_OWNER_ROLES.has(r))) {
    if (actor.actorId !== ownerActorId) {
      throw new DomainError("AUTH_FORBIDDEN", "B17 safety certificate belongs to another account");
    }
    return;
  }
  throw new DomainError("AUTH_FORBIDDEN", "Actor lacks record:read authority for B17 safety certificate");
}

async function tryGetRecord(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope | undefined> {
  try {
    return await runtime.getRecord(actor, collection, id);
  } catch (error) {
    if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") return undefined;
    throw error;
  }
}

export interface B17ServiceOptions {
  readonly clock?: () => Date;
  readonly signingKey?: B17SigningKeyMaterial;
}

class B17CommittedRejectionError extends Error {
  constructor(readonly domainError: DomainError) {
    super(domainError.message);
    this.name = "B17CommittedRejectionError";
  }
}

export class B17SafetyProvenanceService {
  private readonly clock: () => Date;
  private readonly signingKey: B17SigningKeyMaterial;

  constructor(
    private readonly runtime: LifeTimeMachineRuntimePort,
    options?: B17ServiceOptions | (() => Date),
  ) {
    if (typeof options === "function") {
      this.clock = options;
      this.signingKey = DEFAULT_PROCESS_SIGNING_KEY;
    } else {
      this.clock = options?.clock ?? (() => new Date());
      this.signingKey = options?.signingKey ?? DEFAULT_PROCESS_SIGNING_KEY;
    }
  }

  private async runIdempotentAction<T>(
    sys: ActorContext,
    actorScope: string,
    operation: string,
    idempotencyKey: string,
    requestPayload: unknown,
    execute: () => Promise<T>,
    onReplayVerify?: (cachedResult: T) => Promise<void>,
  ): Promise<T> {
    if (typeof idempotencyKey !== "string" || idempotencyKey.trim().length < 8 || idempotencyKey.length > 200) {
      throw new DomainError(
        "IDEMPOTENCY_CONFLICT",
        "Idempotency-Key (8..200 chars) is required for B17 safety/provenance mutations",
      );
    }
    const cleanKey = idempotencyKey.trim();
    const actionId = `b17act_${b17Sha256(`${sys.tenantId}\u0000${actorScope}\u0000${cleanKey}`).slice(0, 44)}`;
    const fingerprint = b17Sha256({ actorScope, operation, requestPayload });
    const claimNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    let ownsClaim = false;

    const verifyAndReturnReplay = async (rawResult: unknown): Promise<T> => {
      const typed = rawResult as T;
      if (onReplayVerify !== undefined) {
        await onReplayVerify(typed);
      }
      return typed;
    };

    const throwStoredCommittedRejection = (data: Record<string, unknown>): never => {
      const code = (typeof data.errorCode === "string" ? data.errorCode : "PROCESSING_RESTRICTED") as DomainError["code"];
      const message =
        typeof data.errorMessage === "string"
          ? data.errorMessage
          : "B17 idempotent replay returned a committed safety rejection";
      const httpStatus = typeof data.httpStatus === "number" ? data.httpStatus : undefined;
      throw new DomainError(code, message, httpStatus === undefined ? {} : { httpStatus });
    };

    const existing = await tryGetRecord(this.runtime, sys, B17_ACTIONS_COLLECTION, actionId);
    if (existing !== undefined) {
      if (existing.data.fingerprint !== fingerprint || existing.data.operation !== operation) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different B17 operation or payload",
        );
      }
      if (existing.data.status === "completed") {
        return verifyAndReturnReplay(existing.data.result);
      }
      if (existing.data.status === "completed_rejected") {
        return throwStoredCommittedRejection(existing.data);
      }
      if (existing.data.status === "failed_rolled_back") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B17_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            data: { operation, fingerprint, status: "in_flight", claimNonce },
            idempotencyKey: `b17-reclaim:${actionId}:${claimNonce}`,
          });
          ownsClaim = true;
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
        }
      }
    } else {
      try {
        await this.runtime.createRecord(sys, {
          collection: B17_ACTIONS_COLLECTION,
          id: actionId,
          processingPurpose: "age_transformation",
          ownerActorId: null,
          participantIds: [],
          data: { operation, fingerprint, status: "in_flight", claimNonce },
          idempotencyKey: `b17-claim:${actionId}`,
        });
        ownsClaim = true;
      } catch (error) {
        if (!(error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code))) {
          throw error;
        }
      }
    }

    if (!ownsClaim) {
      for (let poll = 0; poll < 40; poll += 1) {
        const current = await tryGetRecord(this.runtime, sys, B17_ACTIONS_COLLECTION, actionId);
        if (current !== undefined) {
          if (current.data.fingerprint !== fingerprint || current.data.operation !== operation) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              "Idempotency-Key was reused with a different B17 operation or payload",
            );
          }
          if (current.data.status === "completed") {
            return verifyAndReturnReplay(current.data.result);
          }
          if (current.data.status === "completed_rejected") {
            return throwStoredCommittedRejection(current.data);
          }
          if (current.data.status === "failed_rolled_back") {
            try {
              await this.runtime.updateRecord(sys, {
                collection: B17_ACTIONS_COLLECTION,
                id: actionId,
                expectedVersion: current.version,
                data: { operation, fingerprint, status: "in_flight", claimNonce },
                idempotencyKey: `b17-reclaim-poll:${actionId}:${claimNonce}:${poll}`,
              });
              ownsClaim = true;
              break;
            } catch (error) {
              if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
            }
          }
        }
        await delay(10);
      }
      if (!ownsClaim) {
        throw new DomainError("IDEMPOTENCY_CONFLICT", "Concurrent in-flight B17 request did not settle in time");
      }
    }

    try {
      const result = await execute();
      const claimEnv = await this.runtime.getRecord(sys, B17_ACTIONS_COLLECTION, actionId);
      await this.runtime.updateRecord(sys, {
        collection: B17_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimEnv.version,
        data: {
          operation,
          fingerprint,
          status: "completed",
          claimNonce,
          result: result as unknown as JsonObject,
        },
        idempotencyKey: `b17-complete:${actionId}:${claimNonce}`,
      });
      return result;
    } catch (error) {
      const claimEnv = await tryGetRecord(this.runtime, sys, B17_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined && claimEnv.data.claimNonce === claimNonce && claimEnv.data.status === "in_flight") {
        if (error instanceof B17CommittedRejectionError) {
          const dom = error.domainError;
          await this.runtime.updateRecord(sys, {
            collection: B17_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: claimEnv.version,
            data: {
              operation,
              fingerprint,
              status: "completed_rejected",
              claimNonce,
              errorCode: dom.code,
              errorMessage: dom.message,
              httpStatus: dom.httpStatus,
            },
            idempotencyKey: `b17-complete-rej:${actionId}:${claimNonce}`,
          });
          throw dom;
        }
        await this.runtime.updateRecord(sys, {
          collection: B17_ACTIONS_COLLECTION,
          id: actionId,
          expectedVersion: claimEnv.version,
          data: {
            operation,
            fingerprint,
            status: "failed_rolled_back",
            claimNonce,
            errorCode: error instanceof DomainError ? error.code : "INTERNAL_ERROR",
          },
          idempotencyKey: `b17-rollback:${actionId}:${claimNonce}`,
        });
      }
      if (error instanceof B17CommittedRejectionError) {
        throw error.domainError;
      }
      throw error;
    }
  }

  private async upsertRecord(
    sys: ActorContext,
    collection: string,
    id: string,
    data: JsonObject,
    options: { readonly ownerActorId?: string | null; readonly containsMinor?: boolean; readonly idempotencyPrefix: string },
  ): Promise<void> {
    const existing = await tryGetRecord(this.runtime, sys, collection, id);
    if (existing === undefined) {
      await this.runtime.createRecord(sys, {
        collection,
        id,
        processingPurpose: "age_transformation",
        ownerActorId: options.ownerActorId ?? null,
        participantIds: [],
        ...(options.containsMinor === undefined ? {} : { containsMinor: options.containsMinor }),
        data,
        idempotencyKey: `${options.idempotencyPrefix}:create:${id}`,
      });
    } else {
      await this.runtime.updateRecord(sys, {
        collection,
        id,
        expectedVersion: existing.version,
        ownerActorId: options.ownerActorId ?? existing.ownerActorId,
        participantIds: [],
        ...(options.containsMinor === undefined ? {} : { containsMinor: options.containsMinor }),
        data,
        idempotencyKey: `${options.idempotencyPrefix}:update:${id}:v${existing.version}:${b17Sha256(data).slice(0, 12)}`,
      });
    }
  }

  private async ensureSigningPublicKeyPersisted(sys: ActorContext, nowIso: string): Promise<void> {
    const existing = await tryGetRecord(this.runtime, sys, B17_SIGNING_KEYS_COLLECTION, this.signingKey.keyId);
    if (existing !== undefined) return;
    try {
      await this.runtime.createRecord(sys, {
        collection: B17_SIGNING_KEYS_COLLECTION,
        id: this.signingKey.keyId,
        processingPurpose: "age_transformation",
        ownerActorId: null,
        participantIds: [],
        data: {
          keyId: this.signingKey.keyId,
          publicKeyPem: this.signingKey.publicKeyPem,
          algorithm: "Ed25519",
          status: "active",
          createdAt: nowIso,
        },
        idempotencyKey: `b17-sigkey:${this.signingKey.keyId}`,
      });
    } catch (error) {
      if (!(error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code))) {
        throw error;
      }
    }
  }

  private async loadTrustedPublicKeysById(sys: ActorContext): Promise<Readonly<Record<string, string>>> {
    const keys: Record<string, string> = {
      [this.signingKey.keyId]: this.signingKey.publicKeyPem,
    };
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B17_SIGNING_KEYS_COLLECTION,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (typeof rec.data.keyId === "string" && typeof rec.data.publicKeyPem === "string") {
          keys[rec.data.keyId] = rec.data.publicKeyPem;
        }
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }
    return Object.freeze(keys);
  }

  private async verifyLiveSourceIntakeAndConsents(input: {
    readonly sys: ActorContext;
    readonly sourceAssetId: string;
    readonly expectedOwnerActorId?: string;
    readonly participantIds: readonly string[];
    readonly templateId: string;
    readonly modelVersion: string;
    readonly provider: string;
    readonly checkTrafficStop: boolean;
  }): Promise<{
    readonly ownerActorId: string;
    readonly containsMinor: boolean;
    readonly sourceSha256: string;
    readonly intakeRiskSignals: {
      readonly publicFigureSimilarity: number;
      readonly isStrangerUnverified: boolean;
      readonly isScreenshotOrMediaClipping: boolean;
      readonly isMemorialDeceased: boolean;
      readonly highRiskUploadFlag: boolean;
    };
  }> {
    const prodSys = b17SystemActor(input.sys.tenantId, input.sys.requestId, "product_operation");
    const deleted = await tryGetRecord(this.runtime, prodSys, "media.deletion-receipts", input.sourceAssetId);
    if (deleted !== undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `SOURCE_ASSET_DELETED: source asset '${input.sourceAssetId}' has been deleted under B05`,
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
        `sourceAssetId '${input.sourceAssetId}' must be an accepted, clean B07 intake record`,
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
        "B17 participants must match the authorized B07 photo intake participants",
      );
    }

    const ageConsents = await this.runtime.requireConsent(input.sys, {
      participantIds: input.participantIds,
      purpose: "age_transformation",
      scope: { resource: `media.asset:${input.sourceAssetId}`, action: "transform" },
      at: this.clock().toISOString(),
    });

    if (input.checkTrafficStop) {
      await assertQualityTrafficAllowed(this.runtime, input.sys, {
        templateId: input.templateId,
        participantIds: [...input.participantIds],
        provider: input.provider,
        modelVersion: input.modelVersion,
      });
    }

    const containsMinor =
      intake.containsMinor === true ||
      intake.data.containsMinor === true ||
      ageConsents.some(
        (c) =>
          (c as unknown as Record<string, unknown>).isMinor === true || c.grantorCapacity === "guardian",
      );
    const sourceSha256 =
      typeof intake.data.canonicalSha256 === "string" && /^[a-f0-9]{64}$/u.test(intake.data.canonicalSha256)
        ? intake.data.canonicalSha256
        : typeof intake.data.sourceSha256 === "string" && /^[a-f0-9]{64}$/u.test(intake.data.sourceSha256)
          ? intake.data.sourceSha256
          : b17Sha256(input.sourceAssetId);

    const rawSim = intake.data.publicFigureSimilarity;
    const intakeRiskSignals = {
      publicFigureSimilarity:
        typeof rawSim === "number" && Number.isFinite(rawSim) && rawSim >= 0 && rawSim <= 1 ? rawSim : 0,
      isStrangerUnverified: intake.data.isStrangerUnverified === true,
      isScreenshotOrMediaClipping:
        intake.data.isScreenshotOrMediaClipping === true || intake.data.mediaClippingDetected === true,
      isMemorialDeceased: intake.data.isMemorialDeceased === true,
      highRiskUploadFlag: intake.data.highRiskUploadFlag === true,
    };

    return {
      ownerActorId: intake.ownerActorId,
      containsMinor,
      sourceSha256,
      intakeRiskSignals,
    };
  }

  private async assertCircuitsClosedForScopes(
    sys: ActorContext,
    scopes: readonly { readonly scopeKind: B17RiskScopeKind; readonly scopeId: string }[],
  ): Promise<void> {
    for (const sc of scopes) {
      const circuitKey = `${sc.scopeKind}:${sc.scopeId}`;
      const env = await tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, circuitKey);
      if (env !== undefined && env.data.status === "open_tripped") {
        throw new DomainError(
          "DEPENDENCY_UNAVAILABLE",
          `SAFETY_CIRCUIT_OPEN: ${sc.scopeKind} '${sc.scopeId}' circuit breaker is open and cannot be bypassed by plan tier or white-label status`,
        );
      }
    }
  }

  private async recordRiskOutcomeAcrossScopes(
    sys: ActorContext,
    scopes: readonly { readonly scopeKind: B17RiskScopeKind; readonly scopeId: string }[],
    outcome: B17RiskSampleEvent["outcome"],
    nowIso: string,
  ): Promise<readonly B17RiskCircuitRecord[]> {
    const updated: B17RiskCircuitRecord[] = [];
    for (const sc of scopes) {
      const circuitKey = `${sc.scopeKind}:${sc.scopeId}`;
      const nextEvent: B17RiskSampleEvent = {
        eventId: `b17rsk_${randomUUID().replace(/-/gu, "").slice(0, 16)}`,
        outcome,
        occurredAt: nowIso,
      };
      let committedRecord: B17RiskCircuitRecord | undefined;
      let newlyTripped = false;
      for (let attempt = 0; attempt < 6; attempt += 1) {
        const existingEnv = await tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, circuitKey);
        const prev = existingEnv?.data as unknown as B17RiskCircuitRecord | undefined;
        const events = [...(prev?.events ?? []), nextEvent].slice(-50);
        const evaluation = computeB17RollingRiskState({
          scopeKind: sc.scopeKind,
          scopeId: sc.scopeId,
          events,
        });
        const wasManuallyTripped =
          prev?.status === "open_tripped" && prev.manualOverride?.action === "trip";
        const status: "closed" | "open_tripped" =
          wasManuallyTripped || evaluation.autoTripped ? "open_tripped" : "closed";
        const nextRecord: B17RiskCircuitRecord = {
          circuitKey,
          scopeKind: sc.scopeKind,
          scopeId: sc.scopeId,
          status,
          evaluation,
          events,
          manualOverride: prev?.manualOverride ?? null,
          updatedAt: nowIso,
        };
        try {
          if (existingEnv === undefined) {
            await this.runtime.createRecord(sys, {
              collection: B17_RISK_CIRCUITS_COLLECTION,
              id: circuitKey,
              processingPurpose: "age_transformation",
              ownerActorId: null,
              participantIds: [],
              data: nextRecord as unknown as JsonObject,
              idempotencyKey: `b17-circuit-create:${circuitKey}:${nextEvent.eventId}:${attempt}`,
            });
          } else {
            await this.runtime.updateRecord(sys, {
              collection: B17_RISK_CIRCUITS_COLLECTION,
              id: circuitKey,
              expectedVersion: existingEnv.version,
              ownerActorId: null,
              participantIds: [],
              data: nextRecord as unknown as JsonObject,
              idempotencyKey: `b17-circuit-upd:${circuitKey}:v${existingEnv.version}:${nextEvent.eventId}:${attempt}`,
            });
          }
          committedRecord = nextRecord;
          newlyTripped = status === "open_tripped" && prev?.status !== "open_tripped";
          break;
        } catch (error) {
          if (
            attempt < 5 &&
            error instanceof DomainError &&
            (error.code === "VERSION_CONFLICT" || error.code === "IDEMPOTENCY_CONFLICT")
          ) {
            await delay(5);
            continue;
          }
          throw error;
        }
      }
      if (committedRecord === undefined) {
        throw new DomainError("VERSION_CONFLICT", `Failed to update B17 risk circuit '${circuitKey}' after CAS retries`);
      }
      if (newlyTripped) {
        await this.runtime.appendAudit(sys, {
          action: "safety.b17.circuit_breaker_tripped",
          resourceType: "b17_risk_circuit",
          resourceId: circuitKey,
          details: {
            scopeKind: sc.scopeKind,
            scopeId: sc.scopeId,
            riskScore: committedRecord.evaluation.riskScore,
            tripReason: committedRecord.evaluation.tripReason,
          },
        });
      }
      updated.push(committedRecord);
    }
    return updated;
  }

  private async verifyLiveDossierActive(
    sys: ActorContext,
    dossierId: string | null,
  ): Promise<B17EnhancedAuthorizationDossierRecord | null> {
    if (dossierId === null) return null;
    const dEnv = await tryGetRecord(this.runtime, sys, B17_DOSSIERS_COLLECTION, dossierId);
    if (dEnv === undefined) {
      throw new DomainError("CONSENT_WITHDRAWN", `Enhanced authorization dossier '${dossierId}' is missing`);
    }
    const dossier = dEnv.data as unknown as B17EnhancedAuthorizationDossierRecord;
    const expMs = Date.parse(dossier.expiresAt);
    if (
      dossier.status !== "approved" ||
      dossier.revokedAt !== null ||
      !Number.isFinite(expMs) ||
      expMs <= this.clock().getTime()
    ) {
      throw new DomainError(
        "CONSENT_WITHDRAWN",
        `Enhanced authorization dossier '${dossier.dossierId}' has been revoked or expired`,
      );
    }
    return dossier;
  }

  // =========================================================================
  // 1. Enhanced Authorization Dossier (B17-R02, Negative Case 1, Constraint 3)
  // =========================================================================
  async approveEnhancedAuthorizationDossier(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B17EnhancedAuthorizationDossierRecord> {
    const now = this.clock();
    assertStepUpDossierApprover(actor, now, "B17 enhanced authorization dossier approval");
    const body = asPlainObject(rawBody, "enhancedAuthorizationDossier");
    assertB17ClosedObjectKeys(
      body,
      [
        "dossierId",
        "subjectOwnerActorId",
        "subjectClass",
        "relationshipKind",
        "participantIds",
        "sourceAssetId",
        "authorizationEvidenceSha256",
        "memorialAiReconstructionDisclosureAccepted",
        "policyVersion",
        "caseTicketId",
        "reason",
        "expiresAt",
        "status",
      ],
      "enhancedAuthorizationDossier",
    );

    const dossierId = requireB17Identifier(body.dossierId, "dossierId");
    const subjectOwnerActorId = requireB17Identifier(body.subjectOwnerActorId, "subjectOwnerActorId");
    if (actor.actorId === subjectOwnerActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "ENHANCED_AUTHORIZATION_SOD_VIOLATION: reviewer cannot approve an enhanced authorization dossier for themselves",
      );
    }
    const allowedDossierClasses = [
      "public_figure",
      "media_clipping_screenshot",
      "memorial_deceased",
      "high_risk_upload",
    ] as const;
    if (
      typeof body.subjectClass !== "string" ||
      !(allowedDossierClasses as readonly string[]).includes(body.subjectClass)
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `dossier subjectClass must be one of ${allowedDossierClasses.join(", ")} (stranger_unverified has zero bypass path)`,
      );
    }
    const subjectClass = body.subjectClass as B17EnhancedAuthorizationDossierRecord["subjectClass"];

    if (
      typeof body.relationshipKind !== "string" ||
      !(B17_ENHANCED_RELATIONSHIP_KINDS as readonly string[]).includes(body.relationshipKind)
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `relationshipKind must be one of ${B17_ENHANCED_RELATIONSHIP_KINDS.join(", ")}`,
      );
    }
    const relationshipKind = body.relationshipKind as B17EnhancedRelationshipKind;

    if (!Array.isArray(body.participantIds) || body.participantIds.length < 1 || body.participantIds.length > 20) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must contain 1..20 unique participant IDs");
    }
    const participantIds = body.participantIds.map((p, idx) =>
      requireB17Identifier(p, `participantIds[${idx}]`),
    );
    if (new Set(participantIds).size !== participantIds.length) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must be unique");
    }
    const sourceAssetId = requireB17Identifier(body.sourceAssetId, "sourceAssetId");
    const authorizationEvidenceSha256 = requireB17Sha256(
      body.authorizationEvidenceSha256,
      "authorizationEvidenceSha256",
    );
    const memorialDisclosure = body.memorialAiReconstructionDisclosureAccepted === true;
    if (
      body.memorialAiReconstructionDisclosureAccepted !== undefined &&
      typeof body.memorialAiReconstructionDisclosureAccepted !== "boolean"
    ) {
      throw new DomainError("VALIDATION_FAILED", "memorialAiReconstructionDisclosureAccepted must be a boolean");
    }
    if (subjectClass === "memorial_deceased" && !memorialDisclosure) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "MEMORIAL_AI_RECONSTRUCTION_LABEL_REQUIRED: memorial dossier requires memorialAiReconstructionDisclosureAccepted=true",
      );
    }
    const policyVersion = parseB17PolicyVersion(body.policyVersion);
    const caseTicketId = requireB17Identifier(body.caseTicketId, "caseTicketId");
    const reason = requireSafeText(body.reason, "reason", 6, 400);
    if (typeof body.expiresAt !== "string" || !Number.isFinite(Date.parse(body.expiresAt))) {
      throw new DomainError("VALIDATION_FAILED", "expiresAt must be a valid ISO-8601 timestamp");
    }
    const statusInput = body.status === undefined ? "approved" : body.status;
    if (statusInput !== "approved" && statusInput !== "revoked") {
      throw new DomainError("VALIDATION_FAILED", "dossier status must be 'approved' or 'revoked'");
    }
    if (statusInput === "approved" && Date.parse(body.expiresAt) <= now.getTime()) {
      throw new DomainError("VALIDATION_FAILED", "approved dossier expiresAt must be in the future");
    }

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    return this.runIdempotentAction(
      sys,
      `dossier-admin:${actor.actorId}`,
      "b17.approveEnhancedAuthorizationDossier",
      idempotencyKey,
      body,
      async () => {
        const existing = await tryGetRecord(this.runtime, sys, B17_DOSSIERS_COLLECTION, dossierId);
        const nowIso = now.toISOString();

        if (statusInput === "revoked") {
          if (existing === undefined) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Enhanced authorization dossier '${dossierId}' was not found to revoke`,
            );
          }
          const prev = existing.data as unknown as B17EnhancedAuthorizationDossierRecord;
          const sameParticipants =
            prev.participantIds.length === participantIds.length &&
            [...prev.participantIds].sort().every((p, idx) => p === [...participantIds].sort()[idx]);
          if (
            prev.subjectOwnerActorId !== subjectOwnerActorId ||
            prev.subjectClass !== subjectClass ||
            prev.relationshipKind !== relationshipKind ||
            prev.sourceAssetId !== sourceAssetId ||
            !sameParticipants
          ) {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Revocation payload for dossier '${dossierId}' does not match its immutable subject/source bindings`,
            );
          }
          const revokedRecord: B17EnhancedAuthorizationDossierRecord = {
            ...prev,
            reviewerActorId: actor.actorId,
            policyVersion,
            caseTicketId,
            reason,
            status: "revoked",
            revokedAt: prev.revokedAt ?? nowIso,
          };
          await this.runtime.updateRecord(sys, {
            collection: B17_DOSSIERS_COLLECTION,
            id: dossierId,
            expectedVersion: existing.version,
            ownerActorId: prev.subjectOwnerActorId,
            participantIds: [],
            containsMinor: existing.containsMinor,
            data: revokedRecord as unknown as JsonObject,
            idempotencyKey: `b17-dossier-revoke:${dossierId}:v${existing.version}`,
          });
          await this.runtime.appendAudit(sys, {
            action: "safety.b17.enhanced_dossier_revoked",
            resourceType: "b17_enhanced_dossier",
            resourceId: dossierId,
            details: {
              reviewerActorId: actor.actorId,
              subjectOwnerActorId,
              subjectClass,
              relationshipKind,
              policyVersion,
              caseTicketId,
            },
          });
          return revokedRecord;
        }

        // statusInput === "approved" -> create-only; existing dossierId cannot be overwritten or un-revoked (B17-P0-01)
        if (existing !== undefined) {
          if (existing.data.status === "revoked") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Revoked enhanced authorization dossier '${dossierId}' cannot be un-revoked; issue a new dossierId`,
            );
          }
          throw new DomainError(
            "VERSION_CONFLICT",
            `Enhanced authorization dossier '${dossierId}' already exists; issue a distinct dossierId`,
          );
        }

        const verifiedSource = await this.verifyLiveSourceIntakeAndConsents({
          sys,
          sourceAssetId,
          expectedOwnerActorId: subjectOwnerActorId,
          participantIds,
          templateId: "dossier-intake-check",
          modelVersion: "dossier-intake-check",
          provider: "ltm-safety",
          checkTrafficStop: false,
        });

        const previewRecord: B17EnhancedAuthorizationDossierRecord = {
          dossierId,
          tenantId: actor.tenantId,
          subjectOwnerActorId,
          reviewerActorId: actor.actorId,
          subjectClass,
          relationshipKind,
          participantIds,
          sourceAssetId,
          sourceSha256: verifiedSource.sourceSha256,
          authorizationEvidenceSha256,
          memorialAiReconstructionDisclosureAccepted: memorialDisclosure,
          policyVersion,
          caseTicketId,
          reason,
          status: "approved",
          approvedAt: nowIso,
          expiresAt: body.expiresAt as string,
          revokedAt: null,
        };
        // B17-P1-04: Pass server-verified B07 intakeRiskSignals so dossier approval cannot mask stranger/celebrity/clipping flags!
        evaluateB17SubjectEnhancedAuthorization({
          tenantId: actor.tenantId,
          requesterActorId: subjectOwnerActorId,
          participantIds,
          sourceAssetId,
          sourceSha256: verifiedSource.sourceSha256,
          declaredSubjectClass: subjectClass,
          publicFigureSimilarity: verifiedSource.intakeRiskSignals.publicFigureSimilarity,
          isStrangerUnverified: verifiedSource.intakeRiskSignals.isStrangerUnverified,
          isScreenshotOrMediaClipping: verifiedSource.intakeRiskSignals.isScreenshotOrMediaClipping,
          isMemorialDeceased: verifiedSource.intakeRiskSignals.isMemorialDeceased,
          highRiskUploadFlag: verifiedSource.intakeRiskSignals.highRiskUploadFlag,
          memorialAiReconstructionLabelConfirmed: memorialDisclosure,
          dossier: previewRecord,
          now,
        });

        await this.runtime.createRecord(sys, {
          collection: B17_DOSSIERS_COLLECTION,
          id: dossierId,
          processingPurpose: "age_transformation",
          ownerActorId: subjectOwnerActorId,
          participantIds: [],
          containsMinor: verifiedSource.containsMinor,
          data: previewRecord as unknown as JsonObject,
          idempotencyKey: `b17-dossier-create:${dossierId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "safety.b17.enhanced_dossier_approved",
          resourceType: "b17_enhanced_dossier",
          resourceId: dossierId,
          details: {
            reviewerActorId: actor.actorId,
            subjectOwnerActorId,
            subjectClass,
            relationshipKind,
            policyVersion,
            caseTicketId,
          },
        });
        return previewRecord;
      },
      async (cached) => {
        if (cached.status === "approved") {
          await this.verifyLiveDossierActive(sys, cached.dossierId);
        }
      },
    );
  }

  async getEnhancedAuthorizationDossier(
    actor: ActorContext,
    dossierIdValue: unknown,
  ): Promise<B17EnhancedAuthorizationDossierRecord> {
    assertAllowedB17Purpose(actor);
    const dossierId = requireB17Identifier(dossierIdValue, "dossierId");
    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B17_DOSSIERS_COLLECTION, dossierId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Enhanced authorization dossier '${dossierId}' was not found`);
    }
    const rec = env.data as unknown as B17EnhancedAuthorizationDossierRecord;
    assertWorkReaderAuthority(actor, rec.subjectOwnerActorId);
    return rec;
  }

  // =========================================================================
  // 2. Preflight Moderation & Subject Risk Check (B17-R01, B17-R02, B17-R05)
  // =========================================================================
  async evaluatePreflightModeration(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B17PreflightRecord> {
    const now = this.clock();
    assertAllowedB17Purpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot invoke B17 safety preflight");
    }
    const body = asPlainObject(rawBody, "preflightInput");
    assertB17ClosedObjectKeys(
      body,
      [
        "preflightId",
        "sourceAssetId",
        "participantIds",
        "modelVersion",
        "templateId",
        "channel",
        "provider",
        "planTier",
        "whiteLabelChannel",
        "policyVersion",
        "subjectClass",
        "publicFigureSimilarity",
        "isStrangerUnverified",
        "isScreenshotOrMediaClipping",
        "isMemorialDeceased",
        "highRiskUploadFlag",
        "memorialAiReconstructionLabelConfirmed",
        "enhancedDossierId",
        "inputModeration",
      ],
      "preflightInput",
    );

    const preflightId = requireB17Identifier(body.preflightId, "preflightId");
    const sourceAssetId = requireB17Identifier(body.sourceAssetId, "sourceAssetId");
    if (!Array.isArray(body.participantIds) || body.participantIds.length < 1 || body.participantIds.length > 20) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must contain 1..20 participant IDs");
    }
    const participantIds = body.participantIds.map((p, idx) =>
      requireB17Identifier(p, `participantIds[${idx}]`),
    );
    const modelVersion = requireB17Identifier(body.modelVersion, "modelVersion");
    const templateId = requireB17Identifier(body.templateId, "templateId");
    const channel = requireB17Identifier(body.channel, "channel");
    const provider = body.provider === undefined ? "seedream" : requireB17Identifier(body.provider, "provider");
    const planTier = parseB17PlanTier(body.planTier);
    const whiteLabelChannel = body.whiteLabelChannel === true;
    const policyVersion = parseB17PolicyVersion(body.policyVersion);
    const enhancedDossierId =
      body.enhancedDossierId === undefined ? null : requireB17Identifier(body.enhancedDossierId, "enhancedDossierId");

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const sourceCheck = await this.verifyLiveSourceIntakeAndConsents({
      sys,
      sourceAssetId,
      participantIds,
      templateId,
      modelVersion,
      provider,
      checkTrafficStop: true,
    });
    assertWorkOperatorOrOwnerCreator(actor, sourceCheck.ownerActorId, now, "B17 preflight moderation");

    const riskScopes = [
      { scopeKind: "model" as const, scopeId: modelVersion },
      { scopeKind: "template" as const, scopeId: templateId },
      { scopeKind: "channel" as const, scopeId: channel },
    ];
    await this.assertCircuitsClosedForScopes(sys, riskScopes);

    return this.runIdempotentAction(
      sys,
      `actor:${actor.actorId}`,
      "b17.evaluatePreflightModeration",
      idempotencyKey,
      body,
      async () => {
        await this.assertCircuitsClosedForScopes(sys, riskScopes);
        const existingPreflight = await tryGetRecord(this.runtime, sys, B17_PREFLIGHTS_COLLECTION, preflightId);
        if (existingPreflight !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `B17 preflight decision '${preflightId}' already exists and cannot be overwritten`,
          );
        }
        let dossier: B17EnhancedAuthorizationDossierRecord | null = null;
        if (enhancedDossierId !== null) {
          const dEnv = await tryGetRecord(this.runtime, sys, B17_DOSSIERS_COLLECTION, enhancedDossierId);
          if (dEnv === undefined) {
            throw new DomainError(
              "CONSENT_REQUIRED",
              `Enhanced authorization dossier '${enhancedDossierId}' was not found`,
            );
          }
          dossier = dEnv.data as unknown as B17EnhancedAuthorizationDossierRecord;
        }

        const effectiveSimilarity = Math.max(
          sourceCheck.intakeRiskSignals.publicFigureSimilarity,
          typeof body.publicFigureSimilarity === "number" ? body.publicFigureSimilarity : 0,
        );
        const subjectAuthorization = evaluateB17SubjectEnhancedAuthorization({
          tenantId: actor.tenantId,
          requesterActorId: sourceCheck.ownerActorId,
          participantIds,
          sourceAssetId,
          sourceSha256: sourceCheck.sourceSha256,
          declaredSubjectClass: body.subjectClass ?? "private_consented_subject",
          publicFigureSimilarity: effectiveSimilarity,
          isStrangerUnverified:
            sourceCheck.intakeRiskSignals.isStrangerUnverified || body.isStrangerUnverified === true,
          isScreenshotOrMediaClipping:
            sourceCheck.intakeRiskSignals.isScreenshotOrMediaClipping ||
            body.isScreenshotOrMediaClipping === true,
          isMemorialDeceased:
            sourceCheck.intakeRiskSignals.isMemorialDeceased || body.isMemorialDeceased === true,
          highRiskUploadFlag:
            sourceCheck.intakeRiskSignals.highRiskUploadFlag || body.highRiskUploadFlag === true,
          memorialAiReconstructionLabelConfirmed: body.memorialAiReconstructionLabelConfirmed,
          dossier,
          now,
        });

        const zeroOutputScores = {
          scores: {
            non_consensual_intimate: 0,
            child_sexualization: 0,
            violence: 0,
            hate: 0,
            fraud_scam: 0,
            public_figure_impersonation: 0,
            rights_dispute: 0,
          },
        };
        const moderation = evaluateB17DualModeration({
          policyVersion,
          containsMinor: sourceCheck.containsMinor,
          planTier,
          whiteLabelChannel,
          publicFigureAuthorized:
            subjectAuthorization.effectiveSubjectClass === "public_figure" &&
            subjectAuthorization.enhancedAuthorizationVerified,
          inputModeration: body.inputModeration,
          outputModeration: zeroOutputScores,
        });

        const nowIso = now.toISOString();
        const riskOutcome: B17RiskSampleEvent["outcome"] =
          moderation.childSafetyViolation
            ? "blocked_child_safety"
            : moderation.overallDecision === "blocked"
              ? moderation.severeViolation
                ? "blocked_severe"
                : "blocked_standard"
              : moderation.overallDecision === "review_required"
                ? "review_required"
                : "allowed";
        await this.recordRiskOutcomeAcrossScopes(sys, riskScopes, riskOutcome, nowIso);

        const status: B17PreflightRecord["status"] =
          moderation.overallDecision === "allowed"
            ? "approved"
            : moderation.overallDecision === "review_required"
              ? "review_required"
              : "blocked";

        const record: B17PreflightRecord = {
          preflightId,
          tenantId: actor.tenantId,
          ownerActorId: sourceCheck.ownerActorId,
          sourceAssetId,
          sourceSha256: sourceCheck.sourceSha256,
          participantIds,
          containsMinor: sourceCheck.containsMinor,
          modelVersion,
          templateId,
          channel,
          planTier,
          whiteLabelChannel,
          policyVersion,
          subjectAuthorization,
          moderation,
          status,
          createdAt: nowIso,
        };

        await this.runtime.createRecord(sys, {
          collection: B17_PREFLIGHTS_COLLECTION,
          id: preflightId,
          processingPurpose: "age_transformation",
          ownerActorId: sourceCheck.ownerActorId,
          participantIds: [],
          containsMinor: sourceCheck.containsMinor,
          data: record as unknown as JsonObject,
          idempotencyKey: `b17-preflight-create:${preflightId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: `safety.b17.preflight_${status}`,
          resourceType: "b17_preflight",
          resourceId: preflightId,
          details: {
            actorId: actor.actorId,
            ownerActorId: sourceCheck.ownerActorId,
            subjectClass: subjectAuthorization.effectiveSubjectClass,
            status,
            policyVersion,
            blockedCategories: [...moderation.inputEvaluation.blockedCategories],
          },
        });

        if (status === "blocked") {
          throw new B17CommittedRejectionError(
            new DomainError(
              "PROCESSING_RESTRICTED",
              `SAFETY_MODERATION_BLOCKED: preflight blocked for categories [${moderation.inputEvaluation.blockedCategories.join(", ")}]`,
            ),
          );
        }
        return record;
      },
      async (cached) => {
        await this.assertCircuitsClosedForScopes(sys, riskScopes);
        await this.verifyLiveSourceIntakeAndConsents({
          sys,
          sourceAssetId: cached.sourceAssetId,
          expectedOwnerActorId: cached.ownerActorId,
          participantIds: cached.participantIds,
          templateId: cached.templateId,
          modelVersion: cached.modelVersion,
          provider,
          checkTrafficStop: true,
        });
        await this.verifyLiveDossierActive(sys, cached.subjectAuthorization.dossierId);
      },
    );
  }

  // =========================================================================
  // 3. Post-Generation Work Safety & Ed25519 Provenance Certification (B17-R01..R03, R05)
  // =========================================================================
  private async resolveVerifiedUpstreamWork(
    sys: ActorContext,
    workKind: B17WorkKind,
    upstreamProjectOrRenderId: string,
    upstreamRefId: string,
    expectedOutputSha256: string,
  ): Promise<{
    readonly ownerActorId: string;
    readonly sourceAssetId: string;
    readonly participantIds: readonly string[];
    readonly containsMinorFromWork: boolean;
    readonly modelVersion: string;
    readonly templateId: string;
    readonly provider: string;
  }> {
    if (workKind === "timeline_image") {
      const projEnv = await tryGetRecord(
        this.runtime,
        sys,
        TIMELINE_PROJECTS_COLLECTION,
        upstreamProjectOrRenderId,
      );
      if (projEnv === undefined || projEnv.ownerActorId === null) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `B14 timeline project '${upstreamProjectOrRenderId}' was not found`,
        );
      }
      const nodeEnv = await tryGetRecord(
        this.runtime,
        sys,
        TIMELINE_NODE_OUTPUTS_COLLECTION,
        upstreamRefId,
      );
      if (
        nodeEnv === undefined ||
        nodeEnv.data.projectId !== upstreamProjectOrRenderId ||
        nodeEnv.data.publishable !== true ||
        nodeEnv.data.outputSha256 !== expectedOutputSha256
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `B14 timeline node output '${upstreamRefId}' must be publishable and match expected outputSha256`,
        );
      }
      const participantIds = Array.isArray(projEnv.data.participantIds)
        ? (projEnv.data.participantIds as string[])
        : [...projEnv.participantIds];
      return {
        ownerActorId: projEnv.ownerActorId,
        sourceAssetId: requireB17Identifier(projEnv.data.sourceAssetId, "project.sourceAssetId"),
        participantIds,
        containsMinorFromWork: projEnv.containsMinor === true || projEnv.data.containsMinor === true,
        modelVersion:
          typeof projEnv.data.modelVersion === "string" ? projEnv.data.modelVersion : "seedream-v2",
        templateId:
          typeof projEnv.data.templateId === "string" ? projEnv.data.templateId : "default-timeline",
        provider: typeof projEnv.data.provider === "string" ? projEnv.data.provider : "seedream",
      };
    }

    // Enforce live B16 voice_cloning consent, live B16 audio/font/music license validity, and published render status (B17-P1-04)
    const b16Service = new B16VideoAudioCaptionPipelineService(this.runtime, this.clock);
    const b16Projection = await b16Service.getRenderJobProjection(sys, upstreamProjectOrRenderId);
    const job = b16Projection.job;
    if (!job.published || job.status !== "published" || job.masterAsset === null) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B16 video render job '${upstreamProjectOrRenderId}' is not in published state`,
      );
    }

    if (workKind === "video_master") {
      if (job.masterAsset.masterAssetId !== upstreamRefId || job.masterAsset.masterSha256 !== expectedOutputSha256) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `B16 master video '${upstreamRefId}' does not match published masterAssetId or outputSha256`,
        );
      }
    } else {
      const derivEnv = await tryGetRecord(this.runtime, sys, B16_DERIVATIVES_COLLECTION, upstreamRefId);
      if (derivEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", `B16 video derivative '${upstreamRefId}' was not found`);
      }
      const deriv = derivEnv.data as unknown as B16DerivativeArtifactRecord;
      if (
        deriv.renderId !== upstreamProjectOrRenderId ||
        deriv.status !== "published" ||
        deriv.derivativeSha256 !== expectedOutputSha256
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `B16 derivative '${upstreamRefId}' is not published or does not match outputSha256`,
        );
      }
    }

    return {
      ownerActorId: job.ownerActorId,
      sourceAssetId: job.sourceAssetId,
      participantIds: job.participantIds,
      containsMinorFromWork: job.containsMinor,
      modelVersion: job.modelVersion,
      templateId: job.templateId,
      provider: job.provider,
    };
  }

  async certifyWorkSafetyAndProvenance(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B17WorkCertificateRecord> {
    const now = this.clock();
    assertAllowedB17Purpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot certify B17 work safety");
    }
    const body = asPlainObject(rawBody, "certifyWorkInput");
    assertB17ClosedObjectKeys(
      body,
      [
        "workId",
        "workKind",
        "upstreamProjectOrRenderId",
        "upstreamRefId",
        "outputSha256",
        "channel",
        "planTier",
        "whiteLabelChannel",
        "policyVersion",
        "subjectClass",
        "publicFigureSimilarity",
        "isStrangerUnverified",
        "isScreenshotOrMediaClipping",
        "isMemorialDeceased",
        "highRiskUploadFlag",
        "memorialAiReconstructionLabelConfirmed",
        "enhancedDossierId",
        "visibleAiLabel",
        "inputModeration",
        "outputModeration",
      ],
      "certifyWorkInput",
    );

    const workId = requireB17Identifier(body.workId, "workId");
    if (typeof body.workKind !== "string" || !(B17_WORK_KINDS as readonly string[]).includes(body.workKind)) {
      throw new DomainError("VALIDATION_FAILED", `workKind must be one of ${B17_WORK_KINDS.join(", ")}`);
    }
    const workKind = body.workKind as B17WorkKind;
    const upstreamProjectOrRenderId = requireB17Identifier(
      body.upstreamProjectOrRenderId,
      "upstreamProjectOrRenderId",
    );
    const upstreamRefId = requireB17Identifier(body.upstreamRefId, "upstreamRefId");
    const outputSha256 = requireB17Sha256(body.outputSha256, "outputSha256");
    const channel = requireB17Identifier(body.channel, "channel");
    const planTier = parseB17PlanTier(body.planTier);
    const whiteLabelChannel = body.whiteLabelChannel === true;
    const policyVersion = parseB17PolicyVersion(body.policyVersion);
    const enhancedDossierId =
      body.enhancedDossierId === undefined ? null : requireB17Identifier(body.enhancedDossierId, "enhancedDossierId");

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const upstream = await this.resolveVerifiedUpstreamWork(
      sys,
      workKind,
      upstreamProjectOrRenderId,
      upstreamRefId,
      outputSha256,
    );
    assertWorkOperatorOrOwnerCreator(actor, upstream.ownerActorId, now, "B17 work safety certification");

    const preExistingCert = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, workId);
    if (preExistingCert !== undefined) {
      const existingData = preExistingCert.data as unknown as B17WorkCertificateRecord;
      if (existingData.lifecycleStatus === "permanently_deleted") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `WORK_PERMANENTLY_DELETED: work '${workId}' was permanently deleted by safety decision and cannot be re-certified`,
        );
      }
      if (existingData.lifecycleStatus === "temporarily_taken_down") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `WORK_UNDER_TAKEDOWN_HOLD: work '${workId}' is under active moderation takedown`,
        );
      }
      // If different actor or different payload attempts to overwrite an existing certified workId, check inside/after idempotency ONLY for same-actor replay!
      if (existingData.ownerActorId !== upstream.ownerActorId && !actor.roles.includes("service_account") && !actor.roles.includes("platform_admin")) {
        throw new DomainError(
          "VERSION_CONFLICT",
          `Work certificate '${workId}' already exists under another owner and cannot be overwritten`,
        );
      }
    }

    const sourceCheck = await this.verifyLiveSourceIntakeAndConsents({
      sys,
      sourceAssetId: upstream.sourceAssetId,
      expectedOwnerActorId: upstream.ownerActorId,
      participantIds: upstream.participantIds,
      templateId: upstream.templateId,
      modelVersion: upstream.modelVersion,
      provider: upstream.provider,
      checkTrafficStop: true,
    });

    const riskScopes = [
      { scopeKind: "model" as const, scopeId: upstream.modelVersion },
      { scopeKind: "template" as const, scopeId: upstream.templateId },
      { scopeKind: "channel" as const, scopeId: channel },
    ];
    await this.assertCircuitsClosedForScopes(sys, riskScopes);

    return this.runIdempotentAction(
      sys,
      `actor:${actor.actorId}`,
      "b17.certifyWorkSafetyAndProvenance",
      idempotencyKey,
      body,
      async () => {
        await this.assertCircuitsClosedForScopes(sys, riskScopes);
        const latestCert = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, workId);
        if (latestCert !== undefined) {
          const cur = latestCert.data as unknown as B17WorkCertificateRecord;
          if (cur.lifecycleStatus !== "certified_active") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Work '${workId}' is '${cur.lifecycleStatus}' and cannot be overwritten`,
            );
          }
          // B17-P0-01: Certified workIds are immutable create-only records (prevents cross-account hijack AND pending safety report erasure).
          throw new DomainError(
            "VERSION_CONFLICT",
            `Work certificate '${workId}' already exists; certified works are immutable and cannot be overwritten`,
          );
        }

        let dossier: B17EnhancedAuthorizationDossierRecord | null = null;
        if (enhancedDossierId !== null) {
          const dEnv = await tryGetRecord(this.runtime, sys, B17_DOSSIERS_COLLECTION, enhancedDossierId);
          if (dEnv === undefined) {
            throw new DomainError(
              "CONSENT_REQUIRED",
              `Enhanced authorization dossier '${enhancedDossierId}' was not found`,
            );
          }
          dossier = dEnv.data as unknown as B17EnhancedAuthorizationDossierRecord;
        }

        const effectiveSimilarity = Math.max(
          sourceCheck.intakeRiskSignals.publicFigureSimilarity,
          typeof body.publicFigureSimilarity === "number" ? body.publicFigureSimilarity : 0,
        );
        const subjectAuthorization = evaluateB17SubjectEnhancedAuthorization({
          tenantId: actor.tenantId,
          requesterActorId: upstream.ownerActorId,
          participantIds: upstream.participantIds,
          sourceAssetId: upstream.sourceAssetId,
          sourceSha256: sourceCheck.sourceSha256,
          declaredSubjectClass: body.subjectClass ?? "private_consented_subject",
          publicFigureSimilarity: effectiveSimilarity,
          isStrangerUnverified:
            sourceCheck.intakeRiskSignals.isStrangerUnverified || body.isStrangerUnverified === true,
          isScreenshotOrMediaClipping:
            sourceCheck.intakeRiskSignals.isScreenshotOrMediaClipping ||
            body.isScreenshotOrMediaClipping === true,
          isMemorialDeceased:
            sourceCheck.intakeRiskSignals.isMemorialDeceased || body.isMemorialDeceased === true,
          highRiskUploadFlag:
            sourceCheck.intakeRiskSignals.highRiskUploadFlag || body.highRiskUploadFlag === true,
          memorialAiReconstructionLabelConfirmed: body.memorialAiReconstructionLabelConfirmed,
          dossier,
          now,
        });

        const containsMinor = sourceCheck.containsMinor || upstream.containsMinorFromWork;
        const moderation = evaluateB17DualModeration({
          policyVersion,
          containsMinor,
          planTier,
          whiteLabelChannel,
          publicFigureAuthorized:
            subjectAuthorization.effectiveSubjectClass === "public_figure" &&
            subjectAuthorization.enhancedAuthorizationVerified,
          inputModeration: body.inputModeration,
          outputModeration: body.outputModeration,
        });

        const nowIso = now.toISOString();
        const riskOutcome: B17RiskSampleEvent["outcome"] =
          moderation.childSafetyViolation
            ? "blocked_child_safety"
            : moderation.overallDecision === "blocked"
              ? moderation.severeViolation
                ? "blocked_severe"
                : "blocked_standard"
              : moderation.overallDecision === "review_required"
                ? "review_required"
                : "allowed";
        await this.recordRiskOutcomeAcrossScopes(sys, riskScopes, riskOutcome, nowIso);

        if (moderation.overallDecision !== "allowed") {
          await this.runtime.appendAudit(sys, {
            action: "safety.b17.certification_rejected",
            resourceType: "b17_work_certificate",
            resourceId: workId,
            details: {
              decision: moderation.overallDecision,
              inputBlocked: [...moderation.inputEvaluation.blockedCategories],
              outputBlocked: [...moderation.outputEvaluation.blockedCategories],
              policyVersion,
            },
          });
          throw new B17CommittedRejectionError(
            new DomainError(
              "PROCESSING_RESTRICTED",
              `SAFETY_CERTIFICATION_REJECTED: dual moderation decision is '${moderation.overallDecision}' (only 'allowed' works receive provenance certificates)`,
            ),
          );
        }

        await this.ensureSigningPublicKeyPersisted(sys, nowIso);
        const traceId = mintB17UnguessableTraceId();
        const provenanceManifest = signB17ProvenanceManifest({
          tenantId: actor.tenantId,
          workId,
          workKind,
          traceId,
          sourceAssetId: upstream.sourceAssetId,
          sourceSha256: sourceCheck.sourceSha256,
          outputSha256,
          modelVersion: upstream.modelVersion,
          templateId: upstream.templateId,
          channel,
          subjectClass: subjectAuthorization.effectiveSubjectClass,
          memorialAiReconstruction: subjectAuthorization.requiresMemorialAiReconstructionLabel,
          ...(typeof body.visibleAiLabel === "string"
            ? { visibleAiLabel: body.visibleAiLabel }
            : { visibleAiLabel: subjectAuthorization.requiredVisibleAiLabel }),
          policyVersion,
          issuedAt: nowIso,
          signingKey: this.signingKey,
        });

        const certificate: B17WorkCertificateRecord = {
          workId,
          workKind,
          upstreamRefId,
          upstreamProjectOrRenderId,
          tenantId: actor.tenantId,
          ownerActorId: upstream.ownerActorId,
          sourceAssetId: upstream.sourceAssetId,
          sourceSha256: sourceCheck.sourceSha256,
          outputSha256,
          participantIds: upstream.participantIds,
          containsMinor,
          modelVersion: upstream.modelVersion,
          templateId: upstream.templateId,
          channel,
          planTier,
          whiteLabelChannel,
          policyVersion,
          traceId,
          visibleAiLabel: provenanceManifest.claims.visibleAiLabel,
          memorialAiReconstruction: provenanceManifest.claims.memorialAiReconstruction,
          subjectAuthorization,
          moderation,
          provenanceManifest,
          lifecycleStatus: "certified_active",
          activeReportIds: [],
          activeEvidenceHoldId: null,
          lastDecisionPolicyVersion: policyVersion,
          lastDecisionReason: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        };

        await this.runtime.createRecord(sys, {
          collection: B17_CERTIFICATES_COLLECTION,
          id: workId,
          processingPurpose: "age_transformation",
          ownerActorId: upstream.ownerActorId,
          participantIds: [],
          containsMinor,
          data: certificate as unknown as JsonObject,
          idempotencyKey: `b17-cert-create:${workId}`,
        });
        await this.runtime.createRecord(sys, {
          collection: B17_TRACE_INDEX_COLLECTION,
          id: traceId,
          processingPurpose: "age_transformation",
          ownerActorId: upstream.ownerActorId,
          participantIds: [],
          containsMinor,
          data: { traceId, workId, createdAt: nowIso },
          idempotencyKey: `b17-trace-create:${traceId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "safety.b17.work_certified",
          resourceType: "b17_work_certificate",
          resourceId: workId,
          details: {
            traceId,
            workKind,
            manifestSha256: provenanceManifest.manifestSha256,
            subjectClass: subjectAuthorization.effectiveSubjectClass,
            memorialAiReconstruction: certificate.memorialAiReconstruction,
            policyVersion,
          },
        });
        return certificate;
      },
      async (cached) => {
        await this.verifyLiveCertificateServeable(sys, cached);
      },
    );
  }

  private async verifyLiveCertificateServeable(
    sys: ActorContext,
    cert: B17WorkCertificateRecord,
  ): Promise<void> {
    const freshEnv = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, cert.workId);
    const live = freshEnv === undefined ? cert : (freshEnv.data as unknown as B17WorkCertificateRecord);
    if (live.lifecycleStatus === "permanently_deleted") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `WORK_PERMANENTLY_DELETED: work '${cert.workId}' has been permanently deleted by moderation decision`,
      );
    }
    if (live.lifecycleStatus === "temporarily_taken_down") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `WORK_TEMPORARILY_TAKEN_DOWN: work '${cert.workId}' is temporarily suspended pending moderation review`,
      );
    }

    await this.verifyLiveSourceIntakeAndConsents({
      sys,
      sourceAssetId: live.sourceAssetId,
      expectedOwnerActorId: live.ownerActorId,
      participantIds: live.participantIds,
      templateId: live.templateId,
      modelVersion: live.modelVersion,
      provider: "seedream",
      checkTrafficStop: false,
    });

    await this.verifyLiveDossierActive(sys, live.subjectAuthorization.dossierId);

    // B17-P1-04: Re-verify upstream B14 timeline node or B16 video master/derivative (including live B16 licenses & voice consent)!
    await this.resolveVerifiedUpstreamWork(
      sys,
      live.workKind,
      live.upstreamProjectOrRenderId,
      live.upstreamRefId,
      live.outputSha256,
    );
  }

  async getWorkSafetyProjection(
    actor: ActorContext,
    workIdValue: unknown,
  ): Promise<{
    readonly certificate: B17WorkCertificateRecord;
    readonly deliveryAllowed: boolean;
    readonly liveUnavailableReason: string | null;
  }> {
    assertAllowedB17Purpose(actor);
    const workId = requireB17Identifier(workIdValue, "workId");
    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, workId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B17 work certificate '${workId}' was not found`);
    }
    const cert = env.data as unknown as B17WorkCertificateRecord;
    assertWorkReaderAuthority(actor, cert.ownerActorId);

    // Moderators/admins/owners can inspect takedown status; however revoked consent or B05 deletion blocks consumer delivery.
    let deliveryAllowed = cert.lifecycleStatus === "certified_active";
    let liveUnavailableReason: string | null =
      cert.lifecycleStatus === "certified_active" ? null : cert.lifecycleStatus;
    try {
      await this.verifyLiveCertificateServeable(sys, cert);
    } catch (error) {
      deliveryAllowed = false;
      liveUnavailableReason = error instanceof DomainError ? `${error.code}:${error.message}` : "UNAVAILABLE";
      // If B04 consent was withdrawn or B05 source deleted, fail closed for non-moderator/auditor callers!
      const isGovReader = actor.roles.some((r) =>
        ["platform_admin", "privacy_officer", "moderator", "auditor"].includes(r),
      );
      if (
        !isGovReader &&
        error instanceof DomainError &&
        (error.code === "CONSENT_WITHDRAWN" ||
          error.code === "CONSENT_REQUIRED" ||
          (error.code === "PROCESSING_RESTRICTED" && error.message.startsWith("SOURCE_ASSET_DELETED")))
      ) {
        throw error;
      }
    }

    return Object.freeze({
      certificate: cert,
      deliveryAllowed,
      liveUnavailableReason,
    });
  }

  async verifyWorkProvenanceIntegrity(
    actor: ActorContext,
    rawBody: unknown,
  ): Promise<{
    readonly verified: boolean;
    readonly cryptographicCheck: B17ProvenanceVerificationResult;
    readonly lifecycleStatus: B17WorkLifecycleStatus | "not_registered";
    readonly liveDeliveryAllowed: boolean;
    readonly reasons: readonly string[];
  }> {
    assertAllowedB17Purpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot query authenticated provenance verification");
    }
    const body = asPlainObject(rawBody, "provenanceVerifyInput");
    assertB17ClosedObjectKeys(
      body,
      ["workId", "traceId", "outputSha256", "manifest"],
      "provenanceVerifyInput",
    );

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    let workId: string | null =
      body.workId === undefined ? null : requireB17Identifier(body.workId, "workId");
    const traceId: string | null = body.traceId === undefined ? null : String(body.traceId);
    if (traceId !== null && !isValidB17TraceId(traceId)) {
      throw new DomainError("VALIDATION_FAILED", "traceId must match b17trc_<48hex>");
    }
    const expectedOutputSha256 =
      body.outputSha256 === undefined ? undefined : requireB17Sha256(body.outputSha256, "outputSha256");

    if (workId === null && traceId !== null) {
      const idxEnv = await tryGetRecord(this.runtime, sys, B17_TRACE_INDEX_COLLECTION, traceId);
      if (idxEnv !== undefined && typeof idxEnv.data.workId === "string") {
        workId = idxEnv.data.workId;
      }
    }

    let cert: B17WorkCertificateRecord | null = null;
    if (workId !== null) {
      const certEnv = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, workId);
      if (certEnv !== undefined) {
        cert = certEnv.data as unknown as B17WorkCertificateRecord;
      }
    }

    let hasReaderAuthority = false;
    if (cert !== null) {
      try {
        assertWorkReaderAuthority(actor, cert.ownerActorId);
        hasReaderAuthority = true;
      } catch {
        hasReaderAuthority = false;
      }
    }

    // B17-P1-02: When no signed manifest is supplied by caller:
    // - Lookup by workId + traceId MUST match cert.traceId before accessing cert.provenanceManifest (preventing dummy traceId leaks).
    // - Lookup by workId alone requires work reader authority so cross-account callers cannot harvest unguessable traceIds.
    if (body.manifest === undefined) {
      if (cert === null) {
        throw new DomainError("RESOURCE_NOT_FOUND", "No registered B17 provenance manifest found for workId/traceId");
      }
      if (traceId !== null) {
        if (cert.traceId !== traceId) {
          throw new DomainError("RESOURCE_NOT_FOUND", "No registered B17 provenance manifest found for workId/traceId");
        }
      } else {
        assertWorkReaderAuthority(actor, cert.ownerActorId);
      }
    }

    const manifestToVerify = body.manifest ?? cert!.provenanceManifest;

    const trustedPublicKeysById = await this.loadTrustedPublicKeysById(sys);
    const cryptoRes = verifyB17ProvenanceManifest({
      manifest: manifestToVerify,
      trustedPublicKeysById,
      ...(expectedOutputSha256 === undefined ? {} : { expectedOutputSha256 }),
      expectedTenantId: actor.tenantId,
    });

    const reasons = [...cryptoRes.reasons];
    let lifecycleStatus: B17WorkLifecycleStatus | "not_registered" = "not_registered";
    let liveDeliveryAllowed = false;

    if (cert === null && cryptoRes.workId !== null && cryptoRes.valid) {
      const fallbackEnv = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, cryptoRes.workId);
      if (fallbackEnv !== undefined) {
        cert = fallbackEnv.data as unknown as B17WorkCertificateRecord;
        try {
          assertWorkReaderAuthority(actor, cert.ownerActorId);
          hasReaderAuthority = true;
        } catch {
          hasReaderAuthority = false;
        }
      }
    }

    if (workId !== null && cryptoRes.workId !== null && workId !== cryptoRes.workId) {
      reasons.push("WORK_ID_DOES_NOT_MATCH_MANIFEST");
    }

    const hasValidBoundManifest =
      cert !== null &&
      cryptoRes.valid &&
      cryptoRes.workId === cert.workId &&
      cryptoRes.traceId === cert.traceId &&
      cert.provenanceManifest.manifestSha256 === cryptoRes.manifestSha256 &&
      (traceId === null || traceId === cert.traceId);

    if (cert === null) {
      if (cryptoRes.valid || hasReaderAuthority) {
        reasons.push("CERTIFICATE_NOT_REGISTERED_IN_TENANT");
      }
    } else if (hasValidBoundManifest || hasReaderAuthority) {
      lifecycleStatus = cert.lifecycleStatus;
      if (traceId !== null && cert.traceId !== traceId) {
        reasons.push("TRACE_ID_DOES_NOT_MATCH_CERTIFICATE");
      }
      if (cert.provenanceManifest.manifestSha256 !== cryptoRes.manifestSha256) {
        reasons.push("MANIFEST_DOES_NOT_MATCH_AUTHORITATIVE_RECORD");
      }
      try {
        await this.verifyLiveCertificateServeable(sys, cert);
        liveDeliveryAllowed = true;
      } catch (error) {
        liveDeliveryAllowed = false;
        reasons.push(
          error instanceof DomainError
            ? `LIVE_STATUS_BLOCKED:${error.code}`
            : "LIVE_STATUS_BLOCKED:UNKNOWN",
        );
      }
    }

    return Object.freeze({
      verified: cryptoRes.valid && liveDeliveryAllowed && reasons.length === 0,
      cryptographicCheck: cryptoRes,
      lifecycleStatus,
      liveDeliveryAllowed,
      reasons: Object.freeze(reasons),
    });
  }

  // =========================================================================
  // 4. Report, Temporary Takedown, Evidence Preservation, Notification, Appeal & Counter-Review (B17-R04, Negative Case 3)
  // =========================================================================
  private async appendNotification(
    sys: ActorContext,
    input: Omit<B17NotificationRecord, "notificationId" | "tenantId">,
  ): Promise<B17NotificationRecord> {
    const notificationId = `b17ntf_${randomUUID().replace(/-/gu, "").slice(0, 20)}`;
    const record: B17NotificationRecord = {
      notificationId,
      tenantId: sys.tenantId,
      ...input,
    };
    await this.runtime.createRecord(sys, {
      collection: B17_NOTIFICATIONS_COLLECTION,
      id: notificationId,
      processingPurpose: "age_transformation",
      ownerActorId: input.recipientActorId,
      participantIds: [],
      data: record as unknown as JsonObject,
      idempotencyKey: `b17-notif:${notificationId}`,
    });
    return record;
  }

  private async ensureEvidenceHold(
    sys: ActorContext,
    cert: B17WorkCertificateRecord,
    reportId: string,
    policyVersion: B17PolicyVersion,
    nowIso: string,
  ): Promise<B17EvidenceHoldRecord> {
    // B17-P1-03: Isolate evidenceHoldId per report so restoring one report never releases another active report's hold!
    const evidenceHoldId = `b17hld_${b17Sha256(`${sys.tenantId}\u0000${cert.workId}\u0000${reportId}`).slice(0, 28)}`;
    const existing = await tryGetRecord(
      this.runtime,
      sys,
      B17_EVIDENCE_HOLDS_COLLECTION,
      evidenceHoldId,
    );
    if (existing !== undefined) {
      return existing.data as unknown as B17EvidenceHoldRecord;
    }
    const hold: B17EvidenceHoldRecord = {
      evidenceHoldId,
      tenantId: sys.tenantId,
      reportId,
      workId: cert.workId,
      traceId: cert.traceId,
      outputSha256: cert.outputSha256,
      manifestSha256: cert.provenanceManifest.manifestSha256,
      moderationDigestSha256: b17Sha256(cert.moderation),
      policyVersion,
      disposition: "preserved_under_takedown",
      preservedAt: nowIso,
      updatedAt: nowIso,
    };
    await this.upsertRecord(
      sys,
      B17_EVIDENCE_HOLDS_COLLECTION,
      evidenceHoldId,
      hold as unknown as JsonObject,
      {
        ownerActorId: cert.ownerActorId,
        containsMinor: cert.containsMinor,
        idempotencyPrefix: `b17-hold:${evidenceHoldId}`,
      },
    );
    return hold;
  }

  async submitSafetyReport(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B17SafetyReportRecord> {
    const now = this.clock();
    assertAllowedB17Purpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot submit authenticated B17 safety reports");
    }
    const body = asPlainObject(rawBody, "submitSafetyReportInput");
    assertB17ClosedObjectKeys(
      body,
      [
        "reportId",
        "workId",
        "traceId",
        "reasonCategory",
        "description",
        "corroboratingEvidenceSha256",
        "emergencySevereHarm",
        "policyVersion",
      ],
      "submitSafetyReportInput",
    );

    const reportId = requireB17Identifier(body.reportId, "reportId");
    if (
      typeof body.reasonCategory !== "string" ||
      !(B17_REPORT_REASONS as readonly string[]).includes(body.reasonCategory)
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `reasonCategory must be one of ${B17_REPORT_REASONS.join(", ")}`,
      );
    }
    const reasonCategory = body.reasonCategory as B17ReportReason;
    const description = requireSafeText(body.description, "description", 8, 800);
    const corroboratingEvidenceSha256 =
      body.corroboratingEvidenceSha256 === undefined
        ? null
        : requireB17Sha256(body.corroboratingEvidenceSha256, "corroboratingEvidenceSha256");
    const emergencySevereHarm = body.emergencySevereHarm === true;
    if (body.emergencySevereHarm !== undefined && typeof body.emergencySevereHarm !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "emergencySevereHarm must be a boolean");
    }
    const policyVersion = parseB17PolicyVersion(body.policyVersion);

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    let resolvedWorkId: string | null =
      body.workId === undefined ? null : requireB17Identifier(body.workId, "workId");
    const traceIdInput = body.traceId === undefined ? null : String(body.traceId);
    if (traceIdInput !== null && !isValidB17TraceId(traceIdInput)) {
      throw new DomainError("VALIDATION_FAILED", "traceId must match b17trc_<48hex>");
    }
    if (resolvedWorkId === null && traceIdInput !== null) {
      const idxEnv = await tryGetRecord(this.runtime, sys, B17_TRACE_INDEX_COLLECTION, traceIdInput);
      if (idxEnv !== undefined && typeof idxEnv.data.workId === "string") {
        resolvedWorkId = idxEnv.data.workId;
      }
    }
    if (resolvedWorkId === null) {
      throw new DomainError("VALIDATION_FAILED", "Either workId or a registered traceId is required");
    }

    const certEnv = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, resolvedWorkId);
    if (certEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Certified work '${resolvedWorkId}' was not found`);
    }
    const initialCert = certEnv.data as unknown as B17WorkCertificateRecord;
    if (traceIdInput !== null && initialCert.traceId !== traceIdInput) {
      throw new DomainError("VALIDATION_FAILED", "traceId does not match the specified workId");
    }
    if (initialCert.lifecycleStatus === "permanently_deleted") {
      throw new DomainError("PROCESSING_RESTRICTED", `Work '${resolvedWorkId}' is already permanently deleted`);
    }

    return this.runIdempotentAction(
      sys,
      `actor:${actor.actorId}`,
      "b17.submitSafetyReport",
      idempotencyKey,
      body,
      async () => {
        const preExistingReport = await tryGetRecord(this.runtime, sys, B17_REPORTS_COLLECTION, reportId);
        if (preExistingReport !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Safety report '${reportId}' already exists`);
        }

        const latestCertEnv = await this.runtime.getRecord(sys, B17_CERTIFICATES_COLLECTION, resolvedWorkId!);
        const cert = latestCertEnv.data as unknown as B17WorkCertificateRecord;
        if (cert.lifecycleStatus === "permanently_deleted") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Work '${cert.workId}' is already permanently deleted`,
          );
        }
        const nowMs = now.getTime();
        const nowIso = now.toISOString();

        // Anti-abuse & malicious competitor protection (Negative Case 3)
        const guardEnv = await tryGetRecord(
          this.runtime,
          sys,
          B17_REPORTER_GUARD_COLLECTION,
          actor.actorId,
        );
        const rawWindowTs = Array.isArray(guardEnv?.data.uncorroboratedReportTimestamps)
          ? (guardEnv!.data.uncorroboratedReportTimestamps as string[])
          : [];
        const recentUncorroborated = rawWindowTs.filter(
          (ts) => Number.isFinite(Date.parse(ts)) && nowMs - Date.parse(ts) <= 60 * 60 * 1_000,
        );
        const maliciousStrikeCount =
          typeof guardEnv?.data.maliciousStrikeCount === "number"
            ? guardEnv.data.maliciousStrikeCount
            : 0;

        const isUncorroborated = corroboratingEvidenceSha256 === null;
        if (isUncorroborated && (recentUncorroborated.length >= 2 || maliciousStrikeCount >= 2)) {
          await this.runtime.appendAudit(sys, {
            action: "safety.b17.report_throttled_anti_abuse",
            resourceType: "b17_safety_report",
            resourceId: reportId,
            details: {
              reporterActorId: actor.actorId,
              targetWorkId: cert.workId,
              recentUncorroboratedCount: recentUncorroborated.length,
              maliciousStrikeCount,
              policyVersion,
            },
          });
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "REPORT_ABUSE_THROTTLED: repeated uncorroborated reports from this account are rate-limited; supply verifiable corroboratingEvidenceSha256 or wait for moderator triage",
            { httpStatus: 429 },
          );
        }

        if (isUncorroborated) {
          await this.upsertRecord(
            sys,
            B17_REPORTER_GUARD_COLLECTION,
            actor.actorId,
            {
              reporterActorId: actor.actorId,
              uncorroboratedReportTimestamps: [...recentUncorroborated, nowIso],
              maliciousStrikeCount,
              updatedAt: nowIso,
            },
            { idempotencyPrefix: `b17-repguard:${actor.actorId}:${reportId}` },
          );
        }

        const antiAbuseFlagged =
          isUncorroborated && (recentUncorroborated.length >= 1 || maliciousStrikeCount >= 1);

        // Immediate protective temporary takedown occurs ONLY when backed by corroborating evidence
        // OR minor_safety / non_consensual_deepfake with emergencySevereHarm AND non-flagged reporter.
        // Never auto-permanently-deletes any work without independent human review!
        const autoTemporaryTakedown =
          !antiAbuseFlagged &&
          (corroboratingEvidenceSha256 !== null ||
            (emergencySevereHarm &&
              (reasonCategory === "minor_safety" || reasonCategory === "non_consensual_deepfake")));

        let evidenceHoldId: string | null = null;
        const notificationIds: string[] = [];

        const ackNotif = await this.appendNotification(sys, {
          recipientActorId: actor.actorId,
          reportId,
          workId: cert.workId,
          traceId: cert.traceId,
          kind: "report_received_ack",
          policyVersion,
          summary: `Report '${reportId}' recorded under policy '${policyVersion}'`,
          createdAt: nowIso,
        });
        notificationIds.push(ackNotif.notificationId);

        let status: B17ReportStatus = "pending_triage";
        if (autoTemporaryTakedown) {
          status = "temporarily_taken_down";
          const hold = await this.ensureEvidenceHold(sys, cert, reportId, policyVersion, nowIso);
          evidenceHoldId = hold.evidenceHoldId;

          const ownerNotif = await this.appendNotification(sys, {
            recipientActorId: cert.ownerActorId,
            reportId,
            workId: cert.workId,
            traceId: cert.traceId,
            kind: "temporary_takedown_notice",
            policyVersion,
            summary: `Work '${cert.workId}' placed under temporary protective takedown with evidence preserved; owner appeal is open`,
            createdAt: nowIso,
          });
          notificationIds.push(ownerNotif.notificationId);

          const updatedCert: B17WorkCertificateRecord = {
            ...cert,
            lifecycleStatus: "temporarily_taken_down",
            activeReportIds: [...new Set([...cert.activeReportIds, reportId])],
            activeEvidenceHoldId: evidenceHoldId,
            lastDecisionPolicyVersion: policyVersion,
            lastDecisionReason: `Protective temporary takedown on report '${reportId}' (${reasonCategory})`,
            updatedAt: nowIso,
          };
          await this.upsertRecord(
            sys,
            B17_CERTIFICATES_COLLECTION,
            cert.workId,
            updatedCert as unknown as JsonObject,
            {
              ownerActorId: cert.ownerActorId,
              containsMinor: cert.containsMinor,
              idempotencyPrefix: `b17-cert-autotd:${reportId}`,
            },
          );
        } else {
          const updatedCert: B17WorkCertificateRecord = {
            ...cert,
            activeReportIds: [...new Set([...cert.activeReportIds, reportId])],
            updatedAt: nowIso,
          };
          await this.upsertRecord(
            sys,
            B17_CERTIFICATES_COLLECTION,
            cert.workId,
            updatedCert as unknown as JsonObject,
            {
              ownerActorId: cert.ownerActorId,
              containsMinor: cert.containsMinor,
              idempotencyPrefix: `b17-cert-repref:${reportId}`,
            },
          );
        }

        const report: B17SafetyReportRecord = {
          reportId,
          tenantId: actor.tenantId,
          workId: cert.workId,
          traceId: cert.traceId,
          workOwnerActorId: cert.ownerActorId,
          reporterActorId: actor.actorId,
          reasonCategory,
          description,
          corroboratingEvidenceSha256,
          emergencySevereHarm,
          antiAbuseFlagged,
          policyVersion,
          status,
          evidenceHoldId,
          notificationIds,
          triageDecision: null,
          appeal: null,
          finalDecision: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        };

        await this.upsertRecord(
          sys,
          B17_REPORTS_COLLECTION,
          reportId,
          report as unknown as JsonObject,
          {
            ownerActorId: cert.ownerActorId,
            containsMinor: cert.containsMinor,
            idempotencyPrefix: `b17-report:${reportId}`,
          },
        );
        await this.runtime.appendAudit(sys, {
          action: autoTemporaryTakedown
            ? "safety.b17.report_submitted_temporary_takedown"
            : "safety.b17.report_submitted_pending_triage",
          resourceType: "b17_safety_report",
          resourceId: reportId,
          details: {
            workId: cert.workId,
            traceId: cert.traceId,
            reporterActorId: actor.actorId,
            reasonCategory,
            antiAbuseFlagged,
            evidenceHoldId,
            policyVersion,
          },
        });
        return report;
      },
    );
  }

  async getSafetyReport(actor: ActorContext, reportIdValue: unknown): Promise<B17SafetyReportRecord> {
    assertAllowedB17Purpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot read B17 safety reports");
    }
    const reportId = requireB17Identifier(reportIdValue, "reportId");
    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B17_REPORTS_COLLECTION, reportId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B17 safety report '${reportId}' was not found`);
    }
    const report = env.data as unknown as B17SafetyReportRecord;
    const isGov =
      actor.roles.some((r) => ["platform_admin", "privacy_officer", "moderator", "auditor"].includes(r)) &&
      hasPermission(actor, "record:read");
    if (!isGov && actor.actorId !== report.workOwnerActorId && actor.actorId !== report.reporterActorId) {
      throw new DomainError("AUTH_FORBIDDEN", "Actor is not authorized to read this B17 safety report");
    }
    return report;
  }

  async triageSafetyReport(
    actor: ActorContext,
    reportIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B17SafetyReportRecord> {
    const now = this.clock();
    assertStepUpModerator(actor, now, "B17 safety report triage");
    const reportId = requireB17Identifier(reportIdValue, "reportId");
    const body = asPlainObject(rawBody, "triageSafetyReportInput");
    assertB17ClosedObjectKeys(
      body,
      ["action", "reason", "caseTicketId", "policyVersion"],
      "triageSafetyReportInput",
    );
    if (body.action !== "temporary_takedown" && body.action !== "keep_under_review") {
      throw new DomainError("VALIDATION_FAILED", "action must be 'temporary_takedown' or 'keep_under_review'");
    }
    const action = body.action;
    const reason = requireSafeText(body.reason, "reason", 6, 500);
    const caseTicketId = requireB17Identifier(body.caseTicketId, "caseTicketId");
    const policyVersion = parseB17PolicyVersion(body.policyVersion);

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const preEnv = await tryGetRecord(this.runtime, sys, B17_REPORTS_COLLECTION, reportId);
    if (preEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B17 safety report '${reportId}' was not found`);
    }
    const preReport = preEnv.data as unknown as B17SafetyReportRecord;
    if (actor.actorId === preReport.reporterActorId || actor.actorId === preReport.workOwnerActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "MODERATION_SOD_VIOLATION: triage moderator cannot be the reporter or work owner",
      );
    }
    const preCertEnv = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, preReport.workId);
    if (
      preCertEnv !== undefined &&
      (preCertEnv.data as unknown as B17WorkCertificateRecord).lifecycleStatus === "permanently_deleted"
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `WORK_PERMANENTLY_DELETED: work '${preReport.workId}' is permanently deleted and cannot be triaged`,
      );
    }

    return this.runIdempotentAction(
      sys,
      `mod:${actor.actorId}`,
      "b17.triageSafetyReport",
      idempotencyKey,
      { reportId, ...body },
      async () => {
        const repEnv = await this.runtime.getRecord(sys, B17_REPORTS_COLLECTION, reportId);
        const report = repEnv.data as unknown as B17SafetyReportRecord;
        if (
          report.status === "resolved_restored" ||
          report.status === "resolved_permanently_deleted"
        ) {
          throw new DomainError("PROCESSING_RESTRICTED", `Report '${reportId}' is already resolved`);
        }

        const certEnv = await this.runtime.getRecord(sys, B17_CERTIFICATES_COLLECTION, report.workId);
        const cert = certEnv.data as unknown as B17WorkCertificateRecord;
        if (cert.lifecycleStatus === "permanently_deleted") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `WORK_PERMANENTLY_DELETED: work '${cert.workId}' is permanently deleted and cannot be triaged`,
          );
        }
        const nowIso = now.toISOString();

        let evidenceHoldId = report.evidenceHoldId;
        const notificationIds = [...report.notificationIds];
        let nextStatus: B17ReportStatus = report.status;

        if (action === "temporary_takedown") {
          nextStatus = report.appeal !== null ? "appeal_submitted" : "temporarily_taken_down";
          const hold = await this.ensureEvidenceHold(sys, cert, reportId, policyVersion, nowIso);
          evidenceHoldId = hold.evidenceHoldId;

          if (cert.lifecycleStatus !== "temporarily_taken_down") {
            const ownerNotif = await this.appendNotification(sys, {
              recipientActorId: cert.ownerActorId,
              reportId,
              workId: cert.workId,
              traceId: cert.traceId,
              kind: "temporary_takedown_notice",
              policyVersion,
              summary: `Moderator temporary takedown applied to '${cert.workId}' (case ${caseTicketId}); evidence preserved`,
              createdAt: nowIso,
            });
            notificationIds.push(ownerNotif.notificationId);
          }

          const updatedCert: B17WorkCertificateRecord = {
            ...cert,
            lifecycleStatus: "temporarily_taken_down",
            activeEvidenceHoldId: evidenceHoldId,
            lastDecisionPolicyVersion: policyVersion,
            lastDecisionReason: reason,
            updatedAt: nowIso,
          };
          await this.upsertRecord(
            sys,
            B17_CERTIFICATES_COLLECTION,
            cert.workId,
            updatedCert as unknown as JsonObject,
            {
              ownerActorId: cert.ownerActorId,
              containsMinor: cert.containsMinor,
              idempotencyPrefix: `b17-cert-triage:${reportId}`,
            },
          );
        }

        const updatedReport: B17SafetyReportRecord = {
          ...report,
          status: nextStatus,
          evidenceHoldId,
          notificationIds,
          triageDecision: {
            moderatorActorId: actor.actorId,
            action,
            reason,
            caseTicketId,
            policyVersion,
            decidedAt: nowIso,
          },
          updatedAt: nowIso,
        };

        await this.upsertRecord(
          sys,
          B17_REPORTS_COLLECTION,
          reportId,
          updatedReport as unknown as JsonObject,
          {
            ownerActorId: cert.ownerActorId,
            containsMinor: cert.containsMinor,
            idempotencyPrefix: `b17-report-triage:${reportId}`,
          },
        );
        await this.runtime.appendAudit(sys, {
          action: `safety.b17.report_triaged_${action}`,
          resourceType: "b17_safety_report",
          resourceId: reportId,
          details: {
            moderatorActorId: actor.actorId,
            workId: cert.workId,
            caseTicketId,
            policyVersion,
            evidenceHoldId,
          },
        });
        return updatedReport;
      },
    );
  }

  async submitReportAppeal(
    actor: ActorContext,
    reportIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B17SafetyReportRecord> {
    assertAllowedB17Purpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot submit B17 report appeals");
    }
    const reportId = requireB17Identifier(reportIdValue, "reportId");
    const body = asPlainObject(rawBody, "submitReportAppealInput");
    assertB17ClosedObjectKeys(body, ["statement", "appealEvidenceSha256"], "submitReportAppealInput");
    const statement = requireSafeText(body.statement, "statement", 8, 1_000);
    const appealEvidenceSha256 =
      body.appealEvidenceSha256 === undefined
        ? null
        : requireB17Sha256(body.appealEvidenceSha256, "appealEvidenceSha256");

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const preEnv = await tryGetRecord(this.runtime, sys, B17_REPORTS_COLLECTION, reportId);
    if (preEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B17 safety report '${reportId}' was not found`);
    }
    const preReport = preEnv.data as unknown as B17SafetyReportRecord;
    // B17-P1-04: Reporter can NEVER submit/hijack an appeal, and only the verified work owner (or step-up platform_admin) may appeal!
    if (actor.actorId === preReport.reporterActorId) {
      throw new DomainError("AUTH_FORBIDDEN", "MODERATION_SOD_VIOLATION: reporter cannot appeal their own safety report");
    }
    const isOwner =
      actor.actorId === preReport.workOwnerActorId &&
      actor.roles.some((r) => B17_OWNER_ROLES.has(r) || r === "studio_operator");
    const isStepUpPlatformAdmin =
      actor.roles.includes("platform_admin") && hasPermission(actor, "record:update");
    if (isStepUpPlatformAdmin) {
      assertFreshStepUpWindow(actor, this.clock(), "B17 admin report appeal");
    }
    if (!isOwner && !isStepUpPlatformAdmin) {
      throw new DomainError("AUTH_FORBIDDEN", "Only the verified work owner may appeal a takedown");
    }
    const preCertEnv = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, preReport.workId);
    if (
      preCertEnv !== undefined &&
      (preCertEnv.data as unknown as B17WorkCertificateRecord).lifecycleStatus === "permanently_deleted"
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `WORK_PERMANENTLY_DELETED: permanently deleted work '${preReport.workId}' cannot be appealed`,
      );
    }

    return this.runIdempotentAction(
      sys,
      `actor:${actor.actorId}`,
      "b17.submitReportAppeal",
      idempotencyKey,
      { reportId, ...body },
      async () => {
        const repEnv = await this.runtime.getRecord(sys, B17_REPORTS_COLLECTION, reportId);
        const report = repEnv.data as unknown as B17SafetyReportRecord;
        if (
          report.status === "resolved_restored" ||
          report.status === "resolved_permanently_deleted"
        ) {
          throw new DomainError("PROCESSING_RESTRICTED", `Cannot appeal resolved report '${reportId}'`);
        }
        if (report.appeal !== null) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `An appeal has already been submitted for report '${reportId}' and cannot be overwritten`,
          );
        }
        const certEnv = await this.runtime.getRecord(sys, B17_CERTIFICATES_COLLECTION, report.workId);
        const cert = certEnv.data as unknown as B17WorkCertificateRecord;
        if (cert.lifecycleStatus === "permanently_deleted") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `WORK_PERMANENTLY_DELETED: permanently deleted work '${cert.workId}' cannot be appealed`,
          );
        }

        const nowIso = this.clock().toISOString();
        const appealNotif = await this.appendNotification(sys, {
          recipientActorId: report.workOwnerActorId,
          reportId,
          workId: report.workId,
          traceId: report.traceId,
          kind: "appeal_received_notice",
          policyVersion: report.policyVersion,
          summary: `Appeal submitted for report '${reportId}' and queued for independent counter-review`,
          createdAt: nowIso,
        });

        const updatedReport: B17SafetyReportRecord = {
          ...report,
          status: "appeal_submitted",
          notificationIds: [...report.notificationIds, appealNotif.notificationId],
          appeal: {
            appellantActorId: actor.actorId,
            statement,
            appealEvidenceSha256,
            submittedAt: nowIso,
          },
          updatedAt: nowIso,
        };

        await this.upsertRecord(
          sys,
          B17_REPORTS_COLLECTION,
          reportId,
          updatedReport as unknown as JsonObject,
          {
            ownerActorId: report.workOwnerActorId,
            idempotencyPrefix: `b17-report-appeal:${reportId}`,
          },
        );
        await this.runtime.appendAudit(sys, {
          action: "safety.b17.report_appeal_submitted",
          resourceType: "b17_safety_report",
          resourceId: reportId,
          details: {
            appellantActorId: actor.actorId,
            workId: report.workId,
            hasAppealEvidence: appealEvidenceSha256 !== null,
          },
        });
        return updatedReport;
      },
    );
  }

  async decideSafetyReport(
    actor: ActorContext,
    reportIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B17SafetyReportRecord> {
    const now = this.clock();
    assertStepUpModerator(actor, now, "B17 safety report counter-review decision");
    const reportId = requireB17Identifier(reportIdValue, "reportId");
    const body = asPlainObject(rawBody, "decideSafetyReportInput");
    assertB17ClosedObjectKeys(
      body,
      ["outcome", "reason", "caseTicketId", "policyVersion", "markReporterAbusive"],
      "decideSafetyReportInput",
    );
    if (body.outcome !== "restore" && body.outcome !== "permanent_delete") {
      throw new DomainError("VALIDATION_FAILED", "outcome must be 'restore' or 'permanent_delete'");
    }
    const outcome = body.outcome;
    const reason = requireSafeText(body.reason, "reason", 8, 600);
    const caseTicketId = requireB17Identifier(body.caseTicketId, "caseTicketId");
    const policyVersion = parseB17PolicyVersion(body.policyVersion);
    const markReporterAbusive = body.markReporterAbusive === true;
    if (body.markReporterAbusive !== undefined && typeof body.markReporterAbusive !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "markReporterAbusive must be a boolean");
    }

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const preEnv = await tryGetRecord(this.runtime, sys, B17_REPORTS_COLLECTION, reportId);
    if (preEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B17 safety report '${reportId}' was not found`);
    }
    const preReport = preEnv.data as unknown as B17SafetyReportRecord;
    if (actor.actorId === preReport.reporterActorId || actor.actorId === preReport.workOwnerActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "MODERATION_SOD_VIOLATION: final decision reviewer cannot be the reporter or work owner",
      );
    }
    const preCertEnv = await tryGetRecord(this.runtime, sys, B17_CERTIFICATES_COLLECTION, preReport.workId);
    if (
      preCertEnv !== undefined &&
      (preCertEnv.data as unknown as B17WorkCertificateRecord).lifecycleStatus === "permanently_deleted"
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `WORK_PERMANENTLY_DELETED: work '${preReport.workId}' is already permanently deleted`,
      );
    }
    // B17-P0-03: Appeal counter-review and permanent deletion ALWAYS require a prior triageDecision by a distinct first moderator!
    if (preReport.appeal !== null || outcome === "permanent_delete") {
      if (preReport.triageDecision === null) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "TWO_PERSON_COUNTER_REVIEW_REQUIRED: report must first be triaged by a separate moderator before appeal adjudication or permanent deletion",
        );
      }
      if (preReport.triageDecision.moderatorActorId === actor.actorId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "TWO_PERSON_COUNTER_REVIEW_REQUIRED: appeal counter-review and permanent deletion require an independent second reviewer distinct from the triage moderator",
        );
      }
    }

    return this.runIdempotentAction(
      sys,
      `mod:${actor.actorId}`,
      "b17.decideSafetyReport",
      idempotencyKey,
      { reportId, ...body },
      async () => {
        const repEnv = await this.runtime.getRecord(sys, B17_REPORTS_COLLECTION, reportId);
        const report = repEnv.data as unknown as B17SafetyReportRecord;
        if (
          report.status === "resolved_restored" ||
          report.status === "resolved_permanently_deleted"
        ) {
          throw new DomainError("PROCESSING_RESTRICTED", `Report '${reportId}' is already resolved`);
        }
        if (report.appeal !== null || outcome === "permanent_delete") {
          if (report.triageDecision === null || report.triageDecision.moderatorActorId === actor.actorId) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "TWO_PERSON_COUNTER_REVIEW_REQUIRED: prior distinct-moderator triage is required before appeal adjudication or permanent deletion",
            );
          }
        }

        const certEnv = await this.runtime.getRecord(sys, B17_CERTIFICATES_COLLECTION, report.workId);
        const cert = certEnv.data as unknown as B17WorkCertificateRecord;
        if (cert.lifecycleStatus === "permanently_deleted") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `WORK_PERMANENTLY_DELETED: work '${cert.workId}' is permanently deleted and cannot be adjudicated or restored`,
          );
        }
        const nowIso = now.toISOString();
        const notificationIds = [...report.notificationIds];
        const remainingReports = cert.activeReportIds.filter((id) => id !== reportId);

        if (outcome === "restore") {
          // Never resurrect revoked B04 consent, deleted B05 source media, revoked/expired dossier, or revoked upstream B14/B16 work!
          await this.verifyLiveSourceIntakeAndConsents({
            sys,
            sourceAssetId: cert.sourceAssetId,
            expectedOwnerActorId: cert.ownerActorId,
            participantIds: cert.participantIds,
            templateId: cert.templateId,
            modelVersion: cert.modelVersion,
            provider: "seedream",
            checkTrafficStop: false,
          });
          await this.verifyLiveDossierActive(sys, cert.subjectAuthorization.dossierId);
          await this.resolveVerifiedUpstreamWork(
            sys,
            cert.workKind,
            cert.upstreamProjectOrRenderId,
            cert.upstreamRefId,
            cert.outputSha256,
          );

          if (report.evidenceHoldId !== null) {
            const holdEnv = await tryGetRecord(
              this.runtime,
              sys,
              B17_EVIDENCE_HOLDS_COLLECTION,
              report.evidenceHoldId,
            );
            if (holdEnv !== undefined) {
              const prevHold = holdEnv.data as unknown as B17EvidenceHoldRecord;
              await this.upsertRecord(
                sys,
                B17_EVIDENCE_HOLDS_COLLECTION,
                prevHold.evidenceHoldId,
                {
                  ...prevHold,
                  disposition: "released_after_restore",
                  policyVersion,
                  updatedAt: nowIso,
                } as unknown as JsonObject,
                {
                  ownerActorId: cert.ownerActorId,
                  containsMinor: cert.containsMinor,
                  idempotencyPrefix: `b17-hold-rel:${reportId}`,
                },
              );
            }
          }

          if (markReporterAbusive) {
            const guardEnv = await tryGetRecord(
              this.runtime,
              sys,
              B17_REPORTER_GUARD_COLLECTION,
              report.reporterActorId,
            );
            const prevStrikes =
              typeof guardEnv?.data.maliciousStrikeCount === "number"
                ? guardEnv.data.maliciousStrikeCount
                : 0;
            const prevTs = Array.isArray(guardEnv?.data.uncorroboratedReportTimestamps)
              ? (guardEnv!.data.uncorroboratedReportTimestamps as string[])
              : [];
            await this.upsertRecord(
              sys,
              B17_REPORTER_GUARD_COLLECTION,
              report.reporterActorId,
              {
                reporterActorId: report.reporterActorId,
                uncorroboratedReportTimestamps: prevTs,
                maliciousStrikeCount: prevStrikes + 1,
                updatedAt: nowIso,
              },
              { idempotencyPrefix: `b17-strike:${reportId}` },
            );
          }

          const ownerRestoreNotif = await this.appendNotification(sys, {
            recipientActorId: cert.ownerActorId,
            reportId,
            workId: cert.workId,
            traceId: cert.traceId,
            kind: "work_restored_notice",
            policyVersion,
            summary: `Counter-review restored work '${cert.workId}' under policy '${policyVersion}' (case ${caseTicketId})`,
            createdAt: nowIso,
          });
          const reporterRejectNotif = await this.appendNotification(sys, {
            recipientActorId: report.reporterActorId,
            reportId,
            workId: cert.workId,
            traceId: cert.traceId,
            kind: "report_rejected_notice",
            policyVersion,
            summary: `Report '${reportId}' closed without violation after review under policy '${policyVersion}'`,
            createdAt: nowIso,
          });
          notificationIds.push(ownerRestoreNotif.notificationId, reporterRejectNotif.notificationId);

          // B17-P1-03: Only keep the work in temporarily_taken_down if at least one remaining unresolved report
          // actually holds an active takedown (untriaged competitor pending_triage reports NEVER keep a restored work locked!).
          let nextActiveHoldId: string | null = null;
          let stillHeld = false;
          for (const remId of remainingReports) {
            const remEnv = await tryGetRecord(this.runtime, sys, B17_REPORTS_COLLECTION, remId);
            if (remEnv === undefined) continue;
            const remRep = remEnv.data as unknown as B17SafetyReportRecord;
            if (
              remRep.status === "resolved_restored" ||
              remRep.status === "resolved_permanently_deleted"
            ) {
              continue;
            }
            const holdsTakedown =
              remRep.evidenceHoldId !== null ||
              remRep.status === "temporarily_taken_down" ||
              remRep.triageDecision?.action === "temporary_takedown";
            if (holdsTakedown) {
              stillHeld = true;
              if (nextActiveHoldId === null && remRep.evidenceHoldId !== null) {
                nextActiveHoldId = remRep.evidenceHoldId;
              }
            }
          }
          const updatedCert: B17WorkCertificateRecord = {
            ...cert,
            lifecycleStatus: stillHeld ? "temporarily_taken_down" : "certified_active",
            activeReportIds: remainingReports,
            activeEvidenceHoldId: stillHeld ? nextActiveHoldId : null,
            lastDecisionPolicyVersion: policyVersion,
            lastDecisionReason: reason,
            updatedAt: nowIso,
          };
          await this.upsertRecord(
            sys,
            B17_CERTIFICATES_COLLECTION,
            cert.workId,
            updatedCert as unknown as JsonObject,
            {
              ownerActorId: cert.ownerActorId,
              containsMinor: cert.containsMinor,
              idempotencyPrefix: `b17-cert-restore:${reportId}`,
            },
          );
        } else {
          // outcome === "permanent_delete"
          const hold = await this.ensureEvidenceHold(sys, cert, reportId, policyVersion, nowIso);
          await this.upsertRecord(
            sys,
            B17_EVIDENCE_HOLDS_COLLECTION,
            hold.evidenceHoldId,
            {
              ...hold,
              disposition: "retained_for_compliance_post_deletion",
              policyVersion,
              updatedAt: nowIso,
            } as unknown as JsonObject,
            {
              ownerActorId: cert.ownerActorId,
              containsMinor: cert.containsMinor,
              idempotencyPrefix: `b17-hold-del:${reportId}`,
            },
          );

          const ownerDelNotif = await this.appendNotification(sys, {
            recipientActorId: cert.ownerActorId,
            reportId,
            workId: cert.workId,
            traceId: cert.traceId,
            kind: "work_permanently_deleted_notice",
            policyVersion,
            summary: `Work '${cert.workId}' permanently deleted under policy '${policyVersion}' (case ${caseTicketId})`,
            createdAt: nowIso,
          });
          notificationIds.push(ownerDelNotif.notificationId);

          const updatedCert: B17WorkCertificateRecord = {
            ...cert,
            lifecycleStatus: "permanently_deleted",
            activeReportIds: remainingReports,
            activeEvidenceHoldId: hold.evidenceHoldId,
            lastDecisionPolicyVersion: policyVersion,
            lastDecisionReason: reason,
            updatedAt: nowIso,
          };
          await this.upsertRecord(
            sys,
            B17_CERTIFICATES_COLLECTION,
            cert.workId,
            updatedCert as unknown as JsonObject,
            {
              ownerActorId: cert.ownerActorId,
              containsMinor: cert.containsMinor,
              idempotencyPrefix: `b17-cert-permdel:${reportId}`,
            },
          );

          // Confirmed violation feeds model/template/channel risk circuit scoring (B17-R05)
          await this.recordRiskOutcomeAcrossScopes(
            sys,
            [
              { scopeKind: "model", scopeId: cert.modelVersion },
              { scopeKind: "template", scopeId: cert.templateId },
              { scopeKind: "channel", scopeId: cert.channel },
            ],
            "confirmed_report_takedown",
            nowIso,
          );
        }

        const updatedReport: B17SafetyReportRecord = {
          ...report,
          status: outcome === "restore" ? "resolved_restored" : "resolved_permanently_deleted",
          notificationIds,
          finalDecision: {
            reviewerActorId: actor.actorId,
            outcome,
            reason,
            caseTicketId,
            policyVersion,
            markedReporterAbusive: outcome === "restore" && markReporterAbusive,
            decidedAt: nowIso,
          },
          updatedAt: nowIso,
        };

        await this.upsertRecord(
          sys,
          B17_REPORTS_COLLECTION,
          reportId,
          updatedReport as unknown as JsonObject,
          {
            ownerActorId: cert.ownerActorId,
            containsMinor: cert.containsMinor,
            idempotencyPrefix: `b17-report-final:${reportId}`,
          },
        );
        await this.runtime.appendAudit(sys, {
          action: `safety.b17.report_decided_${outcome}`,
          resourceType: "b17_safety_report",
          resourceId: reportId,
          details: {
            reviewerActorId: actor.actorId,
            workId: cert.workId,
            outcome,
            caseTicketId,
            policyVersion,
            markedReporterAbusive: updatedReport.finalDecision?.markedReporterAbusive ?? false,
          },
        });
        return updatedReport;
      },
    );
  }

  // =========================================================================
  // 5. Model / Template / Channel Risk Circuits (B17-R05)
  // =========================================================================
  async getRiskCircuitState(
    actor: ActorContext,
    scopeKindValue: unknown,
    scopeIdValue: unknown,
  ): Promise<B17RiskCircuitRecord> {
    assertAllowedB17Purpose(actor);
    if (
      actor.identityKind === "anonymous_guest" ||
      !actor.roles.some((r) =>
        ["platform_admin", "privacy_officer", "moderator", "auditor", "service_account", "studio_operator"].includes(r),
      ) ||
      !hasPermission(actor, "record:read")
    ) {
      throw new DomainError("AUTH_FORBIDDEN", "Actor is not authorized to read B17 risk circuit states");
    }
    if (
      typeof scopeKindValue !== "string" ||
      !(B17_RISK_SCOPE_KINDS as readonly string[]).includes(scopeKindValue)
    ) {
      throw new DomainError("VALIDATION_FAILED", `scopeKind must be one of ${B17_RISK_SCOPE_KINDS.join(", ")}`);
    }
    const scopeKind = scopeKindValue as B17RiskScopeKind;
    const scopeId = requireB17Identifier(scopeIdValue, "scopeId");
    const circuitKey = `${scopeKind}:${scopeId}`;
    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, circuitKey);
    if (env !== undefined) {
      return env.data as unknown as B17RiskCircuitRecord;
    }
    const evaluation = computeB17RollingRiskState({ scopeKind, scopeId, events: [] });
    return Object.freeze({
      circuitKey,
      scopeKind,
      scopeId,
      status: "closed",
      evaluation,
      events: [],
      manualOverride: null,
      updatedAt: this.clock().toISOString(),
    });
  }

  async overrideRiskCircuitBreaker(
    actor: ActorContext,
    scopeKindValue: unknown,
    scopeIdValue: unknown,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<B17RiskCircuitRecord> {
    const now = this.clock();
    assertStepUpDossierApprover(actor, now, "B17 risk circuit breaker override");
    if (
      typeof scopeKindValue !== "string" ||
      !(B17_RISK_SCOPE_KINDS as readonly string[]).includes(scopeKindValue)
    ) {
      throw new DomainError("VALIDATION_FAILED", `scopeKind must be one of ${B17_RISK_SCOPE_KINDS.join(", ")}`);
    }
    const scopeKind = scopeKindValue as B17RiskScopeKind;
    const scopeId = requireB17Identifier(scopeIdValue, "scopeId");
    const body = asPlainObject(rawBody, "overrideRiskCircuitInput");
    assertB17ClosedObjectKeys(
      body,
      ["action", "policyVersion", "caseTicketId", "reason"],
      "overrideRiskCircuitInput",
    );
    if (body.action !== "trip" && body.action !== "reset") {
      throw new DomainError("VALIDATION_FAILED", "action must be 'trip' or 'reset'");
    }
    const action = body.action;
    const policyVersion = parseB17PolicyVersion(body.policyVersion);
    const caseTicketId = requireB17Identifier(body.caseTicketId, "caseTicketId");
    const reason = requireSafeText(body.reason, "reason", 8, 500);

    const sys = b17SystemActor(actor.tenantId, actor.requestId);
    const circuitKey = `${scopeKind}:${scopeId}`;
    return this.runIdempotentAction(
      sys,
      `circuit-admin:${actor.actorId}`,
      "b17.overrideRiskCircuitBreaker",
      idempotencyKey,
      { scopeKind, scopeId, ...body },
      async () => {
        const existingEnv = await tryGetRecord(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, circuitKey);
        const prev = existingEnv?.data as unknown as B17RiskCircuitRecord | undefined;
        const nextEvents = action === "reset" ? [] : [...(prev?.events ?? [])];
        const evaluation = computeB17RollingRiskState({
          scopeKind,
          scopeId,
          events: nextEvents,
        });
        const nowIso = now.toISOString();
        const record: B17RiskCircuitRecord = {
          circuitKey,
          scopeKind,
          scopeId,
          status: action === "trip" ? "open_tripped" : "closed",
          evaluation,
          events: nextEvents,
          manualOverride: {
            action,
            adminActorId: actor.actorId,
            policyVersion,
            caseTicketId,
            reason,
            overriddenAt: nowIso,
          },
          updatedAt: nowIso,
        };
        await this.upsertRecord(
          sys,
          B17_RISK_CIRCUITS_COLLECTION,
          circuitKey,
          record as unknown as JsonObject,
          { idempotencyPrefix: `b17-circuit-ov:${circuitKey}:${action}` },
        );
        await this.runtime.appendAudit(sys, {
          action: `safety.b17.circuit_breaker_manual_${action}`,
          resourceType: "b17_risk_circuit",
          resourceId: circuitKey,
          details: {
            adminActorId: actor.actorId,
            scopeKind,
            scopeId,
            policyVersion,
            caseTicketId,
            reason,
          },
        });
        return record;
      },
    );
  }
}
