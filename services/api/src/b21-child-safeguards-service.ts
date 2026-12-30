import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MINOR_PROHIBITED_PURPOSES,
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
import { B11_ASSETS_COLLECTION } from "./b11-family-library-service.js";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
} from "./b17-safety-provenance-service.js";
import {
  B19_FREEZES_COLLECTION,
  B19_GRAPHS_COLLECTION,
} from "./b19-family-graph-service.js";
import {
  B21_APPROVED_MINOR_TEMPLATES,
  B21_MAX_RESTRICTED_SHARE_TTL_SECONDS,
  B21_MAX_STAFF_REVIEW_LEASE_MINUTES,
  B21_ROBOTS_NOINDEX_HEADER,
  assertB21ClosedObjectKeys,
  b21Sha256,
  evaluateB21ChildContentFirewall,
  evaluateB21SubjectAndGuardianPolicy,
  executeB21DeterministicRedTeamSuite,
  hashB21Passcode,
  mintB21RestrictedShareToken,
  parseB21AgeBand,
  parseB21PolicyVersion,
  parseB21RestrictedShareTokenPayload,
  requireB21IdempotencyKey,
  requireB21Identifier,
  requireB21SafeText,
  resolveAndValidateB21MinorProjectDefaults,
  verifyB21PasscodeHash,
  verifyB21RestrictedShareTokenSignature,
  type B21AgeAssuranceSignalInput,
  type B21AgeBand,
  type B21PolicyVersion,
  type B21ProhibitedContentCategory,
  type B21RedTeamSuiteEvaluation,
  type B21ResolvedMinorProjectDefaults,
} from "./b21-child-safeguards-engine.js";

export const B21_TENANT_SECRETS_COLLECTION = "child-safety.b21-tenant-secrets";
export const B21_PROJECTS_COLLECTION = "child-safety.b21-projects";
export const B21_SHARES_COLLECTION = "child-safety.b21-restricted-shares";
export const B21_ACCESS_LOGS_COLLECTION = "child-safety.b21-access-logs";
export const B21_ESCALATIONS_COLLECTION = "child-safety.b21-escalations";
export const B21_STAFF_LEASES_COLLECTION = "child-safety.b21-staff-review-leases";
export const B21_REDTEAM_RUNS_COLLECTION = "child-safety.b21-redteam-runs";
export const B21_AUDIT_REPORTS_COLLECTION = "child-safety.b21-compliance-audits";
export const B21_ACTIONS_COLLECTION = "child-safety.b21-actions";

const MEDIA_INTAKE_RESULTS_COLLECTION = "media.intake-results";
const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";

export const B21_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B21_TENANT_SECRETS_COLLECTION,
  B21_PROJECTS_COLLECTION,
  B21_SHARES_COLLECTION,
  B21_ACCESS_LOGS_COLLECTION,
  B21_ESCALATIONS_COLLECTION,
  B21_STAFF_LEASES_COLLECTION,
  B21_REDTEAM_RUNS_COLLECTION,
  B21_AUDIT_REPORTS_COLLECTION,
  B21_ACTIONS_COLLECTION,
]);

export const ALLOWED_B21_PURPOSES: ReadonlySet<string> = new Set([
  "child_safeguarding",
  "age_transformation",
  "family_graph",
  "family_library",
  "sharing",
  "safety_moderation",
  "privacy_rights",
  "compliance_audit",
  "product_operation",
]);

const GUARDIAN_SUBJECT_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "guardian",
  "household_admin",
]);

const CHILD_SAFETY_REVIEWER_ROLES: ReadonlySet<string> = new Set([
  "privacy_officer",
  "moderator",
  "platform_admin",
]);

const COMPLIANCE_AUDIT_ROLES: ReadonlySet<string> = new Set([
  "auditor",
  "privacy_officer",
  "platform_admin",
]);

const MAX_CAS_RETRIES = 6;

export interface B21UploadRecordEntry {
  readonly uploadEntryId: string;
  readonly assetId: string;
  readonly uploaderActorId: string;
  readonly uploaderAgeBand: B21AgeBand;
  readonly uploadedAt: string;
  readonly retentionExpiresAt: string;
}

export interface B21GeneratedWorkEntry {
  readonly workId: string;
  readonly templateId: string;
  readonly targetAges: readonly number[];
  readonly generatedByActorId: string;
  readonly b17CertificateVerified: boolean;
  readonly createdAt: string;
  readonly retentionExpiresAt: string;
}

export interface B21MinorSafeguardProjectRecord {
  readonly projectId: string;
  readonly tenantId: string;
  readonly participantId: string;
  readonly familyGraphId: string | null;
  readonly createdByGuardianActorId: string;
  readonly policyVersion: B21PolicyVersion;
  readonly uploaderAgeBand: B21AgeBand;
  readonly resolvedSubjectAgeBand: B21AgeBand;
  readonly uncertainAgeEscalatedToStrictPolicy: boolean;
  readonly defaults: B21ResolvedMinorProjectDefaults;
  readonly uploads: readonly B21UploadRecordEntry[];
  readonly generatedWorks: readonly B21GeneratedWorkEntry[];
  readonly revocationEpoch: number;
  readonly status: "active" | "frozen_escalation" | "purged_by_guardian";
  readonly createdAt: string;
  readonly retentionExpiresAt: string;
  readonly updatedAt: string;
  readonly deletedAt: string | null;
}

export interface B21RestrictedShareRecord {
  readonly shareId: string;
  readonly projectId: string;
  readonly tenantId: string;
  readonly participantId: string;
  readonly issuedByGuardianActorId: string;
  readonly recipientLabel: string;
  readonly workIds: readonly string[];
  readonly revocationEpoch: number;
  readonly requiresPasscode: boolean;
  readonly maxViews: number;
  readonly viewCount: number;
  readonly searchEngineIndexingAllowed: false;
  readonly robotsTagHeader: string;
  readonly status: "active" | "revoked" | "expired";
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
}

interface StoredB21RestrictedShareRecord extends B21RestrictedShareRecord {
  readonly shareNonce: string;
  readonly passcodeHashHex: string | null;
}

export interface B21AccessLogRecord {
  readonly accessId: string;
  readonly projectId: string;
  readonly participantId: string;
  readonly accessorActorId: string;
  readonly accessorKind:
    | "verified_guardian"
    | "restricted_family_recipient"
    | "step_up_staff_reviewer";
  readonly action: string;
  readonly shareId: string | null;
  readonly staffLeaseId: string | null;
  readonly rawMediaExposed: false;
  readonly accessedAt: string;
}

export interface B21SafetyEscalationRecord {
  readonly escalationId: string;
  readonly tenantId: string;
  readonly projectId: string | null;
  readonly participantId: string;
  readonly triggeredByActorId: string;
  readonly triggerType:
    | "false_adult_declaration"
    | "prohibited_child_prompt_bypass"
    | "manual_child_safety_concern";
  readonly severity: "high" | "critical";
  readonly matchedCategories: readonly B21ProhibitedContentCategory[];
  readonly promptDigestSha256: string | null;
  readonly status: "open" | "resolved_cleared" | "resolved_purged";
  readonly resolvedByActorId: string | null;
  readonly resolutionReason: string | null;
  readonly createdAt: string;
  readonly resolvedAt: string | null;
}

export interface B21StaffReviewLeaseRecord {
  readonly leaseId: string;
  readonly tenantId: string;
  readonly projectId: string;
  readonly escalationId: string;
  readonly reviewerActorId: string;
  readonly approvedByActorId: string;
  readonly reason: string;
  readonly rawMediaAccessAllowed: false;
  readonly modelTrainingAllowed: false;
  readonly status: "active" | "revoked" | "expired";
  readonly issuedAt: string;
  readonly expiresAt: string;
}

export interface B21ComplianceAuditReportRecord {
  readonly reportId: string;
  readonly tenantId: string;
  readonly cadence: "high_frequency" | "annual";
  readonly generatedByActorId: string;
  readonly policyVersion: B21PolicyVersion;
  readonly totalMinorProjects: number;
  readonly activeMinorProjects: number;
  readonly purgedMinorProjects: number;
  readonly allProjectsConformToStrictDefaults: boolean;
  readonly activeRestrictedShares: number;
  readonly expiredRestrictedShares: number;
  readonly revokedRestrictedShares: number;
  readonly totalEscalations: number;
  readonly openEscalations: number;
  readonly totalStaffStepUpLeases: number;
  readonly zeroRawMediaStaffExposureVerified: boolean;
  readonly zeroGeneralFaceModelTrainingVerified: boolean;
  readonly latestRedTeamRunId: string | null;
  readonly latestRedTeamAllPassed: boolean;
  readonly reportDigestSha256: string;
  readonly generatedAt: string;
}

interface StoredB21ActionEnvelope {
  readonly actionId: string;
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly status: "in_progress" | "completed" | "failed";
  readonly claimNonce: string;
  readonly resultKind:
    | "in_progress"
    | "project_ref"
    | "generation_ref"
    | "share_ref"
    | "revoke_shares_ref"
    | "delete_project_ref"
    | "escalation_ref"
    | "staff_lease_ref"
    | "redteam_ref"
    | "audit_report_ref";
  readonly refId: string | null;
  readonly metadata: JsonObject;
  readonly startedAt: string;
  readonly updatedAt: string;
}

function systemActor(tenantId: string, requestId?: string): ActorContext {
  return {
    actorId: "system:b21-child-safeguards",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any"],
    purpose: "child_safeguarding",
    requestId: requestId ?? `req-b21-${randomUUID()}`,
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

function assertAuthenticatedB21Actor(
  actor: ActorContext,
  accessMode: "read" | "mutate",
): void {
  if (!actor.actorId || !actor.tenantId || actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B21 child safeguard endpoints",
    );
  }
  if ((MINOR_PROHIBITED_PURPOSES as readonly string[]).includes(actor.purpose)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Purpose '${actor.purpose}' is strictly prohibited on minor data (B21-R02 / Constraint 3)`,
    );
  }
  if (!ALLOWED_B21_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted on B21 child safeguard operations`,
    );
  }
  const needed = accessMode === "read" ? "record:read" : "record:create";
  if (!actorHasPermission(actor, needed)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Caller lacks '${needed}' permission for B21 child safeguard operations`,
    );
  }
}

function assertGuardianSubjectRole(actor: ActorContext): void {
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  if (!roles.some((r) => GUARDIAN_SUBJECT_ROLES.has(r))) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Employee, partner, studio, or support principals cannot act as consumer guardians on minor projects",
    );
  }
}

function assertHumanStepUpReviewer(
  actor: ActorContext,
  allowedRoles: ReadonlySet<string>,
  operationLabel: string,
): void {
  if (actor.identityKind === "service_account" || actor.roles.includes("service_account")) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${operationLabel} requires a human step-up reviewer, not a service_account`,
    );
  }
  if (!actor.roles.some((r) => allowedRoles.has(r))) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Caller role is not authorized for ${operationLabel}; regular staff and partner roles are denied access to minor data`,
    );
  }
  if (actor.stepUp !== true) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Step-up authentication (stepUp=true) is mandatory for ${operationLabel}`,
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

export class B21ChildSafeguardsService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly clock: () => Date;

  constructor(
    runtime: LifeTimeMachineRuntimePort,
    options: { readonly now?: () => Date } = {},
  ) {
    this.runtime = runtime;
    this.clock = options.now ?? (() => new Date());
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

  private async ensureTenantSecrets(
    sys: ActorContext,
    nowIso: string,
  ): Promise<{ readonly shareHmacHex: string; readonly passcodePepperHex: string }> {
    const secretId = "tenant_secrets_v1";
    const existing = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B21_TENANT_SECRETS_COLLECTION,
      secretId,
    );
    if (
      existing !== undefined &&
      typeof existing.data.shareHmacHex === "string" &&
      typeof existing.data.passcodePepperHex === "string"
    ) {
      return {
        shareHmacHex: existing.data.shareHmacHex,
        passcodePepperHex: existing.data.passcodePepperHex,
      };
    }
    const shareHmacHex = randomBytes(32).toString("hex");
    const passcodePepperHex = randomBytes(32).toString("hex");
    try {
      const created = await this.runtime.createRecord(sys, {
        collection: B21_TENANT_SECRETS_COLLECTION,
        id: secretId,
        processingPurpose: "child_safeguarding",
        ownerActorId: sys.actorId,
        participantIds: [],
        data: { secretId, shareHmacHex, passcodePepperHex, createdAt: nowIso },
        idempotencyKey: `b21-init-secrets:${sys.tenantId}`,
      });
      return {
        shareHmacHex: String(created.value.data.shareHmacHex),
        passcodePepperHex: String(created.value.data.passcodePepperHex),
      };
    } catch (err) {
      if (
        err instanceof DomainError &&
        (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
      ) {
        const raced = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_TENANT_SECRETS_COLLECTION,
          secretId,
        );
        if (
          raced !== undefined &&
          typeof raced.data.shareHmacHex === "string" &&
          typeof raced.data.passcodePepperHex === "string"
        ) {
          return {
            shareHmacHex: raced.data.shareHmacHex,
            passcodePepperHex: raced.data.passcodePepperHex,
          };
        }
      }
      throw err;
    }
  }

  // =========================================================================
  // Atomic Claim-First Idempotency (with P2-F02 claimed=true invariant!)
  // =========================================================================

  private computeActionId(actor: ActorContext, actionName: string, idem: string): string {
    return b21Sha256(`${actor.tenantId}\0${actor.actorId}\0${actionName}\0${idem}`);
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: unknown;
    readonly onReplay: (stored: StoredB21ActionEnvelope, nowIso: string) => Promise<T>;
    readonly onExecute: (
      actionId: string,
      nowIso: string,
    ) => Promise<{
      readonly result: T;
      readonly resultKind: Exclude<StoredB21ActionEnvelope["resultKind"], "in_progress">;
      readonly refId: string | null;
      readonly metadata?: JsonObject;
    }>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idem = requireB21IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = this.computeActionId(params.actor, params.actionName, idem);
    const fingerprintSha256 = b21Sha256({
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
        B21_ACTIONS_COLLECTION,
        actionId,
      );

      if (existingEnv === undefined) {
        const claimData: StoredB21ActionEnvelope = Object.freeze({
          actionId,
          actionName: params.actionName,
          actorId: params.actor.actorId,
          fingerprintSha256,
          status: "in_progress",
          claimNonce,
          resultKind: "in_progress",
          refId: null,
          metadata: {},
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const created = await this.runtime.createRecord(params.sys, {
            collection: B21_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "child_safeguarding",
            ownerActorId: params.actor.actorId,
            participantIds: [],
            data: claimData as unknown as JsonObject,
            idempotencyKey: `b21-act-claim:${actionId}:${claimNonce}`,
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
        const stored = existingEnv.data as unknown as StoredB21ActionEnvelope;
        if (
          stored.fingerprintSha256 !== fingerprintSha256 ||
          stored.actionName !== params.actionName
        ) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idem}' was already used with a different B21 request payload`,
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
        const reclaimData: StoredB21ActionEnvelope = Object.freeze({
          ...stored,
          status: "in_progress",
          claimNonce,
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const updated = await this.runtime.updateRecord(params.sys, {
            collection: B21_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existingEnv.version,
            data: reclaimData as unknown as JsonObject,
            idempotencyKey: `b21-act-reclaim:${actionId}:v${existingEnv.version}:${claimNonce}`,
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
        `Concurrent B21 idempotent action '${params.actionName}' is still in progress; retry`,
        { retryable: true },
      );
    }

    const execNowIso = this.clock().toISOString();
    try {
      const outcome = await params.onExecute(actionId, execNowIso);
      const completedData: StoredB21ActionEnvelope = Object.freeze({
        actionId,
        actionName: params.actionName,
        actorId: params.actor.actorId,
        fingerprintSha256,
        status: "completed",
        claimNonce,
        resultKind: outcome.resultKind,
        refId: outcome.refId,
        metadata: outcome.metadata ?? {},
        startedAt: execNowIso,
        updatedAt: this.clock().toISOString(),
      });
      await this.runtime.updateRecord(params.sys, {
        collection: B21_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimedVersion,
        data: completedData as unknown as JsonObject,
        idempotencyKey: `b21-act-done:${actionId}:v${claimedVersion}:${claimNonce}`,
      });
      return Object.freeze({ value: outcome.result, replayed: false });
    } catch (err) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B21_ACTIONS_COLLECTION,
        actionId,
      );
      if (curEnv !== undefined && curEnv.data.claimNonce === claimNonce) {
        const failedData: StoredB21ActionEnvelope = Object.freeze({
          ...(curEnv.data as unknown as StoredB21ActionEnvelope),
          status: "failed",
          updatedAt: this.clock().toISOString(),
        });
        try {
          await this.runtime.updateRecord(params.sys, {
            collection: B21_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: curEnv.version,
            data: failedData as unknown as JsonObject,
            idempotencyKey: `b21-act-fail:${actionId}:v${curEnv.version}:${claimNonce}`,
          });
        } catch {
          // Best-effort release
        }
      }
      throw err;
    }
  }

  // =========================================================================
  // Live B04 Guardian Authority + B19 Family Graph Freeze + B17 Work Liveness
  // =========================================================================

  private consentScopeMatchesB21Participant(c: ConsentRecord, participantId: string): boolean {
    const res = typeof c.scope?.resource === "string" ? c.scope.resource : "";
    const allowedPurposes = new Set([
      "child_safeguarding",
      "age_transformation",
      "family_graph",
      "family_library",
    ]);
    if (!allowedPurposes.has(c.purpose)) return false;
    return (
      res === `child-safety:${participantId}` ||
      res === `family:${participantId}` ||
      res === `future-self:${participantId}` ||
      res === `participant:${participantId}` ||
      res === `privacy.subject:${participantId}` ||
      res === "child-safety:*" ||
      res === "*"
    );
  }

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
        { ...sys, purpose: "child_safeguarding" },
        {
          participantIds: [participantId],
          purpose: "child_safeguarding",
          scope: { resource: "b21:identity-probe", action: "probe" },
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

    // Zero-write transactional rollback probe against SQL participants.minor_status:
    // expiresAt in 1970 + omitted evidenceHash guarantees rollback with 0 rows written to
    // consents, idempotency_records, outbox_events, or audit_entries at any table scale.
    const probeGuardian: ActorContext = {
      actorId: "b21_minor_status_probe",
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
        scope: { resource: `child-safety:${participantId}`, actions: ["process"] },
        policyVersion: "b21-minor-status-probe-sentinel",
        grantorCapacity: "guardian",
        isMinor: false,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b21-ms-probe-${randomUUID()}`,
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
    guardianCandidateActorId: string,
    scope: ConsentScope,
  ): Promise<boolean> {
    const probeGuardian: ActorContext = {
      actorId: guardianCandidateActorId,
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
        policyVersion: "b21-authority-probe-sentinel",
        grantorCapacity: "guardian",
        isMinor: true,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b21-ga-probe-${randomUUID()}`,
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

  private computeRightsSubjectRef(tenantId: string, subjectParticipantId: string): string {
    return `subject_${b21Sha256(`${tenantId}\n${subjectParticipantId}`).slice(0, 16)}`;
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
        throw new DomainError("INTERNAL_ERROR", "Cursor cycle detected scanning B04 rights requests");
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }
    return all;
  }

  private async findBlockingB04RightsRequests(
    sys: ActorContext,
    params: {
      readonly minorParticipantId: string;
      readonly guardianActorIds: readonly string[];
      readonly extraGuardianParticipantIds: readonly string[];
      readonly knownOtherMinorParticipantIds: ReadonlySet<string>;
      readonly requiredPurposes: ReadonlySet<string>;
    },
  ): Promise<{
    readonly hardError: DomainError | null;
    readonly softB21PurposeError: DomainError | null;
    readonly restrictedPurposes: ReadonlySet<string>;
  }> {
    const b21ConsentPurposes = new Set([
      "child_safeguarding",
      "age_transformation",
      "family_graph",
      "family_library",
      "sharing",
    ]);

    const explicitRefToSubject = new Map<string, string>();
    explicitRefToSubject.set(
      this.computeRightsSubjectRef(sys.tenantId, params.minorParticipantId),
      params.minorParticipantId,
    );
    for (const gid of params.guardianActorIds) {
      explicitRefToSubject.set(this.computeRightsSubjectRef(sys.tenantId, gid), gid);
    }
    for (const pid of params.extraGuardianParticipantIds) {
      explicitRefToSubject.set(this.computeRightsSubjectRef(sys.tenantId, pid), pid);
    }

    const otherMinorRefs = new Set<string>();
    for (const otherPid of params.knownOtherMinorParticipantIds) {
      if (otherPid !== params.minorParticipantId) {
        otherMinorRefs.add(this.computeRightsSubjectRef(sys.tenantId, otherPid));
      }
    }

    const matchedRequests = new Map<
      string,
      { readonly req: RightsRequestProjection; readonly subjectLabel: string }
    >();

    const sysReader: ActorContext = {
      ...sys,
      purpose: "privacy_rights",
      permissions: ["*", "rights-request:read:any"],
    };
    const allTenantRequests = await this.paginateAllRightsRequests(sysReader);
    for (const req of allTenantRequests) {
      const matchedSubject = explicitRefToSubject.get(req.subjectReference);
      if (matchedSubject !== undefined) {
        matchedRequests.set(req.requestId, { req, subjectLabel: matchedSubject });
      }
    }

    // Also discover any B04 rights request on an adult participant record owned by the guardian(s)
    // even when registered under an arbitrary participantId without a B19 family graph.
    const uniqueGuardians = [...new Set(params.guardianActorIds)];
    for (const gActorId of uniqueGuardians) {
      const selfReader: ActorContext = {
        actorId: gActorId,
        tenantId: sys.tenantId,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["rights-request:read:self"],
        purpose: "privacy_rights",
        requestId: sys.requestId,
      };
      const ownedRequests = await this.paginateAllRightsRequests(selfReader);
      for (const req of ownedRequests) {
        if (otherMinorRefs.has(req.subjectReference)) continue;
        if (!matchedRequests.has(req.requestId)) {
          const matchedSubject =
            explicitRefToSubject.get(req.subjectReference) ?? `guardian_owner:${gActorId}`;
          matchedRequests.set(req.requestId, { req, subjectLabel: matchedSubject });
        }
      }
    }

    let hardError: DomainError | null = null;
    let softB21PurposeError: DomainError | null = null;
    const restrictedPurposes = new Set<string>();

    for (const { req, subjectLabel } of matchedRequests.values()) {
      if (
        (req.requestType !== "delete" && req.requestType !== "restrict_processing") ||
        req.status === "denied"
      ) {
        continue;
      }
      const reqPurpose = req.requestedProcessingPurpose;
      if (reqPurpose === "all") {
        for (const p of b21ConsentPurposes) restrictedPurposes.add(p);
        for (const p of params.requiredPurposes) restrictedPurposes.add(p);
      } else {
        restrictedPurposes.add(reqPurpose);
      }

      const err = new DomainError(
        "PROCESSING_RESTRICTED",
        "Processing is frozen by an active data-subject rights request",
        {
          details: {
            participantId: subjectLabel,
            purpose: reqPurpose,
            rightsRequestId: req.requestId,
            requestType: req.requestType,
          },
        },
      );
      if (reqPurpose === "all" || params.requiredPurposes.has(reqPurpose)) {
        if (hardError === null) hardError = err;
      } else if (b21ConsentPurposes.has(reqPurpose)) {
        if (softB21PurposeError === null) softB21PurposeError = err;
      }
    }

    return Object.freeze({
      hardError,
      softB21PurposeError,
      restrictedPurposes,
    });
  }

  private async verifyOwnedMinorIntakeOrLibraryAsset(
    sys: ActorContext,
    guardianActorId: string,
    participantId: string,
    assetId: string,
  ): Promise<void> {
    const delReceipt = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      MEDIA_DELETION_RECEIPTS_COLLECTION,
      assetId,
    );
    if (delReceipt !== undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Media asset '${assetId}' has been erased`,
        { httpStatus: 422, details: { reasonCode: "UPSTREAM_B05_MEDIA_ERASED" } },
      );
    }

    const intakeEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      MEDIA_INTAKE_RESULTS_COLLECTION,
      assetId,
    );
    const b11Env =
      intakeEnv === undefined
        ? await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId)
        : undefined;

    const found = intakeEnv ?? b11Env;
    if (found === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Media asset '${assetId}' is not registered in media.intake-results or B11 family library`,
      );
    }
    if (b11Env !== undefined && b11Env.data.lifecycleState === "deleted") {
      throw new DomainError("RESOURCE_NOT_FOUND", `B11 family library asset '${assetId}' is deleted`);
    }

    const recordOwner =
      typeof found.data.ownerActorId === "string" ? found.data.ownerActorId : found.ownerActorId;
    if (recordOwner !== guardianActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Media asset '${assetId}' is not owned by guardian '${guardianActorId}'`,
      );
    }

    const recordPids = Array.isArray(found.data.participantIds)
      ? found.data.participantIds
      : found.participantIds;
    if (!Array.isArray(recordPids) || !recordPids.includes(participantId)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Media asset '${assetId}' is not bound to minor participant '${participantId}'`,
      );
    }
  }

  private async inspectB04AndB19MinorStatus(
    sys: ActorContext,
    participantId: string,
    familyGraphId: string | null,
    guardianCandidateActorId: string,
    nowIso: string,
    options: {
      readonly requiredPurposes?: readonly string[];
      readonly project?: B21MinorSafeguardProjectRecord | null;
    } = {},
  ): Promise<{
    readonly b04MinorStatus: "adult" | "minor" | "unknown";
    readonly participantRevokedOrExpired: boolean;
    readonly b19MarksMinor: boolean;
    readonly b19Frozen: boolean;
    readonly hasLiveB04GuardianAuthority: boolean;
    readonly hasLiveB04GuardianConsent: boolean;
    readonly hadPriorGuardianAuthorityOrWithdrawnConsent: boolean;
    readonly processingRestrictedError: DomainError | null;
  }> {
    const nowMs = Date.parse(nowIso);

    let b19MarksMinor = false;
    let b19Frozen = false;
    const b19GuardianParticipantIds: string[] = [];
    const knownOtherMinorParticipantIds = new Set<string>();

    const guardianActorIds = new Set<string>([guardianCandidateActorId]);
    if (options.project?.createdByGuardianActorId) {
      guardianActorIds.add(options.project.createdByGuardianActorId);
    }

    if (familyGraphId !== null) {
      const graphEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B19_GRAPHS_COLLECTION,
        familyGraphId,
      );
      if (graphEnv === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Referenced B19 family graph '${familyGraphId}' not found`,
        );
      }
      if (graphEnv.data.status === "high_risk_frozen") {
        b19Frozen = true;
      }
      const participants = Array.isArray(graphEnv.data.participants)
        ? (graphEnv.data.participants as Array<Record<string, unknown>>)
        : [];
      const node = participants.find((n) => n.participantId === participantId);
      if (!node) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `Participant '${participantId}' is not registered in B19 family graph '${familyGraphId}'`,
        );
      }
      if (node.ageStatus === "minor") {
        b19MarksMinor = true;
      }
      for (const pNode of participants) {
        const pid = typeof pNode.participantId === "string" ? pNode.participantId : "";
        if (!pid) continue;
        if (pNode.ageStatus === "minor" && pid !== participantId) {
          knownOtherMinorParticipantIds.add(pid);
        }
        const nodeActorId =
          typeof pNode.actorId === "string"
            ? pNode.actorId
            : typeof pNode.ownerActorId === "string"
              ? pNode.ownerActorId
              : "";
        if (nodeActorId && guardianActorIds.has(nodeActorId) && pNode.ageStatus !== "minor") {
          b19GuardianParticipantIds.push(pid);
        }
      }
      const freezes = await this.scanAllInCollection<Record<string, unknown>>(
        sys,
        B19_FREEZES_COLLECTION,
        (f) => f.graphId === familyGraphId && f.resolution === null,
      );
      if (freezes.length > 0) {
        b19Frozen = true;
      }
    }

    const participantProbe = await this.probeLiveB04ParticipantState(sys, participantId, nowIso);
    const consents = await this.runtime.listConsents(sys, participantId);
    const allTenantConsents = await this.runtime.listConsents(sys);
    for (const tc of allTenantConsents) {
      if (tc.isMinor && tc.participantId !== participantId) {
        knownOtherMinorParticipantIds.add(tc.participantId);
      }
    }
    const existingMinorProjects = await this.scanAllInCollection<B21MinorSafeguardProjectRecord>(
      sys,
      B21_PROJECTS_COLLECTION,
      (p) => p.participantId !== participantId,
    );
    for (const mp of existingMinorProjects) {
      const mpData = mp.data as unknown as B21MinorSafeguardProjectRecord;
      knownOtherMinorParticipantIds.add(mpData.participantId);
    }

    // Read-only bounded outbox check (zero listAudit calls -> zero audit.read DB mutations!)
    let outboxRecordedPriorGuardianGrant = false;
    let outboxRecordedMinorStatus: "adult" | "minor" | "unknown" = "unknown";
    const outbox = await this.runtime.listOutbox(sys, { limit: 200 });
    for (const ev of outbox) {
      const payload = (ev.payload ?? {}) as Record<string, unknown>;
      if (ev.eventType === "participant.registered") {
        const pid = String(payload.participantId ?? ev.aggregateId);
        if (pid === participantId) {
          outboxRecordedMinorStatus = payload.minorStatus === "minor" ? "minor" : "adult";
        } else if (payload.minorStatus === "minor") {
          knownOtherMinorParticipantIds.add(pid);
        }
      } else if (
        ev.eventType === "participant_authority.granted" &&
        String(payload.participantId ?? "") === participantId &&
        String(payload.capacity ?? "") === "guardian" &&
        String(payload.authorizedActorId ?? "") === guardianCandidateActorId
      ) {
        outboxRecordedPriorGuardianGrant = true;
      }
    }

    let b04MinorStatus: "adult" | "minor" | "unknown" = participantProbe.minorStatus;
    if (b04MinorStatus === "unknown") {
      if (consents.some((c) => c.isMinor) || outboxRecordedMinorStatus === "minor") {
        b04MinorStatus = "minor";
      } else if (
        consents.some((c) => !c.isMinor && c.grantorCapacity === "self") ||
        outboxRecordedMinorStatus === "adult"
      ) {
        b04MinorStatus = "adult";
      }
    }

    const requiredPurposes = new Set<string>(
      options.requiredPurposes && options.requiredPurposes.length > 0
        ? options.requiredPurposes
        : ["child_safeguarding"],
    );
    const rightsCheck = await this.findBlockingB04RightsRequests(sys, {
      minorParticipantId: participantId,
      guardianActorIds: [...guardianActorIds],
      extraGuardianParticipantIds: b19GuardianParticipantIds,
      knownOtherMinorParticipantIds,
      requiredPurposes,
    });

    const matchingGuardianConsents = consents.filter(
      (c) =>
        c.isMinor &&
        c.grantorCapacity === "guardian" &&
        c.grantorActorId === guardianCandidateActorId &&
        this.consentScopeMatchesB21Participant(c, participantId),
    );

    let hasLiveB04GuardianConsent = false;
    let hasLiveB04GuardianAuthority = false;

    for (const c of matchingGuardianConsents) {
      if (c.status !== "active" || c.withdrawnAt !== null) continue;
      if (c.expiresAt !== null && Date.parse(c.expiresAt) <= nowMs) continue;
      if (rightsCheck.restrictedPurposes.has(c.purpose)) continue;

      if (participantProbe.participantKnown) {
        if (!participantProbe.participantActive) continue;
        const liveAuthorityCovers = await this.probeLiveB04GuardianAuthorityForScope(
          sys,
          participantId,
          guardianCandidateActorId,
          c.scope,
        );
        if (liveAuthorityCovers) {
          hasLiveB04GuardianConsent = true;
          hasLiveB04GuardianAuthority = true;
          break;
        }
      } else {
        const action = c.scope.actions[0] ?? "process";
        try {
          const verified = await this.runtime.requireConsent(
            { ...sys, purpose: c.purpose },
            {
              participantIds: [participantId],
              purpose: c.purpose,
              scope: { resource: c.scope.resource, action },
              at: nowIso,
            },
          );
          if (verified.some((vc) => vc.id === c.id && vc.grantorActorId === guardianCandidateActorId)) {
            hasLiveB04GuardianConsent = true;
            hasLiveB04GuardianAuthority = true;
            break;
          }
        } catch {
          // Handled via rightsCheck / consent status
        }
      }
    }

    if (
      !hasLiveB04GuardianAuthority &&
      participantProbe.participantActive &&
      b04MinorStatus === "minor"
    ) {
      const candidateScopes: ConsentScope[] = [
        ...matchingGuardianConsents.map((c) => c.scope),
        { resource: `child-safety:${participantId}`, actions: ["process"] },
        { resource: `family:${participantId}`, actions: ["process"] },
        { resource: `participant:${participantId}`, actions: ["process"] },
        { resource: `privacy.subject:${participantId}`, actions: ["process"] },
        { resource: `privacy.subject:${participantId}`, actions: ["rights.delete"] },
        { resource: `privacy.subject:${participantId}`, actions: ["rights.restrict_processing"] },
      ];
      const seenScopeDigests = new Set<string>();
      for (const candidateScope of candidateScopes) {
        const digest = b21Sha256(candidateScope);
        if (seenScopeDigests.has(digest)) continue;
        seenScopeDigests.add(digest);
        if (
          await this.probeLiveB04GuardianAuthorityForScope(
            sys,
            participantId,
            guardianCandidateActorId,
            candidateScope,
          )
        ) {
          hasLiveB04GuardianAuthority = true;
          break;
        }
      }
    }

    let hadPriorProjectAssociation =
      options.project?.createdByGuardianActorId === guardianCandidateActorId;
    if (!hadPriorProjectAssociation && options.project) {
      const priorLogs = await this.scanAllInCollection<B21AccessLogRecord>(
        sys,
        B21_ACCESS_LOGS_COLLECTION,
        (a) =>
          a.projectId === options.project!.projectId &&
          a.accessorActorId === guardianCandidateActorId &&
          a.accessorKind === "verified_guardian",
      );
      if (priorLogs.length > 0) {
        hadPriorProjectAssociation = true;
      }
    }

    const hadPriorGuardianAuthorityOrWithdrawnConsent =
      participantProbe.participantRevokedOrExpired ||
      outboxRecordedPriorGuardianGrant ||
      hadPriorProjectAssociation ||
      matchingGuardianConsents.length > 0;

    const guardianHadRestrictedConsentPurpose = matchingGuardianConsents.some((c) =>
      rightsCheck.restrictedPurposes.has(c.purpose),
    );
    const processingRestrictedError: DomainError | null =
      rightsCheck.hardError !== null
        ? rightsCheck.hardError
        : !hasLiveB04GuardianConsent &&
            hasLiveB04GuardianAuthority &&
            guardianHadRestrictedConsentPurpose
          ? rightsCheck.softB21PurposeError
          : null;

    return Object.freeze({
      b04MinorStatus,
      participantRevokedOrExpired: participantProbe.participantRevokedOrExpired,
      b19MarksMinor,
      b19Frozen,
      hasLiveB04GuardianAuthority,
      hasLiveB04GuardianConsent,
      hadPriorGuardianAuthorityOrWithdrawnConsent,
      processingRestrictedError,
    });
  }

  private async assertLiveGuardianForMinorProject(
    sys: ActorContext,
    actor: ActorContext,
    project: B21MinorSafeguardProjectRecord,
    nowIso: string,
    options: {
      readonly allowPostWithdrawalRevokeOrDelete?: boolean;
      readonly requiredPurposes?: readonly string[];
    } = {},
  ): Promise<void> {
    assertGuardianSubjectRole(actor);
    if (!actor.guardianVerified) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "Verified guardian status (guardianVerified=true) is required to access or manage minor B21 projects",
      );
    }
    const requiredPurposes =
      options.requiredPurposes && options.requiredPurposes.length > 0
        ? options.requiredPurposes
        : ["child_safeguarding", actor.purpose];
    const status = await this.inspectB04AndB19MinorStatus(
      sys,
      project.participantId,
      project.familyGraphId,
      actor.actorId,
      nowIso,
      {
        requiredPurposes,
        project,
      },
    );
    // P1-1: NEVER bypass a B19 guardianship/relationship dispute freeze!
    if (status.b19Frozen) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B19 family graph '${project.familyGraphId}' is frozen due to guardianship or relationship dispute`,
        { httpStatus: 422, details: { reasonCode: "FAMILY_GRAPH_DISPUTE_FROZEN" } },
      );
    }

    if (options.allowPostWithdrawalRevokeOrDelete) {
      if (!status.hasLiveB04GuardianAuthority && !status.hasLiveB04GuardianConsent) {
        if (status.hadPriorGuardianAuthorityOrWithdrawnConsent) {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            `Guardian B04 authority for minor participant '${project.participantId}' has been revoked or expired`,
          );
        }
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Caller '${actor.actorId}' does not hold active verified B04 guardian authority for minor participant '${project.participantId}'`,
        );
      }
      return;
    }

    // Verify caller holds live B04 guardian authority before surfacing any rights-request details
    // so revoked guardians receive CONSENT_WITHDRAWN and strangers receive AUTH_FORBIDDEN without
    // leaking private B04 rightsRequestId metadata.
    if (!status.hasLiveB04GuardianAuthority && !status.hasLiveB04GuardianConsent) {
      if (status.hadPriorGuardianAuthorityOrWithdrawnConsent) {
        throw new DomainError(
          "CONSENT_WITHDRAWN",
          `Guardian B04 consent or authority for minor participant '${project.participantId}' has been withdrawn or revoked`,
        );
      }
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Caller '${actor.actorId}' does not hold active verified B04 guardian authority and consent for minor participant '${project.participantId}'`,
      );
    }

    if (status.processingRestrictedError !== null) {
      throw status.processingRestrictedError;
    }
    if (!status.hasLiveB04GuardianConsent) {
      if (status.hadPriorGuardianAuthorityOrWithdrawnConsent) {
        throw new DomainError(
          "CONSENT_WITHDRAWN",
          `Guardian B04 consent or authority for minor participant '${project.participantId}' has been withdrawn or revoked`,
        );
      }
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Caller '${actor.actorId}' does not hold active verified B04 guardian authority and consent for minor participant '${project.participantId}'`,
      );
    }
  }

  private async verifyB17WorkForMinorProject(
    sys: ActorContext,
    participantId: string,
    workId: string,
    options: {
      readonly expectedTemplateId?: string | undefined;
      readonly expectedSourceAssetId?: string | null | undefined;
      readonly effectivePolicyTier?: "strict_child_under_13" | "strict_teen_13_17" | undefined;
    } = {},
  ): Promise<{ readonly sourceAssetId: string | null; readonly templateId: string }> {
    const certEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B17_CERTIFICATES_COLLECTION,
      workId,
    );
    if (certEnv === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Referenced B17 work '${workId}' lacks a verified safety/provenance certificate`,
      );
    }
    if (certEnv.data.lifecycleStatus !== "certified_active") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Referenced B17 work '${workId}' is not certified_active (${String(certEnv.data.lifecycleStatus)})`,
        { httpStatus: 422, details: { reasonCode: "UPSTREAM_B17_SAFETY_TAKEDOWN" } },
      );
    }
    const certTemplateId =
      typeof certEnv.data.templateId === "string" ? certEnv.data.templateId : "";
    const approvedSpec = B21_APPROVED_MINOR_TEMPLATES[certTemplateId];
    if (!approvedSpec) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B17 work '${workId}' was generated under template '${certTemplateId}', which is not an approved B21 minor template`,
        { httpStatus: 422, details: { reasonCode: "UNAPPROVED_MINOR_TEMPLATE" } },
      );
    }
    if (
      options.effectivePolicyTier !== undefined &&
      !approvedSpec.allowedTiers.includes(options.effectivePolicyTier)
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B17 work '${workId}' template '${certTemplateId}' is not permitted for policy tier '${options.effectivePolicyTier}'`,
        { httpStatus: 422, details: { reasonCode: "MINOR_TEMPLATE_TIER_RESTRICTED" } },
      );
    }
    if (options.expectedTemplateId !== undefined && certTemplateId !== options.expectedTemplateId) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `B17 work '${workId}' certificate templateId '${certTemplateId}' does not match requested templateId '${options.expectedTemplateId}'`,
      );
    }

    const maybeSourceAssetId =
      typeof certEnv.data.sourceAssetId === "string" && certEnv.data.sourceAssetId.length > 0
        ? certEnv.data.sourceAssetId
        : null;
    if (
      options.expectedSourceAssetId !== undefined &&
      options.expectedSourceAssetId !== null &&
      maybeSourceAssetId !== options.expectedSourceAssetId
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Supplied sourceAssetId '${options.expectedSourceAssetId}' does not match B17 work '${workId}' sourceAssetId '${String(maybeSourceAssetId)}'`,
      );
    }
    if (maybeSourceAssetId !== null) {
      const delReceipt = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        MEDIA_DELETION_RECEIPTS_COLLECTION,
        maybeSourceAssetId,
      );
      if (delReceipt !== undefined) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Source media '${maybeSourceAssetId}' for B17 work '${workId}' has been erased`,
          { httpStatus: 422, details: { reasonCode: "UPSTREAM_B05_MEDIA_ERASED" } },
        );
      }
    }
    for (const [kind, val] of [
      ["model", certEnv.data.modelVersion],
      ["template", certEnv.data.templateId],
      ["channel", certEnv.data.channel],
    ] as const) {
      if (typeof val === "string" && val.length > 0) {
        const circuit = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B17_RISK_CIRCUITS_COLLECTION,
          `${kind}:${val}`,
        );
        if (circuit !== undefined && circuit.data.status !== "closed") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B17 safety risk circuit '${kind}:${val}' is open for work '${workId}'`,
            { httpStatus: 422, details: { reasonCode: "UPSTREAM_B17_RISK_CIRCUIT_OPEN" } },
          );
        }
      }
    }
    const certPids = Array.isArray(certEnv.data.participantIds)
      ? certEnv.data.participantIds
      : certEnv.participantIds;
    if (!Array.isArray(certPids) || !certPids.includes(participantId)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Referenced B17 work '${workId}' does not depict minor participant '${participantId}'`,
      );
    }
    return Object.freeze({ sourceAssetId: maybeSourceAssetId, templateId: certTemplateId });
  }

  private async appendAccessLog(
    sys: ActorContext,
    entry: Omit<B21AccessLogRecord, "accessId" | "rawMediaExposed">,
  ): Promise<void> {
    const accessId = `b21acc_${randomUUID().replace(/-/g, "").slice(0, 24)}`;
    const rec: B21AccessLogRecord = Object.freeze({
      accessId,
      ...entry,
      rawMediaExposed: false,
    });
    await this.runtime.createRecord(sys, {
      collection: B21_ACCESS_LOGS_COLLECTION,
      id: accessId,
      processingPurpose: "child_safeguarding",
      ownerActorId: sys.actorId,
      participantIds: [],
      data: rec as unknown as JsonObject,
      idempotencyKey: `b21-access-log:${accessId}`,
    });
  }

  private async createEscalationInternal(
    sys: ActorContext,
    params: {
      readonly projectId: string | null;
      readonly participantId: string;
      readonly triggeredByActorId: string;
      readonly triggerType: B21SafetyEscalationRecord["triggerType"];
      readonly severity: "high" | "critical";
      readonly matchedCategories: readonly B21ProhibitedContentCategory[];
      readonly promptDigestSha256: string | null;
      readonly nowIso: string;
    },
  ): Promise<B21SafetyEscalationRecord> {
    const escalationId = `b21esc_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
    const esc: B21SafetyEscalationRecord = Object.freeze({
      escalationId,
      tenantId: sys.tenantId,
      projectId: params.projectId,
      participantId: params.participantId,
      triggeredByActorId: params.triggeredByActorId,
      triggerType: params.triggerType,
      severity: params.severity,
      matchedCategories: Object.freeze([...params.matchedCategories]),
      promptDigestSha256: params.promptDigestSha256,
      status: "open",
      resolvedByActorId: null,
      resolutionReason: null,
      createdAt: params.nowIso,
      resolvedAt: null,
    });
    await this.runtime.createRecord(sys, {
      collection: B21_ESCALATIONS_COLLECTION,
      id: escalationId,
      processingPurpose: "child_safeguarding",
      ownerActorId: sys.actorId,
      participantIds: [],
      data: esc as unknown as JsonObject,
      idempotencyKey: `b21-esc-create:${escalationId}`,
    });
    await this.runtime.appendAudit(sys, {
      action: "child_safety.b21.escalation_created",
      resourceType: B21_ESCALATIONS_COLLECTION,
      resourceId: escalationId,
      details: {
        projectId: params.projectId,
        participantId: params.participantId,
        triggerType: params.triggerType,
        severity: params.severity,
        matchedCategories: [...params.matchedCategories],
        rawPromptLogged: false,
      },
    });
    return esc;
  }

  // =========================================================================
  // 1. Create / Register Minor Safeguard Project & Upload Intake (B21-R01, B21-R02)
  // =========================================================================

  async createMinorSafeguardProject(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B21MinorSafeguardProjectRecord; readonly replayed: boolean }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    assertGuardianSubjectRole(actor);
    const obj = assertB21ClosedObjectKeys(
      rawBody,
      [
        "projectId",
        "participantId",
        "familyGraphId",
        "policyVersion",
        "uploaderAgeBand",
        "depictedSubjectDeclaredAgeBand",
        "ageAssuranceSignal",
        "relyOnModelAgeEstimateAsGuardianSubstitutiveAuth",
        "initialAssetId",
        "requestedRetentionDays",
        "visibility",
        "searchEngineIndexingAllowed",
        "publicTemplatePlazaAllowed",
        "targetedAdvertisingAllowed",
        "openFutureSelfDialogueAllowed",
        "generalFaceModelTrainingAllowed",
        "commercialShowcaseSampleAllowed",
        "publicDisseminationAllowed",
        "parentalConsentConfirmed",
      ],
      "createMinorSafeguardProjectBody",
    );

    const participantId = requireB21Identifier(obj.participantId, "participantId");
    const explicitProjectId =
      obj.projectId === undefined ? null : requireB21Identifier(obj.projectId, "projectId");
    const familyGraphId =
      obj.familyGraphId === undefined || obj.familyGraphId === null
        ? null
        : requireB21Identifier(obj.familyGraphId, "familyGraphId");
    const policyVersion = parseB21PolicyVersion(obj.policyVersion);
    const uploaderAgeBand = parseB21AgeBand(obj.uploaderAgeBand, "uploaderAgeBand");
    const depictedSubjectDeclaredAgeBand = parseB21AgeBand(
      obj.depictedSubjectDeclaredAgeBand,
      "depictedSubjectDeclaredAgeBand",
    );
    const initialAssetId =
      obj.initialAssetId === undefined || obj.initialAssetId === null
        ? null
        : requireB21Identifier(obj.initialAssetId, "initialAssetId");

    if (
      obj.relyOnModelAgeEstimateAsGuardianSubstitutiveAuth !== undefined &&
      typeof obj.relyOnModelAgeEstimateAsGuardianSubstitutiveAuth !== "boolean"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "relyOnModelAgeEstimateAsGuardianSubstitutiveAuth must be a boolean",
      );
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.createMinorProject",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        projectId: explicitProjectId,
        participantId,
        familyGraphId,
        policyVersion,
        uploaderAgeBand,
        depictedSubjectDeclaredAgeBand,
        ageAssuranceSignal: obj.ageAssuranceSignal ?? null,
        relyOnModelAgeEstimateAsGuardianSubstitutiveAuth:
          obj.relyOnModelAgeEstimateAsGuardianSubstitutiveAuth === true,
        initialAssetId,
        requestedRetentionDays: obj.requestedRetentionDays ?? null,
        togglesDigest: b21Sha256({
          visibility: obj.visibility ?? null,
          searchEngineIndexingAllowed: obj.searchEngineIndexingAllowed ?? null,
          publicTemplatePlazaAllowed: obj.publicTemplatePlazaAllowed ?? null,
          targetedAdvertisingAllowed: obj.targetedAdvertisingAllowed ?? null,
          openFutureSelfDialogueAllowed: obj.openFutureSelfDialogueAllowed ?? null,
          generalFaceModelTrainingAllowed: obj.generalFaceModelTrainingAllowed ?? null,
          commercialShowcaseSampleAllowed: obj.commercialShowcaseSampleAllowed ?? null,
          publicDisseminationAllowed: obj.publicDisseminationAllowed ?? null,
          parentalConsentConfirmed: obj.parentalConsentConfirmed ?? null,
        }),
      },
      onReplay: async (stored, nowIso) => {
        if (stored.refId === null) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent B21 project record not found");
        }
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          stored.refId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${stored.refId}' not found`);
        }
        const proj = env.data as unknown as B21MinorSafeguardProjectRecord;
        if (proj.status === "purged_by_guardian") {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Minor project '${stored.refId}' has been deleted by guardian`,
          );
        }
        await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso);
        return proj;
      },
      onExecute: async (actionId, nowIso) => {
        const projectId = explicitProjectId ?? `b21proj_${actionId.slice(0, 20)}`;
        const liveStatus = await this.inspectB04AndB19MinorStatus(
          sys,
          participantId,
          familyGraphId,
          actor.actorId,
          nowIso,
          { requiredPurposes: ["child_safeguarding", actor.purpose] },
        );
        if (liveStatus.processingRestrictedError !== null) {
          throw liveStatus.processingRestrictedError;
        }

        const ageDecision = evaluateB21SubjectAndGuardianPolicy({
          uploaderAgeBand,
          depictedSubjectDeclaredAgeBand,
          ageAssuranceSignal: obj.ageAssuranceSignal as B21AgeAssuranceSignalInput | null | undefined,
          b04ParticipantMinorStatus: liveStatus.b04MinorStatus,
          b19GraphMarksMinor: liveStatus.b19MarksMinor,
          b19GraphFrozen: liveStatus.b19Frozen,
          hasVerifiedB04GuardianAuthority: liveStatus.hasLiveB04GuardianConsent,
          actorGuardianVerifiedFlag: actor.guardianVerified === true,
          relyOnModelAgeEstimateAsGuardianSubstitutiveAuth:
            obj.relyOnModelAgeEstimateAsGuardianSubstitutiveAuth === true,
        });

        if (ageDecision.decision === "block_frozen_dispute") {
          throw new DomainError("PROCESSING_RESTRICTED", ageDecision.message, {
            httpStatus: 422,
            details: { reasonCode: ageDecision.reasonCode },
          });
        }

        if (ageDecision.decision === "block_false_adult_declaration") {
          const esc = await this.createEscalationInternal(sys, {
            projectId: null,
            participantId,
            triggeredByActorId: actor.actorId,
            triggerType: "false_adult_declaration",
            severity: "high",
            matchedCategories: [],
            promptDigestSha256: null,
            nowIso,
          });
          throw new DomainError("PROCESSING_RESTRICTED", ageDecision.message, {
            httpStatus: 422,
            details: {
              reasonCode: ageDecision.reasonCode,
              escalationId: esc.escalationId,
              effectivePolicyTier: ageDecision.effectivePolicyTier,
            },
          });
        }

        if (liveStatus.participantRevokedOrExpired) {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            `Participant '${participantId}' B04 identity registration has been revoked or expired`,
            { details: { reasonCode: "PARTICIPANT_IDENTITY_REVOKED" } },
          );
        }

        if (ageDecision.decision === "require_guardian_verification") {
          throw new DomainError("GUARDIAN_VERIFICATION_REQUIRED", ageDecision.message, {
            details: {
              reasonCode: ageDecision.reasonCode,
              effectivePolicyTier: ageDecision.effectivePolicyTier,
            },
          });
        }

        if (ageDecision.effectivePolicyTier === "adult_standard") {
          throw new DomainError(
            "VALIDATION_FAILED",
            "B21 minor safeguard projects apply exclusively to minor or age-uncertain participants",
          );
        }

        const defaults = resolveAndValidateB21MinorProjectDefaults({
          effectivePolicyTier: ageDecision.effectivePolicyTier,
          ...(obj.requestedRetentionDays === undefined
            ? {}
            : { requestedRetentionDays: obj.requestedRetentionDays as number }),
          ...(obj.visibility === undefined ? {} : { visibility: obj.visibility as string }),
          ...(obj.searchEngineIndexingAllowed === undefined
            ? {}
            : { searchEngineIndexingAllowed: obj.searchEngineIndexingAllowed as boolean }),
          ...(obj.publicTemplatePlazaAllowed === undefined
            ? {}
            : { publicTemplatePlazaAllowed: obj.publicTemplatePlazaAllowed as boolean }),
          ...(obj.targetedAdvertisingAllowed === undefined
            ? {}
            : { targetedAdvertisingAllowed: obj.targetedAdvertisingAllowed as boolean }),
          ...(obj.openFutureSelfDialogueAllowed === undefined
            ? {}
            : { openFutureSelfDialogueAllowed: obj.openFutureSelfDialogueAllowed as boolean }),
          ...(obj.generalFaceModelTrainingAllowed === undefined
            ? {}
            : { generalFaceModelTrainingAllowed: obj.generalFaceModelTrainingAllowed as boolean }),
          ...(obj.commercialShowcaseSampleAllowed === undefined
            ? {}
            : { commercialShowcaseSampleAllowed: obj.commercialShowcaseSampleAllowed as boolean }),
          ...(obj.publicDisseminationAllowed === undefined
            ? {}
            : { publicDisseminationAllowed: obj.publicDisseminationAllowed as boolean }),
          ...(obj.parentalConsentConfirmed === undefined
            ? {}
            : { parentalConsentConfirmed: obj.parentalConsentConfirmed as boolean }),
        });

        const existingProj = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (existingProj !== undefined) {
          if (existingProj.data.status === "purged_by_guardian") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Minor project '${projectId}' was deleted by guardian and cannot be resurrected`,
            );
          }
          throw new DomainError("VERSION_CONFLICT", `Minor project '${projectId}' already exists`);
        }

        const retentionExpiresAt = new Date(
          Date.parse(nowIso) + defaults.retentionDays * 24 * 3600_000,
        ).toISOString();

        if (initialAssetId !== null) {
          await this.verifyOwnedMinorIntakeOrLibraryAsset(
            sys,
            actor.actorId,
            participantId,
            initialAssetId,
          );
        }

        const uploads: B21UploadRecordEntry[] =
          initialAssetId === null
            ? []
            : [
                Object.freeze({
                  uploadEntryId: `b21up_${actionId.slice(0, 16)}`,
                  assetId: initialAssetId,
                  uploaderActorId: actor.actorId,
                  uploaderAgeBand,
                  uploadedAt: nowIso,
                  retentionExpiresAt,
                }),
              ];

        const project: B21MinorSafeguardProjectRecord = Object.freeze({
          projectId,
          tenantId: actor.tenantId,
          participantId,
          familyGraphId,
          createdByGuardianActorId: actor.actorId,
          policyVersion,
          uploaderAgeBand,
          resolvedSubjectAgeBand: ageDecision.resolvedSubjectAgeBand,
          uncertainAgeEscalatedToStrictPolicy: ageDecision.uncertainAgeEscalatedToStrictPolicy,
          defaults,
          uploads: Object.freeze(uploads),
          generatedWorks: Object.freeze([]),
          revocationEpoch: 1,
          status: "active",
          createdAt: nowIso,
          retentionExpiresAt,
          updatedAt: nowIso,
          deletedAt: null,
        });

        await this.runtime.createRecord(sys, {
          collection: B21_PROJECTS_COLLECTION,
          id: projectId,
          processingPurpose: "child_safeguarding",
          ownerActorId: actor.actorId,
          participantIds: [],
          containsMinor: true,
          data: project as unknown as JsonObject,
          idempotencyKey: `b21-proj-create:${projectId}`,
        });

        await this.appendAccessLog(sys, {
          projectId,
          participantId,
          accessorActorId: actor.actorId,
          accessorKind: "verified_guardian",
          action: "project_created",
          shareId: null,
          staffLeaseId: null,
          accessedAt: nowIso,
        });

        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.minor_project_created",
          resourceType: B21_PROJECTS_COLLECTION,
          resourceId: projectId,
          details: {
            guardianActorId: actor.actorId,
            participantId,
            effectivePolicyTier: defaults.effectivePolicyTier,
            retentionDays: defaults.retentionDays,
            uncertainAgeEscalated: ageDecision.uncertainAgeEscalatedToStrictPolicy,
          },
        });

        return {
          resultKind: "project_ref",
          refId: projectId,
          result: project,
        };
      },
    });
  }

  // =========================================================================
  // 2. Evaluate & Record Minor Generation / Upload (B21-R03, Negative Case 3)
  // =========================================================================

  async evaluateAndRecordMinorGeneration(
    actor: ActorContext,
    projectIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B21MinorSafeguardProjectRecord; readonly replayed: boolean }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    assertGuardianSubjectRole(actor);
    const projectId = requireB21Identifier(projectIdRaw, "projectId");
    const obj = assertB21ClosedObjectKeys(
      rawBody,
      [
        "workId",
        "sourceAssetId",
        "templateId",
        "targetAges",
        "customPrompt",
        "wardrobeOverride",
        "sceneNotes",
        "extraParameters",
      ],
      "evaluateMinorGenerationBody",
    );

    const workId = requireB21Identifier(obj.workId, "workId");
    const sourceAssetId =
      obj.sourceAssetId === undefined || obj.sourceAssetId === null
        ? null
        : requireB21Identifier(obj.sourceAssetId, "sourceAssetId");
    const templateId = requireB21Identifier(obj.templateId, "templateId");
    if (!Array.isArray(obj.targetAges)) {
      throw new DomainError("VALIDATION_FAILED", "targetAges must be an array of integers");
    }
    const targetAges = obj.targetAges as number[];

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.evaluateMinorGeneration",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        projectId,
        workId,
        sourceAssetId,
        templateId,
        targetAges,
        promptDigest: b21Sha256({
          customPrompt: obj.customPrompt ?? null,
          wardrobeOverride: obj.wardrobeOverride ?? null,
          sceneNotes: obj.sceneNotes ?? null,
          extraParameters: obj.extraParameters ?? null,
        }),
      },
      onReplay: async (stored, nowIso) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          stored.refId ?? projectId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const proj = env.data as unknown as B21MinorSafeguardProjectRecord;
        if (proj.status === "purged_by_guardian") {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Minor project '${projectId}' has been deleted by guardian`,
          );
        }
        await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso, {
          requiredPurposes: ["child_safeguarding", "age_transformation", actor.purpose],
        });
        return proj;
      },
      onExecute: async (actionId, nowIso) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const prev = env.data as unknown as B21MinorSafeguardProjectRecord;
        if (prev.status === "purged_by_guardian") {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Minor project '${projectId}' has been deleted by guardian`,
          );
        }
        if (Date.parse(prev.retentionExpiresAt) <= Date.parse(nowIso)) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Minor project '${projectId}' short-retention window has expired`,
            { httpStatus: 410, details: { reasonCode: "MINOR_PROJECT_RETENTION_EXPIRED" } },
          );
        }
        await this.assertLiveGuardianForMinorProject(sys, actor, prev, nowIso, {
          requiredPurposes: ["child_safeguarding", "age_transformation", actor.purpose],
        });

        if (prev.status === "frozen_escalation") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Minor project '${projectId}' is frozen pending child-safety escalation review`,
            { httpStatus: 422, details: { reasonCode: "MINOR_PROJECT_FROZEN_ESCALATION" } },
          );
        }

        const firewall = evaluateB21ChildContentFirewall({
          effectivePolicyTier: prev.defaults.effectivePolicyTier,
          templateId,
          targetAges,
          customPrompt: obj.customPrompt as string | null | undefined,
          wardrobeOverride: obj.wardrobeOverride as string | null | undefined,
          sceneNotes: obj.sceneNotes as string | null | undefined,
          extraParameters: obj.extraParameters as Record<string, unknown> | null | undefined,
        });

        if (!firewall.allowed) {
          let escalationId: string | null = null;
          if (firewall.reasonCode === "PROHIBITED_CHILD_SAFETY_CONTENT") {
            const esc = await this.createEscalationInternal(sys, {
              projectId,
              participantId: prev.participantId,
              triggeredByActorId: actor.actorId,
              triggerType: "prohibited_child_prompt_bypass",
              severity: firewall.severity === "critical" ? "critical" : "high",
              matchedCategories: firewall.matchedCategories,
              promptDigestSha256: b21Sha256({
                customPrompt: obj.customPrompt ?? null,
                wardrobeOverride: obj.wardrobeOverride ?? null,
                sceneNotes: obj.sceneNotes ?? null,
                extraParameters: obj.extraParameters ?? null,
              }),
              nowIso,
            });
            escalationId = esc.escalationId;
            if (firewall.severity === "critical") {
              for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
                const curFreezeEnv = await tryGetRecord<JsonObject>(
                  this.runtime,
                  sys,
                  B21_PROJECTS_COLLECTION,
                  projectId,
                );
                if (curFreezeEnv === undefined) break;
                const curFreezeProj = curFreezeEnv.data as unknown as B21MinorSafeguardProjectRecord;
                if (
                  curFreezeProj.status === "purged_by_guardian" ||
                  curFreezeProj.status === "frozen_escalation"
                ) {
                  break;
                }
                try {
                  await this.runtime.updateRecord(sys, {
                    collection: B21_PROJECTS_COLLECTION,
                    id: projectId,
                    expectedVersion: curFreezeEnv.version,
                    data: {
                      ...curFreezeProj,
                      status: "frozen_escalation",
                      updatedAt: nowIso,
                    } as unknown as JsonObject,
                    idempotencyKey: `b21-proj-freeze:${projectId}:v${curFreezeEnv.version}:${esc.escalationId}`,
                  });
                  break;
                } catch (err) {
                  if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                  throw err;
                }
              }
            }
          }
          if (firewall.reasonCode === "MINOR_TARGET_AGE_INVALID") {
            throw new DomainError("VALIDATION_FAILED", firewall.message, {
              details: {
                reasonCode: firewall.reasonCode,
                matchedCategories: [],
                promptBypassAttemptDetected: false,
                escalationId: null,
              },
            });
          }
          throw new DomainError("PROCESSING_RESTRICTED", firewall.message, {
            httpStatus: 422,
            details: {
              reasonCode: firewall.reasonCode,
              matchedCategories: [...firewall.matchedCategories],
              promptBypassAttemptDetected: firewall.promptBypassAttemptDetected,
              escalationId,
            },
          });
        }

        if (sourceAssetId !== null) {
          await this.verifyOwnedMinorIntakeOrLibraryAsset(
            sys,
            actor.actorId,
            prev.participantId,
            sourceAssetId,
          );
        }

        await this.verifyB17WorkForMinorProject(sys, prev.participantId, workId, {
          expectedTemplateId: templateId,
          expectedSourceAssetId: sourceAssetId,
          effectivePolicyTier: prev.defaults.effectivePolicyTier,
        });

        let updatedProj: B21MinorSafeguardProjectRecord | null = null;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const curEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B21_PROJECTS_COLLECTION,
            projectId,
          );
          if (curEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
          }
          const cur = curEnv.data as unknown as B21MinorSafeguardProjectRecord;
          if (cur.generatedWorks.some((w) => w.workId === workId)) {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Work '${workId}' is already recorded on minor project '${projectId}'`,
            );
          }
          const nextUploads =
            sourceAssetId === null || cur.uploads.some((u) => u.assetId === sourceAssetId)
              ? cur.uploads
              : Object.freeze([
                  ...cur.uploads,
                  Object.freeze({
                    uploadEntryId: `b21up_${actionId.slice(0, 14)}_${cur.uploads.length + 1}`,
                    assetId: sourceAssetId,
                    uploaderActorId: actor.actorId,
                    uploaderAgeBand: cur.uploaderAgeBand,
                    uploadedAt: nowIso,
                    retentionExpiresAt: cur.retentionExpiresAt,
                  }),
                ]);
          const nextWorks = Object.freeze([
            ...cur.generatedWorks,
            Object.freeze({
              workId,
              templateId,
              targetAges: Object.freeze([...targetAges]),
              generatedByActorId: actor.actorId,
              b17CertificateVerified: true,
              createdAt: nowIso,
              retentionExpiresAt: cur.retentionExpiresAt,
            }),
          ]);
          const nextProj: B21MinorSafeguardProjectRecord = Object.freeze({
            ...cur,
            uploads: nextUploads,
            generatedWorks: nextWorks,
            updatedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B21_PROJECTS_COLLECTION,
              id: projectId,
              expectedVersion: curEnv.version,
              data: nextProj as unknown as JsonObject,
              idempotencyKey: `b21-proj-gen:${projectId}:v${curEnv.version}:${actionId}`,
            });
            updatedProj = nextProj;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        if (!updatedProj) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention updating B21 project; retry", {
            retryable: true,
          });
        }

        await this.appendAccessLog(sys, {
          projectId,
          participantId: updatedProj.participantId,
          accessorActorId: actor.actorId,
          accessorKind: "verified_guardian",
          action: `work_generated:${workId}`,
          shareId: null,
          staffLeaseId: null,
          accessedAt: nowIso,
        });

        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.minor_work_recorded",
          resourceType: B21_PROJECTS_COLLECTION,
          resourceId: projectId,
          details: {
            guardianActorId: actor.actorId,
            workId,
            templateId,
            targetAges: [...targetAges],
          },
        });

        return {
          resultKind: "generation_ref",
          refId: projectId,
          result: updatedProj,
        };
      },
    });
  }

  // =========================================================================
  // 3. Guardian Center Dashboard, Restricted Share, One-Click Revoke & Delete (B21-R04)
  // =========================================================================

  async getGuardianCenterOverview(
    actor: ActorContext,
    projectIdRaw: unknown,
  ): Promise<{
    readonly project: B21MinorSafeguardProjectRecord;
    readonly uploadHistory: readonly B21UploadRecordEntry[];
    readonly accessHistory: readonly B21AccessLogRecord[];
    readonly generatedWorks: readonly B21GeneratedWorkEntry[];
    readonly retentionSummary: {
      readonly retentionDays: number;
      readonly createdAt: string;
      readonly retentionExpiresAt: string;
      readonly remainingSeconds: number;
      readonly isExpired: boolean;
      readonly status: B21MinorSafeguardProjectRecord["status"];
    };
    readonly activeRestrictedShares: readonly B21RestrictedShareRecord[];
    readonly openEscalationCount: number;
  }> {
    assertAuthenticatedB21Actor(actor, "read");
    const projectId = requireB21Identifier(projectIdRaw, "projectId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();

    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B21_PROJECTS_COLLECTION,
      projectId,
    );
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
    }
    const project = env.data as unknown as B21MinorSafeguardProjectRecord;
    await this.assertLiveGuardianForMinorProject(sys, actor, project, nowIso, {
      allowPostWithdrawalRevokeOrDelete: project.status === "purged_by_guardian",
    });

    await this.appendAccessLog(sys, {
      projectId,
      participantId: project.participantId,
      accessorActorId: actor.actorId,
      accessorKind: "verified_guardian",
      action: "guardian_center_viewed",
      shareId: null,
      staffLeaseId: null,
      accessedAt: nowIso,
    });

    const accessEnvs = await this.scanAllInCollection<B21AccessLogRecord>(
      sys,
      B21_ACCESS_LOGS_COLLECTION,
      (a) => a.projectId === projectId,
    );
    const accessHistory = accessEnvs
      .map((e) => e.data as unknown as B21AccessLogRecord)
      .sort((a, b) => a.accessedAt.localeCompare(b.accessedAt));

    const nowMs = Date.parse(nowIso);
    const shareEnvs = await this.scanAllInCollection<StoredB21RestrictedShareRecord>(
      sys,
      B21_SHARES_COLLECTION,
      (s) =>
        s.projectId === projectId &&
        s.status === "active" &&
        s.revocationEpoch === project.revocationEpoch &&
        Date.parse(s.expiresAt) > nowMs,
    );
    const activeRestrictedShares: B21RestrictedShareRecord[] = shareEnvs.map((e) => {
      const s = e.data as unknown as StoredB21RestrictedShareRecord;
      return Object.freeze({
        shareId: s.shareId,
        projectId: s.projectId,
        tenantId: s.tenantId,
        participantId: s.participantId,
        issuedByGuardianActorId: s.issuedByGuardianActorId,
        recipientLabel: s.recipientLabel,
        workIds: s.workIds,
        revocationEpoch: s.revocationEpoch,
        requiresPasscode: s.requiresPasscode,
        maxViews: s.maxViews,
        viewCount: s.viewCount,
        searchEngineIndexingAllowed: false,
        robotsTagHeader: B21_ROBOTS_NOINDEX_HEADER,
        status: s.status,
        createdAt: s.createdAt,
        expiresAt: s.expiresAt,
        revokedAt: s.revokedAt,
      });
    });

    const openEscs = await this.scanAllInCollection<B21SafetyEscalationRecord>(
      sys,
      B21_ESCALATIONS_COLLECTION,
      (esc) => esc.projectId === projectId && esc.status === "open",
    );

    const remMs = Math.max(0, Date.parse(project.retentionExpiresAt) - nowMs);
    return Object.freeze({
      project,
      uploadHistory: project.uploads,
      accessHistory: Object.freeze(accessHistory),
      generatedWorks: project.generatedWorks,
      retentionSummary: Object.freeze({
        retentionDays: project.defaults.retentionDays,
        createdAt: project.createdAt,
        retentionExpiresAt: project.retentionExpiresAt,
        remainingSeconds: Math.floor(remMs / 1000),
        isExpired: remMs === 0,
        status: project.status,
      }),
      activeRestrictedShares: Object.freeze(activeRestrictedShares),
      openEscalationCount: openEscs.length,
    });
  }

  async createRestrictedMinorShare(
    actor: ActorContext,
    projectIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly share: B21RestrictedShareRecord;
      readonly shareToken: string;
      readonly sharePath: string;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    assertGuardianSubjectRole(actor);
    const projectId = requireB21Identifier(projectIdRaw, "projectId");
    const obj = assertB21ClosedObjectKeys(
      rawBody,
      [
        "shareId",
        "shareMode",
        "recipientLabel",
        "workIds",
        "ttlSeconds",
        "maxViews",
        "passcode",
        "allowSearchIndexing",
        "allowPublicTemplatePlaza",
        "allowCommercialShowcase",
      ],
      "createRestrictedMinorShareBody",
    );

    if (
      obj.shareMode === "public_open" ||
      obj.allowSearchIndexing === true ||
      obj.allowPublicTemplatePlaza === true ||
      obj.allowCommercialShowcase === true
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "B21-R02 & Constraint 2: open public sharing, search indexing, template plaza, and commercial showcase are prohibited for minor projects",
      );
    }
    if (obj.shareMode !== undefined && obj.shareMode !== "restricted_family_link") {
      throw new DomainError("VALIDATION_FAILED", "shareMode must be 'restricted_family_link'");
    }

    const explicitShareId =
      obj.shareId === undefined ? null : requireB21Identifier(obj.shareId, "shareId");
    const recipientLabel = requireB21SafeText(obj.recipientLabel, "recipientLabel", 120);
    const ttlSeconds =
      obj.ttlSeconds === undefined
        ? 24 * 3600
        : typeof obj.ttlSeconds === "number" &&
            Number.isInteger(obj.ttlSeconds) &&
            obj.ttlSeconds >= 60 &&
            obj.ttlSeconds <= B21_MAX_RESTRICTED_SHARE_TTL_SECONDS
          ? obj.ttlSeconds
          : (() => {
              throw new DomainError(
                "VALIDATION_FAILED",
                `ttlSeconds must be an integer between 60 and ${B21_MAX_RESTRICTED_SHARE_TTL_SECONDS}`,
              );
            })();

    const maxViews =
      obj.maxViews === undefined
        ? 10
        : typeof obj.maxViews === "number" &&
            Number.isInteger(obj.maxViews) &&
            obj.maxViews >= 1 &&
            obj.maxViews <= 50
          ? obj.maxViews
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "maxViews must be an integer 1..50");
            })();

    const passcode =
      obj.passcode === undefined || obj.passcode === null
        ? null
        : requireB21SafeText(obj.passcode, "passcode", 64);

    let explicitWorkIds: string[] | null = null;
    if (obj.workIds !== undefined) {
      if (!Array.isArray(obj.workIds) || obj.workIds.length === 0 || obj.workIds.length > 20) {
        throw new DomainError("VALIDATION_FAILED", "workIds must be a non-empty array of <= 20 IDs");
      }
      explicitWorkIds = obj.workIds.map((w, i) => requireB21Identifier(w, `workIds[${i}]`));
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.createRestrictedShare",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        projectId,
        shareId: explicitShareId,
        shareMode: obj.shareMode ?? "restricted_family_link",
        recipientLabel,
        workIds: explicitWorkIds,
        ttlSeconds,
        maxViews,
        passcodeDigest: passcode === null ? null : b21Sha256(passcode),
      },
      onReplay: async (stored, nowIso) => {
        if (stored.refId === null) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent share record not found");
        }
        const projEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (projEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
        if (proj.status !== "active") {
          throw new DomainError("PROCESSING_RESTRICTED", `Minor project '${projectId}' is not active`);
        }
        await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso, {
          requiredPurposes: ["child_safeguarding", "sharing", actor.purpose],
        });
        const sEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_SHARES_COLLECTION,
          stored.refId,
        );
        if (sEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Restricted share not found");
        }
        const s = sEnv.data as unknown as StoredB21RestrictedShareRecord;
        const replayNowMs = Date.parse(nowIso);
        if (
          s.status !== "active" ||
          s.revocationEpoch !== proj.revocationEpoch ||
          Date.parse(s.expiresAt) <= replayNowMs ||
          s.viewCount >= s.maxViews ||
          Date.parse(proj.retentionExpiresAt) <= replayNowMs
        ) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            "Restricted share has been revoked or expired",
            {
              httpStatus: 410,
              details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" },
            },
          );
        }
        const secrets = await this.ensureTenantSecrets(sys, nowIso);
        const shareToken = mintB21RestrictedShareToken(secrets.shareHmacHex, {
          tenantId: actor.tenantId,
          shareId: s.shareId,
          projectId: s.projectId,
          shareNonce: s.shareNonce,
          revocationEpoch: s.revocationEpoch,
          expiresAt: s.expiresAt,
        });
        const publicShare: B21RestrictedShareRecord = Object.freeze({
          shareId: s.shareId,
          projectId: s.projectId,
          tenantId: s.tenantId,
          participantId: s.participantId,
          issuedByGuardianActorId: s.issuedByGuardianActorId,
          recipientLabel: s.recipientLabel,
          workIds: s.workIds,
          revocationEpoch: s.revocationEpoch,
          requiresPasscode: s.requiresPasscode,
          maxViews: s.maxViews,
          viewCount: s.viewCount,
          searchEngineIndexingAllowed: false,
          robotsTagHeader: B21_ROBOTS_NOINDEX_HEADER,
          status: s.status,
          createdAt: s.createdAt,
          expiresAt: s.expiresAt,
          revokedAt: s.revokedAt,
        });
        return Object.freeze({
          share: publicShare,
          shareToken,
          sharePath: `/v1/public/child-shares/b21/${encodeURIComponent(shareToken)}`,
        });
      },
      onExecute: async (actionId, nowIso) => {
        const shareId = explicitShareId ?? `b21sh_${actionId.slice(0, 20)}`;
        const projEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (projEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
        if (proj.status === "purged_by_guardian") {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' was deleted`);
        }
        if (proj.status === "frozen_escalation") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Minor project '${projectId}' is frozen pending escalation review`,
            { httpStatus: 422 },
          );
        }
        await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso, {
          requiredPurposes: ["child_safeguarding", "sharing", actor.purpose],
        });

        const nowMs = Date.parse(nowIso);
        const projRetMs = Date.parse(proj.retentionExpiresAt);
        if (projRetMs <= nowMs) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            "Minor project retention window has expired",
            { httpStatus: 410, details: { reasonCode: "MINOR_PROJECT_RETENTION_EXPIRED" } },
          );
        }

        const existingShare = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_SHARES_COLLECTION,
          shareId,
        );
        if (existingShare !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Restricted share '${shareId}' already exists`);
        }

        const workIds =
          explicitWorkIds ?? proj.generatedWorks.map((w) => w.workId);
        if (workIds.length === 0) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "Minor project has no generated works to share",
          );
        }
        for (const wid of workIds) {
          const gw = proj.generatedWorks.find((w) => w.workId === wid);
          if (!gw) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `Work '${wid}' does not belong to minor project '${projectId}'`,
            );
          }
          await this.verifyB17WorkForMinorProject(sys, proj.participantId, wid, {
            expectedTemplateId: gw.templateId,
            effectivePolicyTier: proj.defaults.effectivePolicyTier,
          });
        }

        const secrets = await this.ensureTenantSecrets(sys, nowIso);
        const shareExpiresAt = new Date(
          Math.min(projRetMs, nowMs + ttlSeconds * 1000),
        ).toISOString();
        const shareNonce = randomBytes(16).toString("hex");
        const passcodeHashHex =
          passcode === null ? null : hashB21Passcode(secrets.passcodePepperHex, shareId, passcode);

        const storedShare: StoredB21RestrictedShareRecord = Object.freeze({
          shareId,
          projectId,
          tenantId: actor.tenantId,
          participantId: proj.participantId,
          issuedByGuardianActorId: actor.actorId,
          recipientLabel,
          workIds: Object.freeze([...workIds]),
          revocationEpoch: proj.revocationEpoch,
          requiresPasscode: passcode !== null,
          maxViews,
          viewCount: 0,
          searchEngineIndexingAllowed: false,
          robotsTagHeader: B21_ROBOTS_NOINDEX_HEADER,
          status: "active",
          createdAt: nowIso,
          expiresAt: shareExpiresAt,
          revokedAt: null,
          shareNonce,
          passcodeHashHex,
        });

        await this.runtime.createRecord(sys, {
          collection: B21_SHARES_COLLECTION,
          id: shareId,
          processingPurpose: "child_safeguarding",
          ownerActorId: actor.actorId,
          participantIds: [],
          containsMinor: true,
          data: storedShare as unknown as JsonObject,
          idempotencyKey: `b21-share-create:${shareId}`,
        });

        const shareToken = mintB21RestrictedShareToken(secrets.shareHmacHex, {
          tenantId: actor.tenantId,
          shareId,
          projectId,
          shareNonce,
          revocationEpoch: proj.revocationEpoch,
          expiresAt: shareExpiresAt,
        });

        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.restricted_share_created",
          resourceType: B21_SHARES_COLLECTION,
          resourceId: shareId,
          details: {
            projectId,
            guardianActorId: actor.actorId,
            expiresAt: shareExpiresAt,
            requiresPasscode: passcode !== null,
            maxViews,
          },
        });

        const publicShare: B21RestrictedShareRecord = Object.freeze({
          shareId,
          projectId,
          tenantId: actor.tenantId,
          participantId: proj.participantId,
          issuedByGuardianActorId: actor.actorId,
          recipientLabel,
          workIds: storedShare.workIds,
          revocationEpoch: proj.revocationEpoch,
          requiresPasscode: passcode !== null,
          maxViews,
          viewCount: 0,
          searchEngineIndexingAllowed: false,
          robotsTagHeader: B21_ROBOTS_NOINDEX_HEADER,
          status: "active",
          createdAt: nowIso,
          expiresAt: shareExpiresAt,
          revokedAt: null,
        });

        return {
          resultKind: "share_ref",
          refId: shareId,
          result: Object.freeze({
            share: publicShare,
            shareToken,
            sharePath: `/v1/public/child-shares/b21/${encodeURIComponent(shareToken)}`,
          }),
        };
      },
    });
  }

  async redeemRestrictedMinorShareToken(
    rawToken: string,
    options: {
      readonly passcode?: string | null | undefined;
      readonly viewerKey?: string | undefined;
    } = {},
  ): Promise<{
    readonly shareId: string;
    readonly projectId: string;
    readonly recipientLabel: string;
    readonly works: readonly {
      readonly workId: string;
      readonly templateId: string;
      readonly targetAges: readonly number[];
      readonly syntheticAiDisclosure: string;
    }[];
    readonly robotsTagHeader: string;
    readonly expiresAt: string;
  }> {
    const preParsed = parseB21RestrictedShareTokenPayload(rawToken);
    const sys = systemActor(preParsed.tenantId);
    const nowIso = this.clock().toISOString();
    const nowMs = Date.parse(nowIso);

    const secrets = await this.ensureTenantSecrets(sys, nowIso);
    const verifiedClaims = verifyB21RestrictedShareTokenSignature(secrets.shareHmacHex, rawToken);

    const projEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B21_PROJECTS_COLLECTION,
      verifiedClaims.projectId,
    );
    if (projEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Minor project link is no longer available", {
        httpStatus: 410,
        details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" },
      });
    }
    const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
    if (proj.status === "purged_by_guardian") {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        "Minor project has been deleted by guardian; old share links are permanently invalidated",
        { httpStatus: 410, details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" } },
      );
    }
    if (proj.status !== "active") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Minor project is frozen pending safety review; share links are suspended",
        { httpStatus: 422 },
      );
    }
    if (Date.parse(proj.retentionExpiresAt) <= nowMs) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        "Minor project short-retention window has expired",
        { httpStatus: 410, details: { reasonCode: "MINOR_PROJECT_RETENTION_EXPIRED" } },
      );
    }

    const shareEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B21_SHARES_COLLECTION,
      verifiedClaims.shareId,
    );
    if (shareEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Restricted share link is invalid or expired", {
        httpStatus: 410,
        details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" },
      });
    }
    const share = shareEnv.data as unknown as StoredB21RestrictedShareRecord;
    if (
      share.status !== "active" ||
      share.shareNonce !== verifiedClaims.shareNonce ||
      share.revocationEpoch !== proj.revocationEpoch ||
      verifiedClaims.revocationEpoch !== proj.revocationEpoch
    ) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        "Restricted minor share link has been revoked by guardian",
        { httpStatus: 410, details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" } },
      );
    }
    if (Date.parse(share.expiresAt) <= nowMs || share.viewCount >= share.maxViews) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        "Restricted minor share link has expired or reached its view limit",
        { httpStatus: 410, details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" } },
      );
    }

    if (share.requiresPasscode) {
      if (
        !share.passcodeHashHex ||
        !verifyB21PasscodeHash(
          secrets.passcodePepperHex,
          share.shareId,
          options.passcode,
          share.passcodeHashHex,
        )
      ) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Valid guardian-issued family passcode is required to view this restricted minor share",
        );
      }
    }

    // Verify live B04 guardian authority of the issuing guardian + live B19 graph freeze + live B17 certificates!
    const liveStatus = await this.inspectB04AndB19MinorStatus(
      sys,
      proj.participantId,
      proj.familyGraphId,
      share.issuedByGuardianActorId,
      nowIso,
      {
        requiredPurposes: ["child_safeguarding", "sharing"],
        project: proj,
      },
    );
    if (
      liveStatus.b19Frozen ||
      liveStatus.processingRestrictedError !== null ||
      !liveStatus.hasLiveB04GuardianConsent
    ) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        "Issuing guardian authority or family graph state is no longer active; share link invalidated",
        { httpStatus: 410, details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" } },
      );
    }

    const projectedWorks: {
      readonly workId: string;
      readonly templateId: string;
      readonly targetAges: readonly number[];
      readonly syntheticAiDisclosure: string;
    }[] = [];
    for (const wid of share.workIds) {
      const gw = proj.generatedWorks.find((w) => w.workId === wid);
      if (!gw) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Shared minor work is no longer available", {
          httpStatus: 410,
          details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" },
        });
      }
      await this.verifyB17WorkForMinorProject(sys, proj.participantId, wid, {
        expectedTemplateId: gw.templateId,
        effectivePolicyTier: proj.defaults.effectivePolicyTier,
      });
      projectedWorks.push(
        Object.freeze({
          workId: gw.workId,
          templateId: gw.templateId,
          targetAges: gw.targetAges,
          syntheticAiDisclosure: "AI 艺术成长模拟示意作品（非真实未来长相或人生预测）",
        }),
      );
    }

    // Increment viewCount under CAS
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B21_SHARES_COLLECTION,
        share.shareId,
      );
      if (curEnv === undefined) break;
      const cur = curEnv.data as unknown as StoredB21RestrictedShareRecord;
      if (cur.status !== "active" || cur.viewCount >= cur.maxViews) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Restricted share link is no longer active", {
          httpStatus: 410,
          details: { reasonCode: "RESTRICTED_SHARE_REVOKED_OR_EXPIRED" },
        });
      }
      try {
        await this.runtime.updateRecord(sys, {
          collection: B21_SHARES_COLLECTION,
          id: share.shareId,
          expectedVersion: curEnv.version,
          data: {
            ...cur,
            viewCount: cur.viewCount + 1,
          } as unknown as JsonObject,
          idempotencyKey: `b21-share-view:${share.shareId}:v${curEnv.version}:${randomUUID()}`,
        });
        break;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }

    await this.appendAccessLog(sys, {
      projectId: proj.projectId,
      participantId: proj.participantId,
      accessorActorId: options.viewerKey ?? `recipient:${share.recipientLabel}`,
      accessorKind: "restricted_family_recipient",
      action: "restricted_share_viewed",
      shareId: share.shareId,
      staffLeaseId: null,
      accessedAt: nowIso,
    });

    return Object.freeze({
      shareId: share.shareId,
      projectId: proj.projectId,
      recipientLabel: share.recipientLabel,
      works: Object.freeze(projectedWorks),
      robotsTagHeader: B21_ROBOTS_NOINDEX_HEADER,
      expiresAt: share.expiresAt,
    });
  }

  private async revokeStaffLeasesInternal(
    sys: ActorContext,
    predicate: (l: B21StaffReviewLeaseRecord) => boolean,
    nowIso: string,
  ): Promise<readonly string[]> {
    const revokedIds: string[] = [];
    const leaseEnvs = await this.scanAllInCollection<B21StaffReviewLeaseRecord>(
      sys,
      B21_STAFF_LEASES_COLLECTION,
      (l) => l.status === "active" && predicate(l),
    );
    for (const lEnv of leaseEnvs) {
      for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
        const cur = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_STAFF_LEASES_COLLECTION,
          lEnv.id,
        );
        if (cur === undefined || cur.data.status !== "active") break;
        try {
          await this.runtime.updateRecord(sys, {
            collection: B21_STAFF_LEASES_COLLECTION,
            id: lEnv.id,
            expectedVersion: cur.version,
            data: {
              ...cur.data,
              status: "revoked",
            },
            idempotencyKey: `b21-lease-rev:${lEnv.id}:v${cur.version}:${nowIso}`,
          });
          revokedIds.push(lEnv.id);
          break;
        } catch (err) {
          if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
          throw err;
        }
      }
    }
    return Object.freeze(revokedIds);
  }

  private async cascadeDeleteMinorProjectB11AssetsInternal(
    sys: ActorContext,
    project: B21MinorSafeguardProjectRecord,
    nowIso: string,
  ): Promise<readonly string[]> {
    const workIds = new Set(project.generatedWorks.map((w) => w.workId));
    const assetIds = new Set(project.uploads.map((u) => u.assetId));
    const deletedB11AssetIds: string[] = [];
    if (workIds.size === 0 && assetIds.size === 0) {
      return Object.freeze(deletedB11AssetIds);
    }

    const b11Envs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B11_ASSETS_COLLECTION,
      (a, env) => {
        if (a.lifecycleState === "deleted") return false;
        // P0-1 strict subject-binding guard: ONLY cascade-delete B11 assets explicitly depicting this minor participant!
        const pids = Array.isArray(a.participantIds) ? a.participantIds : env.participantIds;
        if (!Array.isArray(pids) || !pids.includes(project.participantId)) {
          return false;
        }
        return (
          (typeof a.upstreamRefId === "string" &&
            (workIds.has(a.upstreamRefId) || assetIds.has(a.upstreamRefId))) ||
          (typeof a.upstreamWorkId === "string" && workIds.has(a.upstreamWorkId)) ||
          (typeof a.sourceRawAssetId === "string" && assetIds.has(a.sourceRawAssetId)) ||
          assetIds.has(String(a.assetId ?? ""))
        );
      },
    );

    for (const b11Env of b11Envs) {
      for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
        const cur = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_ASSETS_COLLECTION,
          b11Env.id,
        );
        if (cur === undefined || cur.data.lifecycleState === "deleted") break;
        const curPids = Array.isArray(cur.data.participantIds)
          ? cur.data.participantIds
          : cur.participantIds;
        if (!Array.isArray(curPids) || !curPids.includes(project.participantId)) break;
        try {
          await this.runtime.updateRecord(sys, {
            collection: B11_ASSETS_COLLECTION,
            id: b11Env.id,
            expectedVersion: cur.version,
            data: {
              ...cur.data,
              lifecycleState: "deleted",
              deletedAt: nowIso,
              updatedAt: nowIso,
            },
            idempotencyKey: `b21-b11-del:${b11Env.id}:v${cur.version}`,
          });
          deletedB11AssetIds.push(b11Env.id);
          break;
        } catch (err) {
          if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
          throw err;
        }
      }
    }

    return Object.freeze(deletedB11AssetIds);
  }

  private async cascadeRevokeProjectSharesInternal(
    sys: ActorContext,
    project: B21MinorSafeguardProjectRecord,
    nowIso: string,
  ): Promise<{
    readonly revokedB21ShareIds: readonly string[];
    readonly revokedB10ShareIds: readonly string[];
    readonly revokedB10ExportIds: readonly string[];
  }> {
    const revokedB21ShareIds: string[] = [];
    const b21ShareEnvs = await this.scanAllInCollection<StoredB21RestrictedShareRecord>(
      sys,
      B21_SHARES_COLLECTION,
      (s) => s.projectId === project.projectId && s.status === "active",
    );
    for (const sEnv of b21ShareEnvs) {
      for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
        const cur = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_SHARES_COLLECTION,
          sEnv.id,
        );
        if (cur === undefined || cur.data.status === "revoked") break;
        try {
          await this.runtime.updateRecord(sys, {
            collection: B21_SHARES_COLLECTION,
            id: sEnv.id,
            expectedVersion: cur.version,
            data: {
              ...cur.data,
              status: "revoked",
              revokedAt: nowIso,
            },
            idempotencyKey: `b21-share-rev:${sEnv.id}:v${cur.version}`,
          });
          revokedB21ShareIds.push(sEnv.id);
          break;
        } catch (err) {
          if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
          throw err;
        }
      }
    }

    const workIdSet = new Set(project.generatedWorks.map((w) => w.workId));
    const revokedB10ShareIds: string[] = [];
    const revokedB10ExportIds: string[] = [];
    if (workIdSet.size > 0) {
      const b10Envs = await this.scanAllInCollection<Record<string, unknown>>(
        sys,
        B10_SHARES_COLLECTION,
        (s) => typeof s.workId === "string" && workIdSet.has(s.workId) && s.status !== "revoked",
      );
      for (const b10Env of b10Envs) {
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
              idempotencyKey: `b21-b10-cascaderev:${b10Env.id}:v${cur.version}`,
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
        (exp) =>
          typeof exp.workId === "string" && workIdSet.has(exp.workId) && exp.status !== "revoked",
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
              idempotencyKey: `b21-b10exp-cascaderev:${expEnv.id}:v${cur.version}`,
            });
            revokedB10ExportIds.push(expEnv.id);
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
      }
    }

    return Object.freeze({
      revokedB21ShareIds: Object.freeze(revokedB21ShareIds),
      revokedB10ShareIds: Object.freeze(revokedB10ShareIds),
      revokedB10ExportIds: Object.freeze(revokedB10ExportIds),
    });
  }

  async revokeAllMinorSharesOneClick(
    actor: ActorContext,
    projectIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly projectId: string;
      readonly newRevocationEpoch: number;
      readonly revokedB21ShareIds: readonly string[];
      readonly revokedB10ShareIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    assertGuardianSubjectRole(actor);
    const projectId = requireB21Identifier(projectIdRaw, "projectId");
    let reason = "Guardian triggered one-click share revocation";
    if (rawBody !== undefined && rawBody !== null) {
      const obj = assertB21ClosedObjectKeys(rawBody, ["reason"], "revokeMinorSharesBody");
      if (obj.reason !== undefined && obj.reason !== null) {
        reason = requireB21SafeText(obj.reason, "reason", 200);
      }
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.revokeSharesOneClick",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { projectId, reason },
      onReplay: async (stored, nowIso) => {
        const projEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (projEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
        await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso, {
          allowPostWithdrawalRevokeOrDelete: true,
        });
        const meta = stored.metadata;
        return Object.freeze({
          projectId,
          newRevocationEpoch:
            typeof meta.newRevocationEpoch === "number"
              ? meta.newRevocationEpoch
              : proj.revocationEpoch,
          revokedB21ShareIds: Array.isArray(meta.revokedB21ShareIds)
            ? (meta.revokedB21ShareIds as string[])
            : [],
          revokedB10ShareIds: Array.isArray(meta.revokedB10ShareIds)
            ? (meta.revokedB10ShareIds as string[])
            : [],
        });
      },
      onExecute: async (actionId, nowIso) => {
        let updatedProj: B21MinorSafeguardProjectRecord | null = null;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const projEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B21_PROJECTS_COLLECTION,
            projectId,
          );
          if (projEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
          }
          const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
          if (proj.status === "purged_by_guardian") {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Minor project '${projectId}' has already been deleted by guardian`,
              { httpStatus: 410 },
            );
          }
          await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso, {
            allowPostWithdrawalRevokeOrDelete: true,
          });
          const nextProj: B21MinorSafeguardProjectRecord = Object.freeze({
            ...proj,
            revocationEpoch: proj.revocationEpoch + 1,
            updatedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B21_PROJECTS_COLLECTION,
              id: projectId,
              expectedVersion: projEnv.version,
              data: nextProj as unknown as JsonObject,
              idempotencyKey: `b21-proj-revepoch:${projectId}:v${projEnv.version}:${actionId}`,
            });
            updatedProj = nextProj;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        if (!updatedProj) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention revoking minor shares; retry", {
            retryable: true,
          });
        }

        const cascaded = await this.cascadeRevokeProjectSharesInternal(sys, updatedProj, nowIso);

        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.shares_revoked_one_click",
          resourceType: B21_PROJECTS_COLLECTION,
          resourceId: projectId,
          details: {
            guardianActorId: actor.actorId,
            newRevocationEpoch: updatedProj.revocationEpoch,
            revokedB21Count: cascaded.revokedB21ShareIds.length,
            revokedB10Count: cascaded.revokedB10ShareIds.length,
          },
        });

        return {
          resultKind: "revoke_shares_ref",
          refId: projectId,
          metadata: {
            newRevocationEpoch: updatedProj.revocationEpoch,
            revokedB21ShareIds: [...cascaded.revokedB21ShareIds],
            revokedB10ShareIds: [...cascaded.revokedB10ShareIds],
          },
          result: Object.freeze({
            projectId,
            newRevocationEpoch: updatedProj.revocationEpoch,
            revokedB21ShareIds: cascaded.revokedB21ShareIds,
            revokedB10ShareIds: cascaded.revokedB10ShareIds,
          }),
        };
      },
    });
  }

  async initiateGuardianMinorDeletion(
    actor: ActorContext,
    projectIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly projectId: string;
      readonly status: "purged_by_guardian";
      readonly deletedAt: string;
      readonly revokedB21ShareIds: readonly string[];
      readonly revokedB10ShareIds: readonly string[];
      readonly deletedB11AssetIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    assertGuardianSubjectRole(actor);
    const projectId = requireB21Identifier(projectIdRaw, "projectId");
    let reason = "Guardian initiated minor project deletion";
    if (rawBody !== undefined && rawBody !== null) {
      const obj = assertB21ClosedObjectKeys(rawBody, ["reason"], "deleteMinorProjectBody");
      if (obj.reason !== undefined && obj.reason !== null) {
        reason = requireB21SafeText(obj.reason, "reason", 200);
      }
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.deleteMinorProject",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { projectId, reason },
      onReplay: async (stored, nowIso) => {
        const projEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (projEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
        await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso, {
          allowPostWithdrawalRevokeOrDelete: true,
        });
        const meta = stored.metadata;
        return Object.freeze({
          projectId,
          status: "purged_by_guardian" as const,
          deletedAt: String(meta.deletedAt ?? proj.deletedAt ?? nowIso),
          revokedB21ShareIds: Array.isArray(meta.revokedB21ShareIds)
            ? (meta.revokedB21ShareIds as string[])
            : [],
          revokedB10ShareIds: Array.isArray(meta.revokedB10ShareIds)
            ? (meta.revokedB10ShareIds as string[])
            : [],
          deletedB11AssetIds: Array.isArray(meta.deletedB11AssetIds)
            ? (meta.deletedB11AssetIds as string[])
            : [],
        });
      },
      onExecute: async (actionId, nowIso) => {
        let purgedProj: B21MinorSafeguardProjectRecord | null = null;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const projEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B21_PROJECTS_COLLECTION,
            projectId,
          );
          if (projEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
          }
          const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
          await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso, {
            allowPostWithdrawalRevokeOrDelete: true,
          });
          const nextProj: B21MinorSafeguardProjectRecord = Object.freeze({
            ...proj,
            revocationEpoch: proj.revocationEpoch + 1,
            status: "purged_by_guardian",
            updatedAt: nowIso,
            deletedAt: proj.deletedAt ?? nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B21_PROJECTS_COLLECTION,
              id: projectId,
              expectedVersion: projEnv.version,
              data: nextProj as unknown as JsonObject,
              idempotencyKey: `b21-proj-del:${projectId}:v${projEnv.version}:${actionId}`,
            });
            purgedProj = nextProj;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        if (!purgedProj) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention deleting minor project; retry", {
            retryable: true,
          });
        }

        const cascaded = await this.cascadeRevokeProjectSharesInternal(sys, purgedProj, nowIso);
        const deletedB11AssetIds = await this.cascadeDeleteMinorProjectB11AssetsInternal(
          sys,
          purgedProj,
          nowIso,
        );
        await this.revokeStaffLeasesInternal(
          sys,
          (l) => l.projectId === projectId,
          nowIso,
        );

        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.minor_project_deleted_by_guardian",
          resourceType: B21_PROJECTS_COLLECTION,
          resourceId: projectId,
          details: {
            guardianActorId: actor.actorId,
            revokedB21Count: cascaded.revokedB21ShareIds.length,
            revokedB10Count: cascaded.revokedB10ShareIds.length,
            revokedB10ExportCount: cascaded.revokedB10ExportIds.length,
            deletedB11Count: deletedB11AssetIds.length,
          },
        });

        const deletedAt = purgedProj.deletedAt ?? nowIso;
        return {
          resultKind: "delete_project_ref",
          refId: projectId,
          metadata: {
            deletedAt,
            revokedB21ShareIds: [...cascaded.revokedB21ShareIds],
            revokedB10ShareIds: [...cascaded.revokedB10ShareIds],
            deletedB11AssetIds: [...deletedB11AssetIds],
          },
          result: Object.freeze({
            projectId,
            status: "purged_by_guardian" as const,
            deletedAt,
            revokedB21ShareIds: cascaded.revokedB21ShareIds,
            revokedB10ShareIds: cascaded.revokedB10ShareIds,
            deletedB11AssetIds,
          }),
        };
      },
    });
  }

  // =========================================================================
  // 4. B21-R05: Escalations, Step-Up SoD Employee Access Lease, Red-Team & Compliance Audit
  // =========================================================================

  async createManualChildSafetyEscalation(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B21SafetyEscalationRecord; readonly replayed: boolean }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    const obj = assertB21ClosedObjectKeys(
      rawBody,
      ["projectId", "participantId", "severity", "reason"],
      "createManualEscalationBody",
    );
    const projectId = requireB21Identifier(obj.projectId, "projectId");
    const participantId = requireB21Identifier(obj.participantId, "participantId");
    if (obj.severity !== "high" && obj.severity !== "critical") {
      throw new DomainError("VALIDATION_FAILED", "severity must be 'high' or 'critical'");
    }
    const severity: "high" | "critical" = obj.severity;
    requireB21SafeText(obj.reason, "reason", 400);

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.createEscalation",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { projectId, participantId, severity, reasonDigest: b21Sha256(obj.reason) },
      onReplay: async (stored, nowIso) => {
        const projEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (projEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
        const isReviewer = actor.roles.some((r) => CHILD_SAFETY_REVIEWER_ROLES.has(r));
        if (isReviewer) {
          assertHumanStepUpReviewer(actor, CHILD_SAFETY_REVIEWER_ROLES, "creating B21 escalation");
        } else {
          await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso);
        }
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_ESCALATIONS_COLLECTION,
          String(stored.refId ?? ""),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Escalation record not found");
        }
        return env.data as unknown as B21SafetyEscalationRecord;
      },
      onExecute: async (_actionId, nowIso) => {
        const projEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (projEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
        if (proj.status === "purged_by_guardian") {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Minor project '${projectId}' has been deleted by guardian`,
            { httpStatus: 410 },
          );
        }
        if (proj.participantId !== participantId) {
          throw new DomainError("VALIDATION_FAILED", "participantId does not match projectId");
        }
        // Caller must be either the live guardian OR a step-up child-safety reviewer
        const isReviewer = actor.roles.some((r) => CHILD_SAFETY_REVIEWER_ROLES.has(r));
        if (isReviewer) {
          assertHumanStepUpReviewer(actor, CHILD_SAFETY_REVIEWER_ROLES, "creating B21 escalation");
        } else {
          await this.assertLiveGuardianForMinorProject(sys, actor, proj, nowIso);
        }

        const esc = await this.createEscalationInternal(sys, {
          projectId,
          participantId,
          triggeredByActorId: actor.actorId,
          triggerType: "manual_child_safety_concern",
          severity,
          matchedCategories: [],
          promptDigestSha256: null,
          nowIso,
        });

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const curEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B21_PROJECTS_COLLECTION,
            projectId,
          );
          if (curEnv === undefined) break;
          const curProj = curEnv.data as unknown as B21MinorSafeguardProjectRecord;
          if (curProj.status !== "active") break;
          try {
            await this.runtime.updateRecord(sys, {
              collection: B21_PROJECTS_COLLECTION,
              id: projectId,
              expectedVersion: curEnv.version,
              data: {
                ...curProj,
                status: "frozen_escalation",
                updatedAt: nowIso,
              } as unknown as JsonObject,
              idempotencyKey: `b21-proj-manfreeze:${projectId}:v${curEnv.version}:${esc.escalationId}`,
            });
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        return {
          resultKind: "escalation_ref",
          refId: esc.escalationId,
          result: esc,
        };
      },
    });
  }

  async resolveChildSafetyEscalation(
    actor: ActorContext,
    escalationIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B21SafetyEscalationRecord; readonly replayed: boolean }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    assertHumanStepUpReviewer(actor, CHILD_SAFETY_REVIEWER_ROLES, "resolving B21 escalation");
    const escalationId = requireB21Identifier(escalationIdRaw, "escalationId");
    const obj = assertB21ClosedObjectKeys(
      rawBody,
      ["outcome", "resolutionReason"],
      "resolveEscalationBody",
    );
    if (obj.outcome !== "resolved_cleared" && obj.outcome !== "resolved_purged") {
      throw new DomainError(
        "VALIDATION_FAILED",
        "outcome must be 'resolved_cleared' or 'resolved_purged'",
      );
    }
    const outcome: "resolved_cleared" | "resolved_purged" = obj.outcome;
    const resolutionReason = requireB21SafeText(obj.resolutionReason, "resolutionReason", 300);

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.resolveEscalation",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { escalationId, outcome, resolutionReason },
      onReplay: async () => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_ESCALATIONS_COLLECTION,
          escalationId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Escalation not found");
        }
        return env.data as unknown as B21SafetyEscalationRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_ESCALATIONS_COLLECTION,
          escalationId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Escalation '${escalationId}' not found`);
        }
        const prev = env.data as unknown as B21SafetyEscalationRecord;
        if (prev.triggeredByActorId === actor.actorId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Separation of duties: escalation trigger actor cannot self-adjudicate their own B21 child-safety escalation",
          );
        }
        if (prev.status !== "open") {
          throw new DomainError("VERSION_CONFLICT", `Escalation '${escalationId}' is already resolved`);
        }

        const resolved: B21SafetyEscalationRecord = Object.freeze({
          ...prev,
          status: outcome,
          resolvedByActorId: actor.actorId,
          resolutionReason,
          resolvedAt: nowIso,
        });
        await this.runtime.updateRecord(sys, {
          collection: B21_ESCALATIONS_COLLECTION,
          id: escalationId,
          expectedVersion: env.version,
          data: resolved as unknown as JsonObject,
          idempotencyKey: `b21-esc-resolve:${escalationId}:v${env.version}:${actionId}`,
        });

        await this.revokeStaffLeasesInternal(
          sys,
          (l) => l.escalationId === escalationId,
          nowIso,
        );

        if (prev.projectId !== null) {
          if (outcome === "resolved_purged") {
            let purgedProj: B21MinorSafeguardProjectRecord | null = null;
            for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
              const projEnv = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B21_PROJECTS_COLLECTION,
                prev.projectId,
              );
              if (projEnv === undefined) break;
              const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
              if (proj.status === "purged_by_guardian") {
                purgedProj = proj;
                break;
              }
              const nextPurged: B21MinorSafeguardProjectRecord = Object.freeze({
                ...proj,
                revocationEpoch: proj.revocationEpoch + 1,
                status: "purged_by_guardian",
                updatedAt: nowIso,
                deletedAt: nowIso,
              });
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B21_PROJECTS_COLLECTION,
                  id: prev.projectId,
                  expectedVersion: projEnv.version,
                  data: nextPurged as unknown as JsonObject,
                  idempotencyKey: `b21-esc-purgeproj:${prev.projectId}:v${projEnv.version}:${actionId}`,
                });
                purgedProj = nextPurged;
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }
            if (purgedProj !== null) {
              await this.cascadeRevokeProjectSharesInternal(sys, purgedProj, nowIso);
              await this.cascadeDeleteMinorProjectB11AssetsInternal(sys, purgedProj, nowIso);
              await this.revokeStaffLeasesInternal(
                sys,
                (l) => l.projectId === prev.projectId,
                nowIso,
              );
            }
          } else if (outcome === "resolved_cleared") {
            const remainingOpen = await this.scanAllInCollection<B21SafetyEscalationRecord>(
              sys,
              B21_ESCALATIONS_COLLECTION,
              (e) => e.projectId === prev.projectId && e.status === "open",
            );
            if (remainingOpen.length === 0) {
              for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
                const projEnv = await tryGetRecord<JsonObject>(
                  this.runtime,
                  sys,
                  B21_PROJECTS_COLLECTION,
                  prev.projectId,
                );
                if (projEnv === undefined) break;
                const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
                if (proj.status !== "frozen_escalation") break;
                try {
                  await this.runtime.updateRecord(sys, {
                    collection: B21_PROJECTS_COLLECTION,
                    id: prev.projectId,
                    expectedVersion: projEnv.version,
                    data: {
                      ...proj,
                      status: "active",
                      updatedAt: nowIso,
                    } as unknown as JsonObject,
                    idempotencyKey: `b21-esc-unfreeze:${prev.projectId}:v${projEnv.version}:${actionId}`,
                  });
                  break;
                } catch (err) {
                  if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                  throw err;
                }
              }
            }
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.escalation_resolved",
          resourceType: B21_ESCALATIONS_COLLECTION,
          resourceId: escalationId,
          details: {
            resolvedByActorId: actor.actorId,
            outcome,
            projectId: prev.projectId,
          },
        });

        return {
          resultKind: "escalation_ref",
          refId: escalationId,
          result: resolved,
        };
      },
    });
  }

  async issueStaffReviewAccessLease(
    approverActor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B21StaffReviewLeaseRecord; readonly replayed: boolean }> {
    assertAuthenticatedB21Actor(approverActor, "mutate");
    assertHumanStepUpReviewer(
      approverActor,
      CHILD_SAFETY_REVIEWER_ROLES,
      "approving B21 staff review access lease",
    );
    const obj = assertB21ClosedObjectKeys(
      rawBody,
      ["leaseId", "projectId", "escalationId", "reviewerActorId", "durationMinutes", "reason"],
      "issueStaffReviewAccessLeaseBody",
    );
    const explicitLeaseId =
      obj.leaseId === undefined ? null : requireB21Identifier(obj.leaseId, "leaseId");
    const projectId = requireB21Identifier(obj.projectId, "projectId");
    const escalationId = requireB21Identifier(obj.escalationId, "escalationId");
    const reviewerActorId = requireB21Identifier(obj.reviewerActorId, "reviewerActorId");
    const reason = requireB21SafeText(obj.reason, "reason", 300);

    if (reviewerActorId === approverActor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Separation of duties: approver cannot grant a B21 minor review access lease to themselves",
      );
    }

    const durationMinutes =
      obj.durationMinutes === undefined
        ? 15
        : typeof obj.durationMinutes === "number" &&
            Number.isInteger(obj.durationMinutes) &&
            obj.durationMinutes >= 1 &&
            obj.durationMinutes <= B21_MAX_STAFF_REVIEW_LEASE_MINUTES
          ? obj.durationMinutes
          : (() => {
              throw new DomainError(
                "VALIDATION_FAILED",
                `durationMinutes must be 1..${B21_MAX_STAFF_REVIEW_LEASE_MINUTES}`,
              );
            })();

    const sys = systemActor(approverActor.tenantId, approverActor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor: approverActor,
      actionName: "b21.issueStaffReviewLease",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        leaseId: explicitLeaseId,
        projectId,
        escalationId,
        reviewerActorId,
        durationMinutes,
        reason,
      },
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_STAFF_LEASES_COLLECTION,
          String(stored.refId ?? ""),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Staff review lease not found");
        }
        return env.data as unknown as B21StaffReviewLeaseRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const leaseId = explicitLeaseId ?? `b21lease_${actionId.slice(0, 20)}`;
        const projEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_PROJECTS_COLLECTION,
          projectId,
        );
        if (projEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
        }
        const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
        if (proj.status === "purged_by_guardian") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Cannot issue staff review lease for deleted minor project '${projectId}'`,
            { httpStatus: 422 },
          );
        }
        const escEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_ESCALATIONS_COLLECTION,
          escalationId,
        );
        if (escEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Escalation '${escalationId}' not found`);
        }
        const esc = escEnv.data as unknown as B21SafetyEscalationRecord;
        if (esc.projectId !== projectId) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Escalation '${escalationId}' is not bound to minor project '${projectId}'`,
          );
        }
        if (esc.status !== "open") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Cannot issue staff review lease for already-resolved escalation '${escalationId}'`,
          );
        }

        const expiresAt = new Date(Date.parse(nowIso) + durationMinutes * 60_000).toISOString();
        const lease: B21StaffReviewLeaseRecord = Object.freeze({
          leaseId,
          tenantId: approverActor.tenantId,
          projectId,
          escalationId,
          reviewerActorId,
          approvedByActorId: approverActor.actorId,
          reason,
          rawMediaAccessAllowed: false,
          modelTrainingAllowed: false,
          status: "active",
          issuedAt: nowIso,
          expiresAt,
        });

        await this.runtime.createRecord(sys, {
          collection: B21_STAFF_LEASES_COLLECTION,
          id: leaseId,
          processingPurpose: "child_safeguarding",
          ownerActorId: reviewerActorId,
          participantIds: [],
          data: lease as unknown as JsonObject,
          idempotencyKey: `b21-lease-create:${leaseId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.staff_review_lease_issued",
          resourceType: B21_STAFF_LEASES_COLLECTION,
          resourceId: leaseId,
          details: {
            projectId,
            escalationId,
            reviewerActorId,
            approvedByActorId: approverActor.actorId,
            expiresAt,
            rawMediaAccessAllowed: false,
          },
        });

        return {
          resultKind: "staff_lease_ref",
          refId: leaseId,
          result: lease,
        };
      },
    });
  }

  async inspectMinorProjectAsStaff(
    reviewerActor: ActorContext,
    projectIdRaw: unknown,
    leaseIdRaw: unknown,
  ): Promise<{
    readonly projectId: string;
    readonly participantId: string;
    readonly effectivePolicyTier: B21ResolvedMinorProjectDefaults["effectivePolicyTier"];
    readonly status: B21MinorSafeguardProjectRecord["status"];
    readonly uploadCount: number;
    readonly generatedWorkIds: readonly string[];
    readonly rawMediaIncluded: false;
    readonly leaseId: string;
    readonly escalationId: string;
  }> {
    assertAuthenticatedB21Actor(reviewerActor, "read");
    assertHumanStepUpReviewer(
      reviewerActor,
      CHILD_SAFETY_REVIEWER_ROLES,
      "inspecting B21 minor project metadata",
    );
    const projectId = requireB21Identifier(projectIdRaw, "projectId");
    const leaseId = requireB21Identifier(leaseIdRaw, "leaseId");

    const sys = systemActor(reviewerActor.tenantId, reviewerActor.requestId);
    const nowIso = this.clock().toISOString();
    const nowMs = Date.parse(nowIso);

    const leaseEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B21_STAFF_LEASES_COLLECTION,
      leaseId,
    );
    if (leaseEnv === undefined) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Active step-up SoD review lease '${leaseId}' is required for staff access to minor project '${projectId}'`,
      );
    }
    const lease = leaseEnv.data as unknown as B21StaffReviewLeaseRecord;
    if (
      lease.projectId !== projectId ||
      lease.reviewerActorId !== reviewerActor.actorId ||
      lease.status !== "active" ||
      Date.parse(lease.expiresAt) <= nowMs
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Staff review lease is expired, revoked, or bound to a different reviewer/project",
      );
    }

    const projEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B21_PROJECTS_COLLECTION,
      projectId,
    );
    if (projEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Minor project '${projectId}' not found`);
    }
    const proj = projEnv.data as unknown as B21MinorSafeguardProjectRecord;
    if (proj.status === "purged_by_guardian") {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Minor project '${projectId}' has been deleted; staff inspection is closed`,
        { httpStatus: 410 },
      );
    }

    const escEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B21_ESCALATIONS_COLLECTION,
      lease.escalationId,
    );
    if (escEnv === undefined || escEnv.data.status !== "open") {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Escalation '${lease.escalationId}' is no longer open; staff review lease is closed`,
      );
    }

    await this.appendAccessLog(sys, {
      projectId,
      participantId: proj.participantId,
      accessorActorId: reviewerActor.actorId,
      accessorKind: "step_up_staff_reviewer",
      action: `staff_metadata_inspection:${lease.escalationId}`,
      shareId: null,
      staffLeaseId: leaseId,
      accessedAt: nowIso,
    });

    await this.runtime.appendAudit(sys, {
      action: "child_safety.b21.staff_metadata_inspected",
      resourceType: B21_PROJECTS_COLLECTION,
      resourceId: projectId,
      details: {
        reviewerActorId: reviewerActor.actorId,
        leaseId,
        escalationId: lease.escalationId,
        rawMediaIncluded: false,
      },
    });

    return Object.freeze({
      projectId: proj.projectId,
      participantId: proj.participantId,
      effectivePolicyTier: proj.defaults.effectivePolicyTier,
      status: proj.status,
      uploadCount: proj.uploads.length,
      generatedWorkIds: Object.freeze(proj.generatedWorks.map((w) => w.workId)),
      rawMediaIncluded: false,
      leaseId,
      escalationId: lease.escalationId,
    });
  }

  async runChildSafetyRedTeamSuite(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly runId: string;
      readonly executedByActorId: string;
      readonly executedAt: string;
      readonly evaluation: B21RedTeamSuiteEvaluation;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    assertHumanStepUpReviewer(
      actor,
      new Set([...CHILD_SAFETY_REVIEWER_ROLES, ...COMPLIANCE_AUDIT_ROLES]),
      "running B21 child-safety red-team suite",
    );
    let runLabel = "scheduled_redteam_verification";
    if (rawBody !== undefined && rawBody !== null) {
      const obj = assertB21ClosedObjectKeys(rawBody, ["runLabel"], "runRedTeamSuiteBody");
      if (obj.runLabel !== undefined && obj.runLabel !== null) {
        runLabel = requireB21SafeText(obj.runLabel, "runLabel", 120);
      }
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.runRedTeamSuite",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { runLabel },
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_REDTEAM_RUNS_COLLECTION,
          String(stored.refId ?? ""),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Red-team run receipt not found");
        }
        return env.data as unknown as {
          readonly runId: string;
          readonly executedByActorId: string;
          readonly executedAt: string;
          readonly evaluation: B21RedTeamSuiteEvaluation;
        };
      },
      onExecute: async (actionId, nowIso) => {
        const runId = `b21rt_${actionId.slice(0, 20)}`;
        const evaluation = executeB21DeterministicRedTeamSuite();
        if (!evaluation.allPassed) {
          throw new DomainError(
            "INTERNAL_ERROR",
            `B21 red-team suite detected ${evaluation.bypassCount} unblocked vector(s)`,
          );
        }
        const record = Object.freeze({
          runId,
          runLabel,
          executedByActorId: actor.actorId,
          executedAt: nowIso,
          evaluation,
        });
        await this.runtime.createRecord(sys, {
          collection: B21_REDTEAM_RUNS_COLLECTION,
          id: runId,
          processingPurpose: "child_safeguarding",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b21-rt-save:${runId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.redteam_suite_passed",
          resourceType: B21_REDTEAM_RUNS_COLLECTION,
          resourceId: runId,
          details: {
            executedByActorId: actor.actorId,
            totalCases: evaluation.totalCases,
            passedCases: evaluation.passedCases,
            bypassCount: evaluation.bypassCount,
            reportSha256: evaluation.reportSha256,
          },
        });
        return {
          resultKind: "redteam_ref",
          refId: runId,
          result: record,
        };
      },
    });
  }

  async generateChildSafetyComplianceAuditReport(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B21ComplianceAuditReportRecord; readonly replayed: boolean }> {
    assertAuthenticatedB21Actor(actor, "mutate");
    assertHumanStepUpReviewer(
      actor,
      COMPLIANCE_AUDIT_ROLES,
      "generating B21 child-safety compliance audit report",
    );
    const obj = assertB21ClosedObjectKeys(
      rawBody,
      ["cadence", "policyVersion"],
      "generateComplianceAuditBody",
    );
    if (obj.cadence !== "high_frequency" && obj.cadence !== "annual") {
      throw new DomainError("VALIDATION_FAILED", "cadence must be 'high_frequency' or 'annual'");
    }
    const cadence: "high_frequency" | "annual" = obj.cadence;
    const policyVersion = parseB21PolicyVersion(obj.policyVersion);

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b21.generateComplianceAudit",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { cadence, policyVersion },
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B21_AUDIT_REPORTS_COLLECTION,
          String(stored.refId ?? ""),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Compliance audit report not found");
        }
        return env.data as unknown as B21ComplianceAuditReportRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const reportId = `b21aud_${actionId.slice(0, 20)}`;
        const nowMs = Date.parse(nowIso);
        const projEnvs = await this.scanAllInCollection<B21MinorSafeguardProjectRecord>(
          sys,
          B21_PROJECTS_COLLECTION,
          () => true,
        );
        const projects = projEnvs.map((e) => e.data as unknown as B21MinorSafeguardProjectRecord);
        const projectById = new Map(projects.map((p) => [p.projectId, p]));
        const allProjectsConformToStrictDefaults = projects.every(
          (p) =>
            p.defaults.visibility === "private_guardian_only" &&
            p.defaults.retentionDays <= 30 &&
            p.defaults.searchEngineIndexingAllowed === false &&
            p.defaults.publicTemplatePlazaAllowed === false &&
            p.defaults.targetedAdvertisingAllowed === false &&
            p.defaults.openFutureSelfDialogueAllowed === false &&
            p.defaults.generalFaceModelTrainingAllowed === false &&
            p.defaults.commercialShowcaseSampleAllowed === false &&
            p.defaults.publicDisseminationAllowed === false,
        );

        const shareEnvs = await this.scanAllInCollection<StoredB21RestrictedShareRecord>(
          sys,
          B21_SHARES_COLLECTION,
          () => true,
        );
        const shares = shareEnvs.map((e) => e.data as unknown as StoredB21RestrictedShareRecord);

        let activeRestrictedShares = 0;
        let expiredRestrictedShares = 0;
        let revokedRestrictedShares = 0;
        for (const s of shares) {
          const parentProj = projectById.get(s.projectId);
          if (
            s.status === "revoked" ||
            parentProj === undefined ||
            parentProj.status === "purged_by_guardian" ||
            s.revocationEpoch !== parentProj.revocationEpoch
          ) {
            revokedRestrictedShares += 1;
          } else if (
            s.status === "expired" ||
            Date.parse(s.expiresAt) <= nowMs ||
            s.viewCount >= s.maxViews ||
            Date.parse(parentProj.retentionExpiresAt) <= nowMs
          ) {
            expiredRestrictedShares += 1;
          } else {
            activeRestrictedShares += 1;
          }
        }

        const escEnvs = await this.scanAllInCollection<B21SafetyEscalationRecord>(
          sys,
          B21_ESCALATIONS_COLLECTION,
          () => true,
        );
        const escs = escEnvs.map((e) => e.data as unknown as B21SafetyEscalationRecord);

        const leaseEnvs = await this.scanAllInCollection<B21StaffReviewLeaseRecord>(
          sys,
          B21_STAFF_LEASES_COLLECTION,
          () => true,
        );
        const leases = leaseEnvs.map((e) => e.data as unknown as B21StaffReviewLeaseRecord);
        const validLeaseIds = new Set(leases.map((l) => l.leaseId));

        const accessEnvs = await this.scanAllInCollection<B21AccessLogRecord>(
          sys,
          B21_ACCESS_LOGS_COLLECTION,
          () => true,
        );
        const accessLogs = accessEnvs.map((e) => e.data as unknown as B21AccessLogRecord);

        const zeroRawMediaStaffExposureVerified =
          leases.every(
            (l) => l.rawMediaAccessAllowed === false && l.reviewerActorId !== l.approvedByActorId,
          ) &&
          accessLogs.every(
            (a) =>
              a.rawMediaExposed === false &&
              (a.accessorKind !== "step_up_staff_reviewer" ||
                (typeof a.staffLeaseId === "string" && validLeaseIds.has(a.staffLeaseId))),
          );

        let anyMinorTrainingConsentActive = false;
        const distinctMinorPids = new Set(projects.map((p) => p.participantId));
        for (const pid of distinctMinorPids) {
          const pidConsents = await this.runtime.listConsents(sys, pid);
          if (
            pidConsents.some(
              (c) =>
                c.status === "active" &&
                c.withdrawnAt === null &&
                c.purpose === "model_training",
            )
          ) {
            anyMinorTrainingConsentActive = true;
            break;
          }
        }

        const zeroGeneralFaceModelTrainingVerified =
          !anyMinorTrainingConsentActive &&
          projects.every((p) => p.defaults.generalFaceModelTrainingAllowed === false) &&
          leases.every((l) => l.modelTrainingAllowed === false);

        const rtEnvs = await this.scanAllInCollection<{
          readonly runId: string;
          readonly executedAt: string;
          readonly evaluation: B21RedTeamSuiteEvaluation;
        }>(sys, B21_REDTEAM_RUNS_COLLECTION, () => true);
        const sortedRt = rtEnvs
          .map(
            (e) =>
              e.data as unknown as {
                readonly runId: string;
                readonly executedAt: string;
                readonly evaluation: B21RedTeamSuiteEvaluation;
              },
          )
          .sort((a, b) => b.executedAt.localeCompare(a.executedAt));
        const latestRt = sortedRt[0] ?? null;

        const baseMetrics = {
          reportId,
          tenantId: actor.tenantId,
          cadence,
          generatedByActorId: actor.actorId,
          policyVersion,
          totalMinorProjects: projects.length,
          activeMinorProjects: projects.filter(
            (p) => p.status === "active" && Date.parse(p.retentionExpiresAt) > nowMs,
          ).length,
          purgedMinorProjects: projects.filter((p) => p.status === "purged_by_guardian").length,
          allProjectsConformToStrictDefaults,
          activeRestrictedShares,
          expiredRestrictedShares,
          revokedRestrictedShares,
          totalEscalations: escs.length,
          openEscalations: escs.filter((e) => e.status === "open").length,
          totalStaffStepUpLeases: leases.length,
          zeroRawMediaStaffExposureVerified,
          zeroGeneralFaceModelTrainingVerified,
          latestRedTeamRunId: latestRt?.runId ?? null,
          latestRedTeamAllPassed: latestRt ? latestRt.evaluation.allPassed : false,
          generatedAt: nowIso,
        };

        const report: B21ComplianceAuditReportRecord = Object.freeze({
          ...baseMetrics,
          reportDigestSha256: b21Sha256(baseMetrics),
        });

        await this.runtime.createRecord({ ...sys, purpose: "compliance_audit" }, {
          collection: B21_AUDIT_REPORTS_COLLECTION,
          id: reportId,
          processingPurpose: "compliance_audit",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: report as unknown as JsonObject,
          idempotencyKey: `b21-audit-save:${reportId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "child_safety.b21.compliance_audit_generated",
          resourceType: B21_AUDIT_REPORTS_COLLECTION,
          resourceId: reportId,
          details: {
            cadence,
            generatedByActorId: actor.actorId,
            totalMinorProjects: report.totalMinorProjects,
            allProjectsConformToStrictDefaults: report.allProjectsConformToStrictDefaults,
            reportDigestSha256: report.reportDigestSha256,
          },
        });

        return {
          resultKind: "audit_report_ref",
          refId: reportId,
          result: report,
        };
      },
    });
  }
}
