import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MAX_STEP_UP_TTL_MS,
  type ActorContext,
  type ConsentRecord,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import { B10_EXPORTS_COLLECTION, B10_SHARES_COLLECTION } from "./b10-export-share-service.js";
import { B11_ASSETS_COLLECTION, B11_HOUSEHOLDS_COLLECTION } from "./b11-family-library-service.js";
import { B17_CERTIFICATES_COLLECTION } from "./b17-safety-provenance-service.js";
import {
  B19_CO_GUARDIAN_QUORUM_MODES,
  B19_FREEZE_RESOLUTION_OUTCOMES,
  B19_ROLE_POLICY_TABLE,
  assertB19ClosedObjectKeys,
  assertB19NoBiometricOrSurnameOrProfilingSignals,
  b19CanonicalJson,
  b19Sha256,
  deriveB19DeterministicInvitationToken,
  evaluateB19FreezeRules,
  evaluateB19InvitationResponseStatus,
  evaluateB19RoleActionPermission,
  evaluateB19StageAuthorizationMatrix,
  mintB19ParticipantInvitationToken,
  normalizeAndHashB19Email,
  normalizeB19ParticipantConsentDecision,
  parseB19FreezeTrigger,
  parseB19GraphRole,
  parseB19PolicyVersion,
  parseB19ProjectStage,
  parseB19RelationshipType,
  projectB19ParticipantRelatedWorks,
  requireB19IdempotencyKey,
  requireB19Identifier,
  requireB19IsoTimestamp,
  requireB19SafeText,
  validateB19DeclaredRelationshipEdge,
  validateB19MinimizedEvidencePackage,
  validateB19RoleLeaseAssignment,
  verifyB19ParticipantInvitationToken,
  type B19ActiveFreezeHold,
  type B19CoGuardianQuorumMode,
  type B19FreezeResolutionOutcome,
  type B19FreezeTrigger,
  type B19GraphRole,
  type B19MinimizedEvidenceSubmission,
  type B19ParticipantNode,
  type B19ParticipantProjectConsentRecord,
  type B19PolicyVersion,
  type B19ProjectStage,
  type B19RelatedWorkSummary,
  type B19RelationshipStatus,
  type B19RoleAction,
  type B19RoleLeaseRecord,
  type B19StageAuthorizationMatrixResult,
  type B19StageParticipantEvaluationInput,
  type ValidatedB19DeclaredRelationshipEdge,
} from "./b19-family-graph-engine.js";

export const B19_TENANT_SECRETS_COLLECTION = "family.b19-tenant-secrets";
export const B19_VERIFIED_IDENTITIES_COLLECTION = "family.b19-verified-identities";
export const B19_GRAPHS_COLLECTION = "family.b19-graphs";
export const B19_INVITATIONS_COLLECTION = "family.b19-invitations";
export const B19_ROLE_LEASES_COLLECTION = "family.b19-role-leases";
export const B19_PROJECTS_COLLECTION = "family.b19-projects";
export const B19_CONSENT_DECISIONS_COLLECTION = "family.b19-consent-decisions";
export const B19_FREEZES_COLLECTION = "family.b19-freezes";
export const B19_ACTIONS_COLLECTION = "family.b19-actions";

const MEDIA_INTAKE_COLLECTION = "media.intake-results";

export const B19_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B19_TENANT_SECRETS_COLLECTION,
  B19_VERIFIED_IDENTITIES_COLLECTION,
  B19_GRAPHS_COLLECTION,
  B19_INVITATIONS_COLLECTION,
  B19_ROLE_LEASES_COLLECTION,
  B19_PROJECTS_COLLECTION,
  B19_CONSENT_DECISIONS_COLLECTION,
  B19_FREEZES_COLLECTION,
  B19_ACTIONS_COLLECTION,
]);

export const ALLOWED_B19_PURPOSES: ReadonlySet<string> = new Set([
  "family_graph",
  "family_library",
  "family_scene",
  "age_transformation",
  "sharing",
  "product_operation",
  "safety_moderation",
  "privacy_rights",
  "compliance_audit",
]);

const SUBJECT_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "guardian",
  "household_admin",
  "studio_operator",
  "partner_employee",
  "partner_admin",
]);

const PRIVILEGED_OPERATOR_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "privacy_officer",
  "moderator",
  "auditor",
  "support_agent",
]);

const ADJUDICATOR_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "privacy_officer",
  "support_agent",
]);

const MAX_CAS_RETRIES = 6;
const MAX_GRAPH_PARTICIPANTS = 32;

const STAGE_TO_B04_ACTIONS: Readonly<Record<B19ProjectStage, readonly string[]>> = Object.freeze({
  generation: Object.freeze(["transform", "process", "ingest"]),
  public_sharing: Object.freeze(["share", "publish", "process"]),
  marketing: Object.freeze(["share", "publish", "process"]),
  print_fulfillment: Object.freeze(["process", "share", "transform"]),
  partner_delivery: Object.freeze(["share", "publish", "process"]),
});

interface B19TenantSecrets {
  readonly tenantId: string;
  readonly inviteSecretHex: string;
  readonly emailPepperHex: string;
  readonly createdAt: string;
}

export interface B19VerifiedIdentityRecord {
  readonly actorId: string;
  readonly tenantId: string;
  readonly maskedEmailHint: string;
  readonly emailPepperMacHex: string;
  readonly verifiedAgeStatus: "adult" | "minor";
  readonly verifiedByActorId: string;
  readonly updatedAt: string;
}

export interface B19FamilyGraphRecord {
  readonly graphId: string;
  readonly tenantId: string;
  readonly title: string;
  readonly linkedHouseholdId: string | null;
  readonly createdByActorId: string;
  readonly policyVersion: B19PolicyVersion;
  readonly status: "active" | "high_risk_frozen";
  readonly participants: readonly B19ParticipantNode[];
  readonly edges: readonly ValidatedB19DeclaredRelationshipEdge[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B19InvitationView {
  readonly invitationId: string;
  readonly graphId: string;
  readonly tenantId: string;
  readonly invitedByActorId: string;
  readonly targetParticipantId: string;
  readonly targetMinorParticipantIds: readonly string[];
  readonly maskedEmailHint: string;
  readonly proposedRole: B19GraphRole | "adult_participant";
  readonly projectIds: readonly string[];
  readonly requestedStages: readonly B19ProjectStage[];
  readonly roleLeaseExpiresAt: string | null;
  readonly status: "pending" | "claimed" | "revoked" | "expired_no_response";
  readonly claimedByActorId: string | null;
  readonly revokedReason: string | null;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly updatedAt: string;
}

interface StoredB19InvitationRecord extends B19InvitationView {
  readonly emailPepperMacHex: string;
  readonly tokenDigestSha256: string;
}

export interface B19FamilyProjectRecord {
  readonly projectId: string;
  readonly graphId: string;
  readonly tenantId: string;
  readonly title: string;
  readonly createdByActorId: string;
  readonly participantIds: readonly string[];
  readonly sourceAssetIds: readonly string[];
  readonly linkedWorkIds: readonly string[];
  readonly linkedExportIds: readonly string[];
  readonly illustrativeLabelRequired: true;
  readonly status: "active" | "high_risk_frozen";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B19FreezeRecord extends B19ActiveFreezeHold {
  readonly tenantId: string;
  readonly triggeredByActorId: string;
  readonly proposedRevokedGuardianActorId: string | null;
  readonly minimizedEvidence: B19MinimizedEvidenceSubmission;
  readonly revokedB10ShareIds: readonly string[];
  readonly revokedGuardianLeaseIds: readonly string[];
  readonly resolution: {
    readonly outcome: B19FreezeResolutionOutcome;
    readonly resolvedByActorId: string;
    readonly resolutionEvidence: B19MinimizedEvidenceSubmission;
    readonly resolvedAt: string;
  } | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

function asPlainObject(raw: unknown, label: string): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return raw as Record<string, unknown>;
}

function hasAnyRole(actor: ActorContext, roles: ReadonlySet<string>): boolean {
  return actor.roles.some((r) => roles.has(r));
}

function isServiceAccount(actor: ActorContext): boolean {
  return actor.identityKind === "service_account" || actor.roles.includes("service_account");
}

function assertAuthenticatedB19Actor(actor: ActorContext): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B19 family graph and consent operations",
    );
  }
  if (!ALLOWED_B19_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted for B19 family graph operations`,
    );
  }
}

function assertFreshHumanStepUp(actor: ActorContext, now: Date, operationLabel: string): void {
  if (isServiceAccount(actor)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${operationLabel} requires a human step-up operator, not a service_account`,
    );
  }
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires step-up authentication`);
  }
  const nowMs = now.getTime();
  let verifiedTemporalBound = false;
  if (actor.stepUpExpiresAt !== undefined) {
    const expMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs || expMs - nowMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up token has expired or exceeds max TTL`);
    }
    verifiedTemporalBound = true;
  }
  const maybeIssuedAt = (actor as unknown as { readonly stepUpIssuedAt?: string }).stepUpIssuedAt;
  if (maybeIssuedAt !== undefined) {
    const issuedMs = Date.parse(maybeIssuedAt);
    if (!Number.isFinite(issuedMs) || issuedMs > nowMs + 5_000 || nowMs - issuedMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up session is stale`);
    }
    verifiedTemporalBound = true;
  }
  if (!verifiedTemporalBound) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires stepUpExpiresAt within 15m TTL`);
  }
}

function systemActor(tenantId: string, requestId = `b19-sys-${randomUUID()}`): ActorContext {
  return {
    actorId: "b19-family-graph-authority",
    tenantId,
    roles: ["service_account"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any"],
    purpose: "family_graph",
    requestId,
    identityKind: "service_account",
  };
}

async function tryGetRecord<T extends JsonObject = JsonObject>(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope<T> | undefined> {
  try {
    const rec = await runtime.getRecord<T>(actor, collection, id);
    if (rec.deletedAt !== null) return undefined;
    return rec;
  } catch (err) {
    if (err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND") {
      return undefined;
    }
    throw err;
  }
}

function projectInvitationView(stored: StoredB19InvitationRecord, nowIso: string): B19InvitationView {
  const statusEval = evaluateB19InvitationResponseStatus({
    currentStatus: stored.status,
    expiresAt: stored.expiresAt,
    nowIso,
  });
  return Object.freeze({
    invitationId: stored.invitationId,
    graphId: stored.graphId,
    tenantId: stored.tenantId,
    invitedByActorId: stored.invitedByActorId,
    targetParticipantId: stored.targetParticipantId,
    targetMinorParticipantIds: stored.targetMinorParticipantIds ?? Object.freeze([]),
    maskedEmailHint: stored.maskedEmailHint,
    proposedRole: stored.proposedRole,
    projectIds: stored.projectIds,
    requestedStages: stored.requestedStages,
    roleLeaseExpiresAt: stored.roleLeaseExpiresAt ?? null,
    status: statusEval.effectiveStatus,
    claimedByActorId: stored.claimedByActorId,
    revokedReason: stored.revokedReason ?? null,
    issuedAt: stored.issuedAt,
    expiresAt: stored.expiresAt,
    updatedAt: stored.updatedAt,
  });
}

function isOutcomeCompatibleWithTrigger(
  trigger: B19FreezeTrigger,
  outcome: B19FreezeResolutionOutcome,
): boolean {
  if (trigger === "member_exit") {
    return outcome === "confirm_member_exit_detach";
  }
  if (trigger === "guardianship_change") {
    return outcome === "reassign_guardianship" || outcome === "dismiss_with_audit";
  }
  // relationship_dispute | divorce_separation
  return outcome === "uphold_claim_and_sever" || outcome === "dismiss_with_audit";
}

export class B19FamilyGraphService {
  private readonly clock: () => Date;

  constructor(
    private readonly runtime: LifeTimeMachineRuntimePort,
    options: { readonly now?: () => Date } = {},
  ) {
    this.clock = options.now ?? (() => this.runtime.currentTime());
  }

  private async ensureTenantSecrets(sys: ActorContext, nowIso: string): Promise<B19TenantSecrets> {
    const id = `b19-secrets:${sys.tenantId}`;
    const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B19_TENANT_SECRETS_COLLECTION, id);
    if (existing !== undefined) {
      return existing.data as unknown as B19TenantSecrets;
    }
    const fresh: B19TenantSecrets = {
      tenantId: sys.tenantId,
      inviteSecretHex: randomBytes(32).toString("hex"),
      emailPepperHex: randomBytes(32).toString("hex"),
      createdAt: nowIso,
    };
    try {
      const created = await this.runtime.createRecord(sys, {
        collection: B19_TENANT_SECRETS_COLLECTION,
        id,
        processingPurpose: "family_graph",
        ownerActorId: null,
        participantIds: [],
        data: fresh as unknown as JsonObject,
        idempotencyKey: `b19-init-secrets:${sys.tenantId}`,
      });
      return created.value.data as unknown as B19TenantSecrets;
    } catch (err) {
      if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
        const raced = await tryGetRecord<JsonObject>(this.runtime, sys, B19_TENANT_SECRETS_COLLECTION, id);
        if (raced !== undefined) {
          return raced.data as unknown as B19TenantSecrets;
        }
      }
      throw err;
    }
  }

  private async runIdempotentAction<T>(
    actor: ActorContext,
    operation: string,
    idempotencyKeyValue: unknown,
    requestPayloadForFingerprint: unknown,
    executeFn: () => Promise<T>,
    persistenceOptions?: {
      readonly sanitizeForStorage: (val: T) => JsonObject;
      readonly rehydrateFromStorage: (stored: JsonObject) => Promise<T>;
    },
  ): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idempotencyKey = requireB19IdempotencyKey(idempotencyKeyValue);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const actionId = b19Sha256(`b19-action:${actor.tenantId}:${actor.actorId}:${idempotencyKey}`);
    const fingerprint = b19Sha256(
      b19CanonicalJson({
        operation,
        actorId: actor.actorId,
        payload: requestPayloadForFingerprint,
      }),
    );

    for (let attempt = 0; attempt < 8; attempt += 1) {
      const claimNonce = randomUUID();
      const nowIso = this.clock().toISOString();
      const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B19_ACTIONS_COLLECTION, actionId);

      if (existing === undefined) {
        try {
          const created = await this.runtime.createRecord(sys, {
            collection: B19_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "family_graph",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: {
              actionId,
              operation,
              actorId: actor.actorId,
              fingerprint,
              status: "in_progress",
              claimNonce,
              startedAt: nowIso,
              updatedAt: nowIso,
            },
            idempotencyKey: `b19-act-claim:${actionId}:${claimNonce}`,
          });
          if (created.replayed || created.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
        } catch (err) {
          if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
            await delay(15);
            continue;
          }
          throw err;
        }
      } else {
        if (existing.data.fingerprint !== fingerprint || existing.data.operation !== operation) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idempotencyKey}' was already used with a different B19 payload or operation`,
          );
        }
        if (existing.data.status === "completed") {
          const storedRes = existing.data.result as JsonObject;
          const value = persistenceOptions
            ? await persistenceOptions.rehydrateFromStorage(storedRes)
            : (storedRes as unknown as T);
          return { value, replayed: true };
        }
        if (existing.data.status === "in_progress") {
          const startedMs = Date.parse(String(existing.data.startedAt ?? ""));
          if (Number.isFinite(startedMs) && this.clock().getTime() - startedMs < 15_000) {
            await delay(25);
            continue;
          }
        }
        try {
          const reclaimed = await this.runtime.updateRecord(sys, {
            collection: B19_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            data: {
              ...existing.data,
              status: "in_progress",
              claimNonce,
              startedAt: nowIso,
              updatedAt: nowIso,
            },
            idempotencyKey: `b19-act-reclaim:${actionId}:v${existing.version}:${claimNonce}`,
          });
          if (reclaimed.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
        } catch (err) {
          if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
            await delay(15);
            continue;
          }
          throw err;
        }
      }

      const result = await executeFn();
      const storedPayload = persistenceOptions
        ? persistenceOptions.sanitizeForStorage(result)
        : (result as unknown as JsonObject);
      const completedAt = this.clock().toISOString();
      const current = await tryGetRecord<JsonObject>(this.runtime, sys, B19_ACTIONS_COLLECTION, actionId);
      if (current !== undefined) {
        await this.runtime.updateRecord(sys, {
          collection: B19_ACTIONS_COLLECTION,
          id: actionId,
          expectedVersion: current.version,
          data: {
            ...current.data,
            status: "completed",
            result: storedPayload,
            completedAt,
            updatedAt: completedAt,
          },
          idempotencyKey: `b19-act-done:${actionId}:v${current.version}`,
        });
      }
      return { value: result, replayed: false };
    }

    throw new DomainError("VERSION_CONFLICT", "Concurrent B19 idempotent action contention; retry", {
      retryable: true,
    });
  }

  private async scanAllInCollection<T>(
    sys: ActorContext,
    collection: string,
    predicate: (data: T) => boolean,
  ): Promise<readonly RecordEnvelope<JsonObject>[]> {
    const out: RecordEnvelope<JsonObject>[] = [];
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        if (predicate(rec.data as unknown as T)) {
          out.push(rec);
        }
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }
    return out;
  }

  /**
   * F-05: Strict fail-closed verified adult identity requirement (zero fail-open adult assumption).
   */
  private async requireVerifiedAdultIdentity(
    sys: ActorContext,
    actorId: string,
    label = "Actor",
  ): Promise<B19VerifiedIdentityRecord> {
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B19_VERIFIED_IDENTITIES_COLLECTION,
      actorId,
    );
    if (env === undefined) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `${label} '${actorId}' lacks a server-verified B19 identity & age status record`,
      );
    }
    const record = env.data as unknown as B19VerifiedIdentityRecord;
    if (record.verifiedAgeStatus !== "adult") {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Minor account '${actorId}' cannot create family graphs, claim adult invitations, or hold B19 roles`,
      );
    }
    return record;
  }

  /**
   * F-01, F-02 & P2-F02: Prevents cross-account participantId spoofing AND unclaimed
   * `invited_unregistered` adult participantId squatting across tenant family graphs,
   * tenant-wide pending/claimed B19 adult invitations, and B04 consents.
   */
  private async assertParticipantOwnershipAvailable(
    sys: ActorContext,
    participantId: string,
    expectedAdultActorId: string | null,
    expectedAgeStatus: "adult" | "minor",
    options?: {
      readonly prospectiveEmailPepperMacHex?: string | null;
      readonly currentGraphId?: string | null;
    },
  ): Promise<void> {
    const nowIso = this.clock().toISOString();

    // 1. Check all existing B19 graphs in this tenant
    const graphEnvs = await this.scanAllInCollection<B19FamilyGraphRecord>(
      sys,
      B19_GRAPHS_COLLECTION,
      (g) => g.participants.some((p) => p.participantId === participantId),
    );
    for (const gEnv of graphEnvs) {
      const g = gEnv.data as unknown as B19FamilyGraphRecord;
      for (const p of g.participants) {
        if (p.participantId !== participantId) continue;
        if (p.ageStatus !== expectedAgeStatus) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `Participant '${participantId}' is already registered with ageStatus '${p.ageStatus}' in tenant`,
          );
        }
        if (
          expectedAgeStatus === "adult" &&
          p.actorId !== null &&
          expectedAdultActorId !== null &&
          p.actorId !== expectedAdultActorId
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `Adult participant '${participantId}' is already bound to a different actor in this tenant`,
          );
        }
        if (expectedAgeStatus === "adult" && expectedAdultActorId === null && p.actorId !== null) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `Adult participant '${participantId}' is already claimed by an active actor in this tenant`,
          );
        }
      }
    }

    // 2. P2-F02: Check tenant-wide pending/claimed adult_participant invitations so no other actor can squat an unregistered invitee's participantId
    if (expectedAgeStatus === "adult") {
      let expectedEmailMacHex: string | null = options?.prospectiveEmailPepperMacHex ?? null;
      if (expectedAdultActorId !== null && expectedEmailMacHex === null) {
        const vidEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B19_VERIFIED_IDENTITIES_COLLECTION,
          expectedAdultActorId,
        );
        if (vidEnv !== undefined && typeof vidEnv.data.emailPepperMacHex === "string") {
          expectedEmailMacHex = vidEnv.data.emailPepperMacHex;
        }
      }

      const tenantAdultInvs = await this.scanAllInCollection<StoredB19InvitationRecord>(
        sys,
        B19_INVITATIONS_COLLECTION,
        (d) => d.proposedRole === "adult_participant" && d.targetParticipantId === participantId,
      );
      for (const ie of tenantAdultInvs) {
        const inv = ie.data as unknown as StoredB19InvitationRecord;
        const eff = evaluateB19InvitationResponseStatus({
          currentStatus: inv.status,
          expiresAt: inv.expiresAt,
          nowIso,
        }).effectiveStatus;

        if (eff === "claimed") {
          if (expectedAdultActorId === null || inv.claimedByActorId !== expectedAdultActorId) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `Adult participant '${participantId}' has already been claimed by another invited actor in this tenant`,
            );
          }
        } else if (eff === "pending") {
          const macMatches =
            expectedEmailMacHex !== null &&
            expectedEmailMacHex.length === inv.emailPepperMacHex.length &&
            timingSafeEqual(
              Buffer.from(expectedEmailMacHex, "hex"),
              Buffer.from(inv.emailPepperMacHex, "hex"),
            );
          if (!macMatches) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `Adult participant '${participantId}' is reserved by an active pending invitation bound to another verified email in this tenant`,
            );
          }
        }
      }
    }

    // 3. Cross-check B04 consent records if any exist for participantId
    const b04Consents = await this.runtime.listConsents(sys, participantId);
    for (const c of b04Consents) {
      if (expectedAgeStatus === "adult" && c.isMinor) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Participant '${participantId}' is registered as a minor in B04 and cannot be bound as an adult`,
        );
      }
      if (expectedAgeStatus === "minor" && !c.isMinor) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Participant '${participantId}' is registered as an adult in B04 and cannot be bound as a minor`,
        );
      }
      if (
        expectedAgeStatus === "adult" &&
        expectedAdultActorId !== null &&
        c.grantorCapacity === "self" &&
        c.grantorActorId !== expectedAdultActorId
      ) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Participant '${participantId}' belongs to a different B04 adult subject owner`,
        );
      }
    }
  }

  /**
   * P2-F01: Filters caller role leases to active leases AND requires `actor.guardianVerified === true`
   * plus live upstream B04 guardian authority (`resolveLiveB04GuardianAuthority`) for `guardian` and
   * `co_guardian` leases so B04-revoked or B04-expired ex-guardians lose all graph/minor-works/freeze access.
   */
  private async filterLiveAuthorizedCallerLeases(
    sys: ActorContext,
    actor: ActorContext,
    leases: readonly B19RoleLeaseRecord[],
    nowMs: number,
  ): Promise<readonly B19RoleLeaseRecord[]> {
    const rawActive = leases.filter(
      (l) =>
        l.actorId === actor.actorId &&
        l.status === "active" &&
        l.revokedAt === null &&
        Date.parse(l.expiresAt) > nowMs,
    );
    const verified: B19RoleLeaseRecord[] = [];
    for (const lease of rawActive) {
      if (lease.role === "guardian" || lease.role === "co_guardian") {
        if (!actor.guardianVerified || lease.targetParticipantIds.length === 0) {
          continue;
        }
        const liveTargets: string[] = [];
        for (const minorPid of lease.targetParticipantIds) {
          const liveAuth = await this.resolveLiveB04GuardianAuthority(
            sys,
            actor.actorId,
            minorPid,
            nowMs,
          );
          if (liveAuth.active) {
            liveTargets.push(minorPid);
          }
        }
        if (liveTargets.length === 0) {
          continue;
        }
        if (liveTargets.length === lease.targetParticipantIds.length) {
          verified.push(lease);
        } else {
          verified.push(
            Object.freeze({
              ...lease,
              targetParticipantIds: Object.freeze(liveTargets),
            }),
          );
        }
      } else {
        verified.push(lease);
      }
    }
    return Object.freeze(verified);
  }

  /**
   * F-03: Authoritative live B04 guardian verification via `runtime.requireConsent`, enforcing:
   * - B04 `participants` registry existence, non-revocation, and `participant.expires_at > now`
   * - B04 `guardian_authorizations` (`participant_authority`) non-revocation and `authority.expires_at > now`
   * - B04 `RIGHTS_REQUEST_COLLECTION` (`delete` / `restrict_processing`) holds
   */
  private async resolveLiveB04GuardianAuthority(
    sys: ActorContext,
    guardianActorId: string,
    minorParticipantId: string,
    nowMs: number,
  ): Promise<{ readonly active: boolean; readonly consentId: string | null; readonly expiresAt: string | null }> {
    const nowIso = new Date(nowMs).toISOString();
    const consents: readonly ConsentRecord[] = await this.runtime.listConsents(sys, minorParticipantId);
    for (const c of consents) {
      if (!c.isMinor) continue;
      if (c.grantorCapacity !== "guardian" || c.grantorActorId !== guardianActorId) continue;
      if (c.status !== "active") continue;
      if (c.expiresAt !== null && (!Number.isFinite(Date.parse(c.expiresAt)) || Date.parse(c.expiresAt) <= nowMs)) {
        continue;
      }
      const firstAction = c.scope.actions[0];
      if (!firstAction) continue;
      try {
        const verified = await this.runtime.requireConsent(
          { ...sys, purpose: c.purpose },
          {
            participantIds: [minorParticipantId],
            purpose: c.purpose,
            scope: { resource: c.scope.resource, action: firstAction },
            at: nowIso,
          },
        );
        if (!verified.some((vc) => vc.id === c.id && vc.grantorActorId === guardianActorId)) {
          continue;
        }
        // Cap null-expiry legacy test grants conservatively to +30d while re-verifying live on every read/stage check
        const boundedExp =
          c.expiresAt ?? new Date(nowMs + 30 * 24 * 3600_000).toISOString();
        return {
          active: true,
          consentId: c.id,
          expiresAt: boundedExp,
        };
      } catch (err) {
        if (err instanceof DomainError) {
          continue;
        }
        throw err;
      }
    }
    return { active: false, consentId: null, expiresAt: null };
  }

  /**
   * F-03: Authoritative live B04 participant consent verification via `runtime.requireConsent`:
   * - Zero fail-open (`consents.length === 0` returns `false`, never `true`)
   * - Requires active B04 consent for EVERY (`every`, not `some`) bound `sourceAssetId` and `linkedWorkId`
   * - Enforces stage-compatible actions, B04 participant/authority expiry, and `RIGHTS_REQUEST_COLLECTION` holds
   */
  private async checkLiveB04ParticipantConsentActive(
    sys: ActorContext,
    participant: B19ParticipantNode,
    stage: B19ProjectStage,
    upstreamB04ConsentId: string | null,
    sourceAssetIds: readonly string[],
    linkedWorkIds: readonly string[],
    nowMs: number,
  ): Promise<boolean> {
    const nowIso = new Date(nowMs).toISOString();
    const allowedActions = STAGE_TO_B04_ACTIONS[stage];
    const consents = await this.runtime.listConsents(sys, participant.participantId);
    if (consents.length === 0) {
      return false;
    }

    const isConsentLiveViaRequire = async (c: ConsentRecord): Promise<boolean> => {
      if (c.status !== "active") return false;
      if (!ALLOWED_B19_PURPOSES.has(c.purpose)) return false;
      if (c.expiresAt !== null && (!Number.isFinite(Date.parse(c.expiresAt)) || Date.parse(c.expiresAt) <= nowMs)) {
        return false;
      }
      if (participant.ageStatus === "adult") {
        if (c.isMinor || c.grantorCapacity !== "self" || c.grantorActorId !== participant.actorId) {
          return false;
        }
      } else {
        if (!c.isMinor || c.grantorCapacity !== "guardian") {
          return false;
        }
      }
      const matchedAction = c.scope.actions.find((a) => allowedActions.includes(a));
      if (!matchedAction) return false;
      try {
        const verified = await this.runtime.requireConsent(
          { ...sys, purpose: c.purpose },
          {
            participantIds: [participant.participantId],
            purpose: c.purpose,
            scope: { resource: c.scope.resource, action: matchedAction },
            at: nowIso,
          },
        );
        return verified.some((vc) => vc.id === c.id);
      } catch (err) {
        if (err instanceof DomainError) {
          return false;
        }
        throw err;
      }
    };

    if (upstreamB04ConsentId !== null) {
      const explicit = consents.find((c) => c.id === upstreamB04ConsentId);
      if (!explicit || !(await isConsentLiveViaRequire(explicit))) {
        return false;
      }
    }

    const requiredResources = [
      ...sourceAssetIds.map((id) => `media.asset:${id}`),
      ...linkedWorkIds.map((id) => `work:${id}`),
    ];

    if (requiredResources.length > 0) {
      for (const reqRes of requiredResources) {
        const matchingForRes = consents.filter((c) => c.scope.resource === reqRes);
        let resSatisfied = false;
        for (const cand of matchingForRes) {
          if (await isConsentLiveViaRequire(cand)) {
            resSatisfied = true;
            break;
          }
        }
        if (!resSatisfied) {
          return false;
        }
      }
      return true;
    }

    // Even when no sourceAssetId or linkedWorkId is attached yet, require at least one live B04 consent passing requireConsent!
    for (const cand of consents) {
      if (await isConsentLiveViaRequire(cand)) {
        return true;
      }
    }
    return false;
  }

  private async loadGraphLeases(
    sys: ActorContext,
    graphId: string,
  ): Promise<readonly B19RoleLeaseRecord[]> {
    const envs = await this.scanAllInCollection<B19RoleLeaseRecord>(
      sys,
      B19_ROLE_LEASES_COLLECTION,
      (d) => d.graphId === graphId,
    );
    return envs.map((e) => e.data as unknown as B19RoleLeaseRecord);
  }

  private async loadActiveFreezes(
    sys: ActorContext,
    graphId: string,
  ): Promise<readonly B19FreezeRecord[]> {
    const envs = await this.scanAllInCollection<B19FreezeRecord>(
      sys,
      B19_FREEZES_COLLECTION,
      (d) => d.graphId === graphId && d.status === "active_frozen",
    );
    return envs.map((e) => e.data as unknown as B19FreezeRecord);
  }

  private getMaxActiveAdminLeaseExpiryMs(
    leases: readonly B19RoleLeaseRecord[],
    actorId: string,
    nowMs: number,
  ): number {
    let maxExpMs = 0;
    for (const l of leases) {
      if (
        l.actorId === actorId &&
        l.role === "household_admin" &&
        l.status === "active" &&
        l.revokedAt === null
      ) {
        const expMs = Date.parse(l.expiresAt);
        if (expMs > nowMs && expMs > maxExpMs) {
          maxExpMs = expMs;
        }
      }
    }
    return maxExpMs;
  }

  /**
   * F-02: Revokes active AND suspended_reported B10 shares legitimately bound to verified graph projects,
   * using optimistic CAS retry so concurrent view-count updates never skip revocation.
   */
  private async revokeB10SharesForProjects(
    sys: ActorContext,
    graph: B19FamilyGraphRecord,
    projects: readonly B19FamilyProjectRecord[],
    nowMs: number,
    nowIso: string,
    tag: string,
  ): Promise<readonly string[]> {
    const targetWorkIds = new Set<string>();
    const targetExportIds = new Set<string>();
    for (const proj of projects) {
      for (const wid of proj.linkedWorkIds) targetWorkIds.add(wid);
      for (const eid of proj.linkedExportIds) targetExportIds.add(eid);
    }
    if (targetWorkIds.size === 0 && targetExportIds.size === 0) {
      return [];
    }

    const allowedOwnerActors = new Set<string>([graph.createdByActorId]);
    for (const p of graph.participants) {
      if (p.actorId !== null) allowedOwnerActors.add(p.actorId);
    }

    const candidateShareIds: string[] = [];
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B10_SHARES_COLLECTION,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        const data = rec.data as Record<string, unknown>;
        if (data.status !== "active" && data.status !== "suspended_reported") continue;
        const policy = (data.policy ?? {}) as Record<string, unknown>;
        if (typeof policy.expiresAt === "string" && Number.isFinite(Date.parse(policy.expiresAt))) {
          if (Date.parse(policy.expiresAt) <= nowMs) continue;
        }
        const shareOwner =
          typeof data.ownerActorId === "string"
            ? data.ownerActorId
            : rec.ownerActorId;
        if (shareOwner !== null && !allowedOwnerActors.has(shareOwner)) continue;
        const matchesWork = typeof data.workId === "string" && targetWorkIds.has(data.workId);
        const matchesExport = typeof data.exportId === "string" && targetExportIds.has(data.exportId);
        if (!matchesWork && !matchesExport) continue;
        candidateShareIds.push(rec.id);
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }

    const revokedIds: string[] = [];
    for (const shareId of candidateShareIds) {
      for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
        const cur = await tryGetRecord<JsonObject>(this.runtime, sys, B10_SHARES_COLLECTION, shareId);
        if (cur === undefined) break;
        if (cur.data.status !== "active" && cur.data.status !== "suspended_reported") break;
        try {
          await this.runtime.updateRecord(sys, {
            collection: B10_SHARES_COLLECTION,
            id: shareId,
            expectedVersion: cur.version,
            data: {
              ...cur.data,
              status: "revoked",
              revokedAt: nowIso,
              updatedAt: nowIso,
            },
            idempotencyKey: `b19-revshare:${tag}:${shareId}:v${cur.version}`,
          });
          revokedIds.push(shareId);
          break;
        } catch (err) {
          if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
          throw err;
        }
      }
    }
    return revokedIds;
  }

  /**
   * F-05: Full-graph reads (`projectIdScope === undefined`) are forbidden for callers holding ONLY
   * project-scoped `photographer_agent` / `temporary_collaborator` leases.
   */
  private async assertGraphReadAccess(
    sys: ActorContext,
    actor: ActorContext,
    graph: B19FamilyGraphRecord,
    nowIso: string,
    projectIdScope?: string | null,
  ): Promise<{
    readonly leases: readonly B19RoleLeaseRecord[];
    readonly isActiveMemberParticipant: boolean;
    readonly isPrivilegedCrossGraphRead: boolean;
  }> {
    const leases = await this.loadGraphLeases(sys, graph.graphId);
    const nowMs = Date.parse(nowIso);
    const memberParticipant = graph.participants.find(
      (p) => p.actorId === actor.actorId && p.status === "active",
    );
    const activeCallerLeases = await this.filterLiveAuthorizedCallerLeases(
      sys,
      actor,
      leases,
      nowMs,
    );

    const hasGraphWideLease = activeCallerLeases.some(
      (l) =>
        (l.role === "household_admin" || l.role === "guardian" || l.role === "co_guardian") &&
        l.projectScopeIds.length === 0,
    );

    if (projectIdScope === undefined || projectIdScope === null) {
      if (memberParticipant !== undefined || hasGraphWideLease || isServiceAccount(actor)) {
        return {
          leases,
          isActiveMemberParticipant: memberParticipant !== undefined,
          isPrivilegedCrossGraphRead: false,
        };
      }
      if (activeCallerLeases.length > 0 && !hasAnyRole(actor, PRIVILEGED_OPERATOR_ROLES)) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Project-scoped photographer_agent or temporary_collaborator leases cannot read the full family graph; use project-scoped endpoints",
        );
      }
    } else {
      const matchingProjectLease = activeCallerLeases.some(
        (l) => l.projectScopeIds.length === 0 || l.projectScopeIds.includes(projectIdScope),
      );
      if (memberParticipant !== undefined || matchingProjectLease || isServiceAccount(actor)) {
        return {
          leases,
          isActiveMemberParticipant: memberParticipant !== undefined,
          isPrivilegedCrossGraphRead: false,
        };
      }
      if (activeCallerLeases.length > 0 && !hasAnyRole(actor, PRIVILEGED_OPERATOR_ROLES)) {
        throw new DomainError("AUTH_FORBIDDEN", "Scoped collaborator lease does not cover this project");
      }
    }

    if (hasAnyRole(actor, PRIVILEGED_OPERATOR_ROLES)) {
      assertFreshHumanStepUp(actor, this.clock(), "Cross-account B19 family graph inspection");
      await this.runtime.appendAudit(sys, {
        action: "family.b19.privileged_cross_graph_read",
        resourceType: B19_GRAPHS_COLLECTION,
        resourceId: graph.graphId,
        details: {
          actorId: actor.actorId,
          actorRoles: [...actor.roles],
        },
      });
      return {
        leases,
        isActiveMemberParticipant: false,
        isPrivilegedCrossGraphRead: true,
      };
    }

    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Caller is not an active member or authorized role-lease holder of this family graph",
    );
  }

  // =========================================================================
  // 1. Server-Governed Verified Identity & Age Status Binding
  // =========================================================================

  async bindVerifiedIdentity(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B19VerifiedIdentityRecord; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const now = this.clock();
    const canBind =
      isServiceAccount(actor) ||
      actor.roles.includes("platform_admin") ||
      actor.roles.includes("support_agent");
    if (!canBind) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Verified identity binding requires service_account, platform_admin, or support_agent",
      );
    }
    if (!isServiceAccount(actor)) {
      assertFreshHumanStepUp(actor, now, "B19 verified identity binding");
    }

    const obj = asPlainObject(rawBody, "bindVerifiedIdentityBody");
    assertB19ClosedObjectKeys(
      obj,
      ["subjectActorId", "verifiedEmail", "verifiedAgeStatus", "caseTicketId", "reason"],
      "bindVerifiedIdentityBody",
    );
    const subjectActorId = requireB19Identifier(obj.subjectActorId, "subjectActorId");
    if (obj.verifiedAgeStatus !== "adult" && obj.verifiedAgeStatus !== "minor") {
      throw new DomainError("VALIDATION_FAILED", "verifiedAgeStatus must be 'adult' or 'minor'");
    }
    const verifiedAgeStatus: "adult" | "minor" = obj.verifiedAgeStatus;
    if (!isServiceAccount(actor)) {
      if (subjectActorId === actor.actorId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Separation of duties violation: human operator cannot self-verify their own B19 identity",
        );
      }
      requireB19Identifier(obj.caseTicketId, "caseTicketId");
      requireB19SafeText(obj.reason, "reason", 200);
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    const secrets = await this.ensureTenantSecrets(sys, now.toISOString());
    const hashed = normalizeAndHashB19Email(obj.verifiedEmail, secrets.emailPepperHex);

    return this.runIdempotentAction(
      actor,
      "b19.bindVerifiedIdentity",
      idempotencyKey,
      {
        subjectActorId,
        emailPepperMacHex: hashed.emailPepperMacHex,
        verifiedAgeStatus,
        caseTicketId: obj.caseTicketId ?? null,
        reason: obj.reason ?? null,
      },
      async () => {
        const nowIso = this.clock().toISOString();
        const record: B19VerifiedIdentityRecord = Object.freeze({
          actorId: subjectActorId,
          tenantId: actor.tenantId,
          maskedEmailHint: hashed.maskedEmailHint,
          emailPepperMacHex: hashed.emailPepperMacHex,
          verifiedAgeStatus,
          verifiedByActorId: actor.actorId,
          updatedAt: nowIso,
        });
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B19_VERIFIED_IDENTITIES_COLLECTION,
          subjectActorId,
        );
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B19_VERIFIED_IDENTITIES_COLLECTION,
            id: subjectActorId,
            processingPurpose: "family_graph",
            ownerActorId: subjectActorId,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b19-vid-create:${subjectActorId}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B19_VERIFIED_IDENTITIES_COLLECTION,
            id: subjectActorId,
            expectedVersion: existing.version,
            data: record as unknown as JsonObject,
            idempotencyKey: `b19-vid-upd:${subjectActorId}:v${existing.version}`,
          });
        }
        await this.runtime.appendAudit(sys, {
          action: "family.b19.verified_identity_bound",
          resourceType: B19_VERIFIED_IDENTITIES_COLLECTION,
          resourceId: subjectActorId,
          details: {
            actorId: actor.actorId,
            subjectActorId,
            verifiedAgeStatus,
            maskedEmailHint: hashed.maskedEmailHint,
          },
        });
        return record;
      },
    );
  }

  // =========================================================================
  // 2. Family Graph Creation, Minor Registration & User-Declared Relationships (B19-R01)
  // =========================================================================

  async createFamilyGraph(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: { readonly graph: B19FamilyGraphRecord; readonly adminLease: B19RoleLeaseRecord };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB19Actor(actor);
    if (!hasAnyRole(actor, SUBJECT_ROLES)) {
      throw new DomainError("AUTH_FORBIDDEN", "Only consumer/subject roles may create a family graph");
    }
    const obj = asPlainObject(rawBody, "createFamilyGraphBody");
    assertB19ClosedObjectKeys(
      obj,
      ["graphId", "title", "creatorParticipantId", "creatorDisplayLabel", "linkedHouseholdId", "policyVersion"],
      "createFamilyGraphBody",
    );
    const graphId =
      obj.graphId === undefined
        ? `b19fg_${randomUUID().replace(/-/g, "")}`
        : requireB19Identifier(obj.graphId, "graphId");
    const title = requireB19SafeText(obj.title, "title", 100);
    const creatorParticipantId = requireB19Identifier(obj.creatorParticipantId, "creatorParticipantId");
    const creatorDisplayLabel = requireB19SafeText(obj.creatorDisplayLabel, "creatorDisplayLabel", 64);
    const linkedHouseholdId =
      obj.linkedHouseholdId === undefined || obj.linkedHouseholdId === null
        ? null
        : requireB19Identifier(obj.linkedHouseholdId, "linkedHouseholdId");
    const policyVersion = parseB19PolicyVersion(obj.policyVersion);

    return this.runIdempotentAction(
      actor,
      "b19.createFamilyGraph",
      idempotencyKey,
      {
        graphId: obj.graphId ?? null,
        title,
        creatorParticipantId,
        creatorDisplayLabel,
        linkedHouseholdId,
        policyVersion,
      },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        await this.requireVerifiedAdultIdentity(sys, actor.actorId, "Graph creator");
        await this.assertParticipantOwnershipAvailable(sys, creatorParticipantId, actor.actorId, "adult");

        if (linkedHouseholdId !== null) {
          const hhEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B11_HOUSEHOLDS_COLLECTION,
            linkedHouseholdId,
          );
          if (hhEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Linked B11 household '${linkedHouseholdId}' not found`);
          }
          const members = (hhEnv.data.members as readonly { actorId: string; status: string }[] | undefined) ?? [];
          if (!members.some((m) => m.actorId === actor.actorId && m.status === "active")) {
            throw new DomainError("AUTH_FORBIDDEN", "Creator must be an active member of linkedHouseholdId");
          }
        }

        const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
        if (existing !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Family graph '${graphId}' already exists`);
        }

        const nowIso = this.clock().toISOString();
        const creatorNode: B19ParticipantNode = Object.freeze({
          participantId: creatorParticipantId,
          actorId: actor.actorId,
          ageStatus: "adult",
          displayLabel: creatorDisplayLabel,
          coGuardianQuorumMode: "all_guardians_required",
          status: "active",
        });

        const graph: B19FamilyGraphRecord = Object.freeze({
          graphId,
          tenantId: actor.tenantId,
          title,
          linkedHouseholdId,
          createdByActorId: actor.actorId,
          policyVersion,
          status: "active",
          participants: Object.freeze([creatorNode]),
          edges: Object.freeze([]),
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        const adminExp = new Date(Date.parse(nowIso) + 365 * 24 * 3600_000).toISOString();
        const adminLease = validateB19RoleLeaseAssignment({
          leaseId: `b19lease_admin_${graphId}_${actor.actorId}`,
          graphId,
          actorId: actor.actorId,
          actorVerifiedAgeStatus: "adult",
          role: "household_admin",
          targetParticipants: [],
          projectScopeIds: [],
          grantedByActorId: actor.actorId,
          nowIso,
          expiresAt: adminExp,
        });

        await this.runtime.createRecord(sys, {
          collection: B19_GRAPHS_COLLECTION,
          id: graphId,
          processingPurpose: "family_graph",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: graph as unknown as JsonObject,
          idempotencyKey: `b19-fg-create:${graphId}`,
        });

        await this.runtime.createRecord(sys, {
          collection: B19_ROLE_LEASES_COLLECTION,
          id: adminLease.leaseId,
          processingPurpose: "family_graph",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: adminLease as unknown as JsonObject,
          idempotencyKey: `b19-lease-create:${adminLease.leaseId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "family.b19.graph_created",
          resourceType: B19_GRAPHS_COLLECTION,
          resourceId: graphId,
          details: {
            actorId: actor.actorId,
            creatorParticipantId,
            linkedHouseholdId,
          },
        });

        return Object.freeze({ graph, adminLease });
      },
    );
  }

  async getFamilyGraph(
    actor: ActorContext,
    graphIdRaw: unknown,
  ): Promise<{
    readonly graph: B19FamilyGraphRecord;
    readonly roleLeases: readonly B19RoleLeaseRecord[];
    readonly activeFreezes: readonly B19FreezeRecord[];
  }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();
    const env = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
    }
    const graph = env.data as unknown as B19FamilyGraphRecord;
    const access = await this.assertGraphReadAccess(sys, actor, graph, nowIso);
    const activeFreezes = await this.loadActiveFreezes(sys, graphId);
    return Object.freeze({
      graph,
      roleLeases: access.leases,
      activeFreezes,
    });
  }

  async registerMinorParticipantInGraph(
    actor: ActorContext,
    graphIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly graph: B19FamilyGraphRecord;
      readonly guardianLease: B19RoleLeaseRecord;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const obj = asPlainObject(rawBody, "registerMinorParticipantBody");
    assertB19ClosedObjectKeys(
      obj,
      ["participantId", "displayLabel", "coGuardianQuorumMode", "guardianRole", "guardianLeaseExpiresAt"],
      "registerMinorParticipantBody",
    );
    const participantId = requireB19Identifier(obj.participantId, "participantId");
    const displayLabel = requireB19SafeText(obj.displayLabel, "displayLabel", 64);
    const coGuardianQuorumMode: B19CoGuardianQuorumMode =
      obj.coGuardianQuorumMode === undefined
        ? "all_guardians_required"
        : (B19_CO_GUARDIAN_QUORUM_MODES as readonly string[]).includes(String(obj.coGuardianQuorumMode))
          ? (obj.coGuardianQuorumMode as B19CoGuardianQuorumMode)
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "unsupported coGuardianQuorumMode");
            })();
    const guardianRole: "guardian" | "co_guardian" =
      obj.guardianRole === undefined
        ? "guardian"
        : obj.guardianRole === "guardian" || obj.guardianRole === "co_guardian"
          ? obj.guardianRole
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "guardianRole must be 'guardian' or 'co_guardian'");
            })();
    const requestedExp =
      obj.guardianLeaseExpiresAt === undefined || obj.guardianLeaseExpiresAt === null
        ? null
        : requireB19IsoTimestamp(obj.guardianLeaseExpiresAt, "guardianLeaseExpiresAt");

    if (!actor.guardianVerified) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "Registering a minor participant in a B19 family graph requires guardianVerified actor context",
      );
    }

    return this.runIdempotentAction(
      actor,
      "b19.registerMinorParticipantInGraph",
      idempotencyKey,
      { graphId, participantId, displayLabel, coGuardianQuorumMode, guardianRole, requestedExp },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        await this.requireVerifiedAdultIdentity(sys, actor.actorId, "Guardian");
        await this.assertParticipantOwnershipAvailable(sys, participantId, null, "minor");
        const now = this.clock();
        const nowIso = now.toISOString();

        const liveB04 = await this.resolveLiveB04GuardianAuthority(sys, actor.actorId, participantId, now.getTime());
        if (!liveB04.active || !liveB04.consentId || !liveB04.expiresAt) {
          throw new DomainError(
            "GUARDIAN_VERIFICATION_REQUIRED",
            `No active B04 verified guardian consent/authority exists for actor '${actor.actorId}' over minor '${participantId}'`,
          );
        }
        if (requestedExp !== null && Date.parse(requestedExp) > Date.parse(liveB04.expiresAt)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "guardianLeaseExpiresAt cannot exceed live B04 guardian authority expiry",
          );
        }
        const effectiveExp = requestedExp ?? liveB04.expiresAt;

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
          if (gEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
          }
          const graph = gEnv.data as unknown as B19FamilyGraphRecord;
          const activeFreezes = await this.loadActiveFreezes(sys, graphId);
          if (activeFreezes.some((f) => f.blocksRoleEscalation)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "Family graph is under active high-risk dispute/lifecycle freeze; role/member additions are frozen",
            );
          }

          const callerInGraph = graph.participants.some(
            (p) => p.actorId === actor.actorId && p.status === "active" && p.ageStatus === "adult",
          );
          if (!callerInGraph) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Caller must be an active adult participant in the family graph before registering a minor ward",
            );
          }
          if (graph.participants.some((p) => p.participantId === participantId)) {
            throw new DomainError("VERSION_CONFLICT", `Participant '${participantId}' already exists in graph`);
          }
          if (graph.participants.length >= MAX_GRAPH_PARTICIPANTS) {
            throw new DomainError("PROCESSING_RESTRICTED", "Family graph has reached maximum participant capacity");
          }

          const minorNode: B19ParticipantNode = Object.freeze({
            participantId,
            actorId: null,
            ageStatus: "minor",
            displayLabel,
            coGuardianQuorumMode,
            status: "active",
          });

          const guardianLease = validateB19RoleLeaseAssignment({
            leaseId: `b19lease_${guardianRole}_${graphId}_${actor.actorId}_${participantId}`,
            graphId,
            actorId: actor.actorId,
            actorVerifiedAgeStatus: "adult",
            role: guardianRole,
            targetParticipants: [minorNode],
            projectScopeIds: [],
            verifiedGuardianAuthorityId: liveB04.consentId,
            verifiedGuardianAuthorityExpiresAt: liveB04.expiresAt,
            grantedByActorId: actor.actorId,
            nowIso,
            expiresAt: effectiveExp,
          });

          const updatedGraph: B19FamilyGraphRecord = Object.freeze({
            ...graph,
            participants: Object.freeze([...graph.participants, minorNode]),
            updatedAt: nowIso,
          });

          try {
            await this.runtime.updateRecord(sys, {
              collection: B19_GRAPHS_COLLECTION,
              id: graphId,
              expectedVersion: gEnv.version,
              data: updatedGraph as unknown as JsonObject,
              idempotencyKey: `b19-fg-addminor:${graphId}:v${gEnv.version}:${participantId}`,
            });
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }

          await this.runtime.createRecord(sys, {
            collection: B19_ROLE_LEASES_COLLECTION,
            id: guardianLease.leaseId,
            processingPurpose: "family_graph",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: guardianLease as unknown as JsonObject,
            idempotencyKey: `b19-lease-minor:${guardianLease.leaseId}`,
          });

          await this.runtime.appendAudit(sys, {
            action: "family.b19.minor_registered",
            resourceType: B19_GRAPHS_COLLECTION,
            resourceId: graphId,
            details: {
              actorId: actor.actorId,
              minorParticipantId: participantId,
              guardianRole,
              b04ConsentId: liveB04.consentId,
            },
          });

          return Object.freeze({ graph: updatedGraph, guardianLease });
        }

        throw new DomainError("VERSION_CONFLICT", "CAS contention registering minor participant; retry", {
          retryable: true,
        });
      },
    );
  }

  async declareRelationshipEdge(
    actor: ActorContext,
    graphIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: ValidatedB19DeclaredRelationshipEdge; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const obj = asPlainObject(rawBody, "declareRelationshipBody");
    assertB19NoBiometricOrSurnameOrProfilingSignals(obj, "declareRelationshipBody");
    assertB19ClosedObjectKeys(
      obj,
      ["edgeId", "fromParticipantId", "toParticipantId", "relationshipType", "declarationBasis"],
      "declareRelationshipBody",
    );
    const edgeId =
      obj.edgeId === undefined
        ? `b19edge_${randomUUID().replace(/-/g, "")}`
        : requireB19Identifier(obj.edgeId, "edgeId");
    const fromParticipantId = requireB19Identifier(obj.fromParticipantId, "fromParticipantId");
    const toParticipantId = requireB19Identifier(obj.toParticipantId, "toParticipantId");
    const relationshipType = parseB19RelationshipType(obj.relationshipType);
    if (obj.declarationBasis !== "user_explicit_declaration") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B19-R01 allows only user_explicit_declaration; inferred or biometric kinship proof is prohibited",
        { httpStatus: 422 },
      );
    }

    return this.runIdempotentAction(
      actor,
      "b19.declareRelationshipEdge",
      idempotencyKey,
      { graphId, edgeId: obj.edgeId ?? null, fromParticipantId, toParticipantId, relationshipType },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
          if (gEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
          }
          const graph = gEnv.data as unknown as B19FamilyGraphRecord;
          const activeFreezes = await this.loadActiveFreezes(sys, graphId);
          if (activeFreezes.length > 0) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "Family graph has an active dispute/lifecycle freeze; new relationship declarations are blocked",
            );
          }

          const fromP = graph.participants.find((p) => p.participantId === fromParticipantId);
          const toP = graph.participants.find((p) => p.participantId === toParticipantId);
          if (!fromP || !toP) {
            throw new DomainError("RESOURCE_NOT_FOUND", "Both fromParticipantId and toParticipantId must exist in graph");
          }
          if (
            graph.edges.some(
              (e) =>
                e.edgeId === edgeId ||
                (e.fromParticipantId === fromParticipantId &&
                  e.toParticipantId === toParticipantId &&
                  e.relationshipType === relationshipType &&
                  e.status !== "rejected_by_counterparty" &&
                  e.status !== "severed"),
            )
          ) {
            throw new DomainError("VERSION_CONFLICT", "Duplicate relationship edge already exists in graph");
          }

          let verifiedAuthId: string | null = null;
          let verifiedAuthExp: string | null = null;
          if (toP.ageStatus === "minor") {
            if (!actor.guardianVerified) {
              throw new DomainError(
                "GUARDIAN_VERIFICATION_REQUIRED",
                "Declaring relationship to a minor participant requires guardianVerified actor context",
              );
            }
            const liveB04 = await this.resolveLiveB04GuardianAuthority(
              sys,
              actor.actorId,
              toP.participantId,
              now.getTime(),
            );
            if (!liveB04.active) {
              throw new DomainError(
                "GUARDIAN_VERIFICATION_REQUIRED",
                `No active verified B04 guardian authority found for actor '${actor.actorId}' over minor '${toP.participantId}'`,
              );
            }
            verifiedAuthId = liveB04.consentId;
            verifiedAuthExp = liveB04.expiresAt;
          }

          const validatedEdge = validateB19DeclaredRelationshipEdge({
            graphId,
            edgeId,
            declaredByActorId: actor.actorId,
            fromParticipant: fromP,
            toParticipant: toP,
            relationshipType,
            declarationBasis: "user_explicit_declaration",
            verifiedGuardianAuthorityId: verifiedAuthId,
            verifiedGuardianAuthorityExpiresAt: verifiedAuthExp,
            nowIso,
            rawDeclarationPayload: obj,
          });

          const updatedGraph: B19FamilyGraphRecord = Object.freeze({
            ...graph,
            edges: Object.freeze([...graph.edges, validatedEdge]),
            updatedAt: nowIso,
          });

          try {
            await this.runtime.updateRecord(sys, {
              collection: B19_GRAPHS_COLLECTION,
              id: graphId,
              expectedVersion: gEnv.version,
              data: updatedGraph as unknown as JsonObject,
              idempotencyKey: `b19-fg-edge:${graphId}:v${gEnv.version}:${edgeId}`,
            });
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }

          await this.runtime.appendAudit(sys, {
            action: "family.b19.relationship_declared",
            resourceType: B19_GRAPHS_COLLECTION,
            resourceId: graphId,
            details: {
              actorId: actor.actorId,
              edgeId,
              fromParticipantId,
              toParticipantId,
              relationshipType,
              status: validatedEdge.status,
            },
          });

          return validatedEdge;
        }

        throw new DomainError("VERSION_CONFLICT", "CAS contention declaring relationship edge; retry", {
          retryable: true,
        });
      },
    );
  }

  async respondToRelationshipEdge(
    actor: ActorContext,
    graphIdRaw: unknown,
    edgeIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly edge: ValidatedB19DeclaredRelationshipEdge;
      readonly openedFreeze: B19FreezeRecord | null;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const edgeId = requireB19Identifier(edgeIdRaw, "edgeId");
    const obj = asPlainObject(rawBody, "respondRelationshipBody");
    assertB19ClosedObjectKeys(obj, ["response", "minimizedEvidence"], "respondRelationshipBody");
    if (obj.response !== "confirm" && obj.response !== "reject" && obj.response !== "report_forged") {
      throw new DomainError("VALIDATION_FAILED", "response must be 'confirm', 'reject', or 'report_forged'");
    }
    const response: "confirm" | "reject" | "report_forged" = obj.response;
    const minimizedEvidence =
      response === "report_forged"
        ? validateB19MinimizedEvidencePackage(obj.minimizedEvidence)
        : null;

    return this.runIdempotentAction(
      actor,
      "b19.respondToRelationshipEdge",
      idempotencyKey,
      { graphId, edgeId, response, minimizedEvidence },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
          if (gEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
          }
          const graph = gEnv.data as unknown as B19FamilyGraphRecord;
          const edge = graph.edges.find((e) => e.edgeId === edgeId);
          if (!edge) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Relationship edge '${edgeId}' not found`);
          }
          const targetP = graph.participants.find((p) => p.participantId === edge.toParticipantId);
          if (!targetP || targetP.ageStatus !== "adult" || targetP.actorId !== actor.actorId) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Only the targeted adult counterparty participant may confirm, reject, or report a declared relationship edge",
            );
          }
          if (edge.status === "severed" || edge.status === "rejected_by_counterparty") {
            throw new DomainError("PROCESSING_RESTRICTED", `Edge '${edgeId}' is already terminal (${edge.status})`);
          }
          if (response === "confirm" && edge.status !== "pending_counterparty_confirmation") {
            throw new DomainError("VERSION_CONFLICT", `Edge '${edgeId}' is not awaiting confirmation`);
          }

          const priorForFreeze: "pending_counterparty_confirmation" | "active_confirmed" | null =
            response === "report_forged" &&
            (edge.status === "pending_counterparty_confirmation" || edge.status === "active_confirmed")
              ? edge.status
              : null;

          const nextStatus: B19RelationshipStatus =
            response === "confirm"
              ? "active_confirmed"
              : response === "reject"
                ? "rejected_by_counterparty"
                : "contested_frozen";

          const updatedEdge: ValidatedB19DeclaredRelationshipEdge = Object.freeze({
            ...edge,
            status: nextStatus,
            priorStatusBeforeFreeze: priorForFreeze,
          });

          const updatedGraph: B19FamilyGraphRecord = Object.freeze({
            ...graph,
            status: response === "report_forged" ? "high_risk_frozen" : graph.status,
            edges: Object.freeze(graph.edges.map((e) => (e.edgeId === edgeId ? updatedEdge : e))),
            updatedAt: nowIso,
          });

          try {
            await this.runtime.updateRecord(sys, {
              collection: B19_GRAPHS_COLLECTION,
              id: graphId,
              expectedVersion: gEnv.version,
              data: updatedGraph as unknown as JsonObject,
              idempotencyKey: `b19-fg-edgeresp:${graphId}:v${gEnv.version}:${edgeId}:${response}`,
            });
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }

          let openedFreeze: B19FreezeRecord | null = null;
          if (response === "report_forged" && minimizedEvidence !== null) {
            openedFreeze = await this.createFreezeHoldInternal(sys, {
              tenantId: actor.tenantId,
              graph: updatedGraph,
              triggeredByActorId: actor.actorId,
              trigger: "relationship_dispute",
              affectedParticipantIds: [edge.fromParticipantId, edge.toParticipantId],
              minimizedEvidence,
              proposedRevokedGuardianActorId: null,
              nowMs: now.getTime(),
              nowIso,
            });
          }

          await this.runtime.appendAudit(sys, {
            action: `family.b19.relationship_${response}`,
            resourceType: B19_GRAPHS_COLLECTION,
            resourceId: graphId,
            details: {
              actorId: actor.actorId,
              edgeId,
              nextStatus,
              openedFreezeId: openedFreeze?.freezeId ?? null,
            },
          });

          return Object.freeze({ edge: updatedEdge, openedFreeze });
        }

        throw new DomainError("VERSION_CONFLICT", "CAS contention responding to relationship edge; retry", {
          retryable: true,
        });
      },
    );
  }

  // =========================================================================
  // 3. Secure Unregistered & Role Member Invitations (B19-R02, B19-R04)
  // =========================================================================

  async sendParticipantOrRoleInvitation(
    actor: ActorContext,
    graphIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly invitation: B19InvitationView;
      readonly inviteToken: string;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const obj = asPlainObject(rawBody, "sendB19InvitationBody");
    assertB19ClosedObjectKeys(
      obj,
      [
        "invitationId",
        "targetParticipantId",
        "targetDisplayLabel",
        "targetMinorParticipantIds",
        "inviteeEmail",
        "proposedRole",
        "projectIds",
        "requestedStages",
        "expiresInHours",
        "roleLeaseExpiresAt",
      ],
      "sendB19InvitationBody",
    );

    const invitationId =
      obj.invitationId === undefined
        ? `b19inv_${randomUUID().replace(/-/g, "")}`
        : requireB19Identifier(obj.invitationId, "invitationId");
    const targetParticipantId = requireB19Identifier(obj.targetParticipantId, "targetParticipantId");
    const targetDisplayLabel = requireB19SafeText(obj.targetDisplayLabel, "targetDisplayLabel", 64);
    const proposedRole: B19GraphRole | "adult_participant" =
      obj.proposedRole === "adult_participant"
        ? "adult_participant"
        : parseB19GraphRole(obj.proposedRole);
    const targetMinorParticipantIds = Array.isArray(obj.targetMinorParticipantIds)
      ? [
          ...new Set(
            obj.targetMinorParticipantIds.map((id, i) =>
              requireB19Identifier(id, `targetMinorParticipantIds[${i}]`),
            ),
          ),
        ]
      : [];
    const projectIds = Array.isArray(obj.projectIds)
      ? [...new Set(obj.projectIds.map((id, i) => requireB19Identifier(id, `projectIds[${i}]`)))]
      : [];
    const requestedStages = Array.isArray(obj.requestedStages)
      ? [...new Set(obj.requestedStages.map((s) => parseB19ProjectStage(s)))]
      : (["generation"] as B19ProjectStage[]);
    const expiresInHours = typeof obj.expiresInHours === "number" ? obj.expiresInHours : 72;
    const roleLeaseExpiresAt =
      obj.roleLeaseExpiresAt === undefined || obj.roleLeaseExpiresAt === null
        ? null
        : requireB19IsoTimestamp(obj.roleLeaseExpiresAt, "roleLeaseExpiresAt");

    const sysForSecrets = systemActor(actor.tenantId, actor.requestId);
    const secretsPreflight = await this.ensureTenantSecrets(sysForSecrets, this.clock().toISOString());
    const emailPreflight = normalizeAndHashB19Email(obj.inviteeEmail, secretsPreflight.emailPepperHex);

    return this.runIdempotentAction(
      actor,
      "b19.sendParticipantOrRoleInvitation",
      idempotencyKey,
      {
        graphId,
        invitationId: obj.invitationId ?? null,
        targetParticipantId,
        targetDisplayLabel,
        targetMinorParticipantIds,
        emailPepperMacHex: emailPreflight.emailPepperMacHex,
        proposedRole,
        projectIds,
        requestedStages,
        expiresInHours,
        roleLeaseExpiresAt,
      },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();
        const secrets = await this.ensureTenantSecrets(sys, nowIso);

        // F-01: Check invitationId uniqueness BEFORE any graph mutation!
        const dupInv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B19_INVITATIONS_COLLECTION,
          invitationId,
        );
        if (dupInv !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Invitation '${invitationId}' already exists`);
        }

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
          if (gEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
          }
          const graph = gEnv.data as unknown as B19FamilyGraphRecord;
          const activeFreezes = await this.loadActiveFreezes(sys, graphId);
          if (activeFreezes.some((f) => f.blocksRoleEscalation)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "Family graph is under active high-risk freeze; new invitations are blocked",
            );
          }

          const leases = await this.loadGraphLeases(sys, graphId);
          const canSendAsAdmin = evaluateB19RoleActionPermission({
            leases,
            actorId: actor.actorId,
            action: "invitation:send",
            nowIso,
          });
          const canSendAsPhotographer =
            proposedRole === "adult_participant" &&
            projectIds.length > 0 &&
            projectIds.every(
              (pid) =>
                evaluateB19RoleActionPermission({
                  leases,
                  actorId: actor.actorId,
                  action: "invitation:send_customer_consent_request",
                  projectId: pid,
                  nowIso,
                }).allowed,
            );
          if (!canSendAsAdmin.allowed && !canSendAsPhotographer) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Caller lacks an active household_admin or scoped photographer_agent lease to send invitations",
            );
          }
          if (proposedRole !== "adult_participant" && !canSendAsAdmin.allowed) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Only an active household_admin may send role-lease invitations",
            );
          }

          const minted = mintB19ParticipantInvitationToken({
            tenantId: actor.tenantId,
            graphId,
            invitationId,
            targetParticipantId,
            inviteeEmail: String(obj.inviteeEmail ?? ""),
            proposedRole,
            projectIds,
            requestedStages,
            expiresInHours,
            nowIso,
            inviteSecretHex: secrets.inviteSecretHex,
            emailPepperHex: secrets.emailPepperHex,
          });

          let computedRoleLeaseExpiresAt: string | null = null;
          let updatedParticipants = graph.participants;

          if (proposedRole === "adult_participant") {
            if (targetMinorParticipantIds.length > 0) {
              throw new DomainError(
                "VALIDATION_FAILED",
                "targetMinorParticipantIds is not allowed for adult_participant invitations",
              );
            }
            await this.assertParticipantOwnershipAvailable(sys, targetParticipantId, null, "adult", {
              prospectiveEmailPepperMacHex: minted.emailPepperMacHex,
              currentGraphId: graphId,
            });

            const existingP = graph.participants.find((p) => p.participantId === targetParticipantId);
            if (existingP !== undefined) {
              if (
                existingP.ageStatus !== "adult" ||
                existingP.status !== "invited_unregistered" ||
                existingP.actorId !== null
              ) {
                throw new DomainError(
                  "AUTH_FORBIDDEN",
                  `Cannot send adult_participant invitation for already-active or minor participant '${targetParticipantId}' (adult identity rebinding forbidden)`,
                );
              }
            } else {
              if (graph.participants.length >= MAX_GRAPH_PARTICIPANTS) {
                throw new DomainError("PROCESSING_RESTRICTED", "Family graph has reached maximum participant capacity");
              }
              const invitedNode: B19ParticipantNode = Object.freeze({
                participantId: targetParticipantId,
                actorId: null,
                ageStatus: "adult",
                displayLabel: targetDisplayLabel,
                coGuardianQuorumMode: "all_guardians_required",
                status: "invited_unregistered",
              });
              updatedParticipants = Object.freeze([...graph.participants, invitedNode]);
            }

            // Reject if another claimed or active pending invitation to a different email exists for targetParticipantId
            const existingInvs = await this.scanAllInCollection<StoredB19InvitationRecord>(
              sys,
              B19_INVITATIONS_COLLECTION,
              (d) =>
                d.graphId === graphId &&
                d.proposedRole === "adult_participant" &&
                d.targetParticipantId === targetParticipantId,
            );
            for (const ie of existingInvs) {
              const prev = ie.data as unknown as StoredB19InvitationRecord;
              const eff = evaluateB19InvitationResponseStatus({
                currentStatus: prev.status,
                expiresAt: prev.expiresAt,
                nowIso,
              }).effectiveStatus;
              if (eff === "claimed") {
                throw new DomainError("VERSION_CONFLICT", `Participant '${targetParticipantId}' has already claimed an invitation`);
              }
              if (eff === "pending" && prev.emailPepperMacHex !== minted.emailPepperMacHex) {
                throw new DomainError(
                  "AUTH_FORBIDDEN",
                  `Participant '${targetParticipantId}' already has a pending invitation bound to another email; revoke it first`,
                );
              }
            }
          } else {
            // F-01 & F-05: Role invitation NEVER inserts/modifies graph.participants! Validate role policy & attenuate TTL
            const rolePolicy = B19_ROLE_POLICY_TABLE[proposedRole];
            if (rolePolicy.requiresProjectScope && projectIds.length === 0) {
              throw new DomainError("VALIDATION_FAILED", `Role invitation for '${proposedRole}' requires projectIds`);
            }
            for (const pid of projectIds) {
              const pEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_PROJECTS_COLLECTION, pid);
              if (pEnv === undefined || pEnv.data.graphId !== graphId) {
                throw new DomainError("RESOURCE_NOT_FOUND", `Project '${pid}' not found in family graph`);
              }
            }
            if (rolePolicy.requiresTargetMinorParticipants) {
              if (targetMinorParticipantIds.length === 0) {
                throw new DomainError(
                  "VALIDATION_FAILED",
                  `Role invitation for '${proposedRole}' requires targetMinorParticipantIds`,
                );
              }
              for (const mid of targetMinorParticipantIds) {
                const mp = graph.participants.find((n) => n.participantId === mid);
                if (!mp || mp.ageStatus !== "minor" || mp.status !== "active") {
                  throw new DomainError(
                    "VALIDATION_FAILED",
                    `Target '${mid}' must be an active minor participant in graph`,
                  );
                }
              }
            } else if (targetMinorParticipantIds.length > 0) {
              throw new DomainError(
                "VALIDATION_FAILED",
                `Role '${proposedRole}' cannot target minor guardianship participants`,
              );
            }

            const grantorMaxExpMs = this.getMaxActiveAdminLeaseExpiryMs(leases, actor.actorId, now.getTime());
            const desiredLeaseExpIso = roleLeaseExpiresAt ?? minted.expiresAt;
            const desiredExpMs = Date.parse(desiredLeaseExpIso);
            if (desiredExpMs <= now.getTime()) {
              throw new DomainError("VALIDATION_FAILED", "roleLeaseExpiresAt must be in the future");
            }
            if (desiredExpMs - now.getTime() > rolePolicy.maxLeaseDurationHours * 3600_000) {
              throw new DomainError(
                "VALIDATION_FAILED",
                `roleLeaseExpiresAt exceeds maxLeaseDurationHours (${rolePolicy.maxLeaseDurationHours}h) for '${proposedRole}'`,
              );
            }
            if (grantorMaxExpMs > 0 && desiredExpMs > grantorMaxExpMs) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                "Delegated role lease expiry cannot exceed the granting household_admin's own lease expiry",
              );
            }
            computedRoleLeaseExpiresAt = desiredLeaseExpIso;
          }

          if (updatedParticipants !== graph.participants) {
            try {
              await this.runtime.updateRecord(sys, {
                collection: B19_GRAPHS_COLLECTION,
                id: graphId,
                expectedVersion: gEnv.version,
                data: {
                  ...graph,
                  participants: updatedParticipants,
                  updatedAt: nowIso,
                } as unknown as JsonObject,
                idempotencyKey: `b19-fg-invnode:${graphId}:v${gEnv.version}:${invitationId}`,
              });
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }

          const storedInv: StoredB19InvitationRecord = Object.freeze({
            invitationId: minted.invitationId,
            graphId,
            tenantId: actor.tenantId,
            invitedByActorId: actor.actorId,
            targetParticipantId: minted.targetParticipantId,
            targetMinorParticipantIds: Object.freeze(targetMinorParticipantIds),
            maskedEmailHint: minted.maskedEmailHint,
            emailPepperMacHex: minted.emailPepperMacHex,
            proposedRole: minted.proposedRole,
            projectIds: minted.projectIds,
            requestedStages: minted.requestedStages,
            roleLeaseExpiresAt: computedRoleLeaseExpiresAt,
            tokenDigestSha256: minted.tokenDigestSha256,
            status: "pending",
            claimedByActorId: null,
            revokedReason: null,
            issuedAt: minted.issuedAt,
            expiresAt: minted.expiresAt,
            updatedAt: nowIso,
          });

          await this.runtime.createRecord(sys, {
            collection: B19_INVITATIONS_COLLECTION,
            id: invitationId,
            processingPurpose: "family_graph",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: storedInv as unknown as JsonObject,
            idempotencyKey: `b19-inv-create:${invitationId}`,
          });

          await this.runtime.appendAudit(sys, {
            action: "family.b19.invitation_sent",
            resourceType: B19_INVITATIONS_COLLECTION,
            resourceId: invitationId,
            details: {
              actorId: actor.actorId,
              graphId,
              targetParticipantId,
              proposedRole,
              maskedEmailHint: minted.maskedEmailHint,
              expiresAt: minted.expiresAt,
            },
          });

          return Object.freeze({
            invitation: projectInvitationView(storedInv, nowIso),
            inviteToken: minted.inviteToken,
          });
        }

        throw new DomainError("VERSION_CONFLICT", "CAS contention sending invitation; retry", {
          retryable: true,
        });
      },
      {
        // F-06: NEVER persist plaintext inviteToken in B19_ACTIONS_COLLECTION!
        sanitizeForStorage: (val) => ({
          invitationId: val.invitation.invitationId,
          graphId: val.invitation.graphId,
        }),
        rehydrateFromStorage: async (storedObj) => {
          const sys = systemActor(actor.tenantId, actor.requestId);
          const nowIso = this.clock().toISOString();
          const secrets = await this.ensureTenantSecrets(sys, nowIso);
          const invId = String(storedObj.invitationId ?? "");
          const invEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B19_INVITATIONS_COLLECTION,
            invId,
          );
          if (invEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Invitation '${invId}' not found on replay`);
          }
          const storedInv = invEnv.data as unknown as StoredB19InvitationRecord;
          const derived = deriveB19DeterministicInvitationToken({
            tenantId: actor.tenantId,
            graphId: storedInv.graphId,
            invitationId: storedInv.invitationId,
            targetParticipantId: storedInv.targetParticipantId,
            emailPepperMacHex: storedInv.emailPepperMacHex,
            proposedRole: storedInv.proposedRole,
            expiresAt: storedInv.expiresAt,
            inviteSecretHex: secrets.inviteSecretHex,
          });
          return Object.freeze({
            invitation: projectInvitationView(storedInv, nowIso),
            inviteToken: derived.inviteToken,
          });
        },
      },
    );
  }

  async revokeInvitation(
    actor: ActorContext,
    graphIdRaw: unknown,
    invitationIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B19InvitationView; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const invitationId = requireB19Identifier(invitationIdRaw, "invitationId");

    let reason: string | null = null;
    if (rawBody !== undefined && rawBody !== null) {
      assertB19NoBiometricOrSurnameOrProfilingSignals(rawBody, "revokeInvitationBody");
      const obj = assertB19ClosedObjectKeys(rawBody, ["reason"], "revokeInvitationBody");
      if (obj.reason !== undefined && obj.reason !== null) {
        reason = requireB19SafeText(obj.reason, "reason", 160);
      }
    }

    return this.runIdempotentAction(
      actor,
      "b19.revokeInvitation",
      idempotencyKey,
      { graphId, invitationId, reason },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const nowIso = this.clock().toISOString();
        const leases = await this.loadGraphLeases(sys, graphId);
        const perm = evaluateB19RoleActionPermission({
          leases,
          actorId: actor.actorId,
          action: "invitation:revoke",
          nowIso,
        });
        if (!perm.allowed) {
          throw new DomainError("AUTH_FORBIDDEN", "Caller lacks active household_admin permission to revoke invitations");
        }

        const invEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B19_INVITATIONS_COLLECTION,
          invitationId,
        );
        if (invEnv === undefined || invEnv.data.graphId !== graphId) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Invitation '${invitationId}' not found in graph`);
        }
        const stored = invEnv.data as unknown as StoredB19InvitationRecord;
        if (stored.status === "claimed") {
          throw new DomainError("VERSION_CONFLICT", "Already-claimed invitation cannot be revoked as pending");
        }
        const updated: StoredB19InvitationRecord = Object.freeze({
          ...stored,
          status: "revoked",
          revokedReason: reason ?? "REVOKED_BY_ADMIN",
          updatedAt: nowIso,
        });
        await this.runtime.updateRecord(sys, {
          collection: B19_INVITATIONS_COLLECTION,
          id: invitationId,
          expectedVersion: invEnv.version,
          data: updated as unknown as JsonObject,
          idempotencyKey: `b19-inv-rev:${invitationId}:v${invEnv.version}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "family.b19.invitation_revoked",
          resourceType: B19_INVITATIONS_COLLECTION,
          resourceId: invitationId,
          details: { actorId: actor.actorId, graphId, reason },
        });
        return projectInvitationView(updated, nowIso);
      },
    );
  }

  async claimInvitation(
    actor: ActorContext,
    graphIdRaw: unknown,
    invitationIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly invitation: B19InvitationView;
      readonly graph: B19FamilyGraphRecord;
      readonly grantedRoleLease: B19RoleLeaseRecord | null;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const invitationId = requireB19Identifier(invitationIdRaw, "invitationId");
    const obj = asPlainObject(rawBody, "claimB19InvitationBody");
    assertB19ClosedObjectKeys(obj, ["inviteToken"], "claimB19InvitationBody");
    const presentedToken = typeof obj.inviteToken === "string" ? obj.inviteToken : "";

    return this.runIdempotentAction(
      actor,
      "b19.claimInvitation",
      idempotencyKey,
      { graphId, invitationId, tokenDigest: b19Sha256(presentedToken) },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();
        const secrets = await this.ensureTenantSecrets(sys, nowIso);
        const verifiedIdentity = await this.requireVerifiedAdultIdentity(sys, actor.actorId, "Invitation responder");

        // F-01: Step 1 — Pre-validate target state and CAS-claim B19_INVITATIONS_COLLECTION FIRST
        // so a concurrently revoked invitation can NEVER activate a graph member or role lease!
        let claimedInv: StoredB19InvitationRecord | null = null;
        let preparedRoleLease: B19RoleLeaseRecord | null = null;

        for (let invCas = 0; invCas < MAX_CAS_RETRIES; invCas += 1) {
          const invEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B19_INVITATIONS_COLLECTION,
            invitationId,
          );
          if (invEnv === undefined || invEnv.data.graphId !== graphId) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Invitation '${invitationId}' not found`);
          }
          const stored = invEnv.data as unknown as StoredB19InvitationRecord;

          verifyB19ParticipantInvitationToken({
            tenantId: actor.tenantId,
            graphId,
            invitationId,
            targetParticipantId: stored.targetParticipantId,
            expectedEmailPepperMacHex: stored.emailPepperMacHex,
            responderEmailPepperMacHex: verifiedIdentity.emailPepperMacHex,
            responderVerifiedAgeStatus: verifiedIdentity.verifiedAgeStatus,
            proposedRole: stored.proposedRole,
            expiresAt: stored.expiresAt,
            expectedTokenDigestSha256: stored.tokenDigestSha256,
            presentedToken,
            invitationStatus: stored.status,
            nowIso,
            inviteSecretHex: secrets.inviteSecretHex,
          });

          const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
          if (gEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
          }
          const graph = gEnv.data as unknown as B19FamilyGraphRecord;
          const activeFreezes = await this.loadActiveFreezes(sys, graphId);
          if (activeFreezes.some((f) => f.blocksRoleEscalation)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "Family graph is under active high-risk freeze; invitation claims are blocked until adjudication",
            );
          }

          if (stored.proposedRole === "adult_participant") {
            const targetNode = graph.participants.find(
              (p) => p.participantId === stored.targetParticipantId,
            );
            if (
              !targetNode ||
              targetNode.ageStatus !== "adult" ||
              targetNode.status !== "invited_unregistered" ||
              targetNode.actorId !== null
            ) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                `Target participant '${stored.targetParticipantId}' is not an unclaimed invited adult node`,
              );
            }
            const conflictOtherNode = graph.participants.find(
              (p) => p.actorId === actor.actorId && p.participantId !== stored.targetParticipantId,
            );
            if (conflictOtherNode !== undefined) {
              throw new DomainError(
                "VERSION_CONFLICT",
                `Actor '${actor.actorId}' is already bound to participant '${conflictOtherNode.participantId}' in this graph`,
              );
            }
            await this.assertParticipantOwnershipAvailable(
              sys,
              stored.targetParticipantId,
              actor.actorId,
              "adult",
              { currentGraphId: graphId },
            );
          } else {
            const role = stored.proposedRole;
            // P2-F03: Verify the inviting household_admin still holds an active, unrevoked authorizing lease at claim time!
            const graphLeasesNow = await this.loadGraphLeases(sys, graphId);
            const grantorPermNow = evaluateB19RoleActionPermission({
              leases: graphLeasesNow,
              actorId: stored.invitedByActorId,
              action: "invitation:send",
              nowIso,
            });
            const grantorMaxExpMsNow = this.getMaxActiveAdminLeaseExpiryMs(
              graphLeasesNow,
              stored.invitedByActorId,
              now.getTime(),
            );
            if (!grantorPermNow.allowed || grantorMaxExpMsNow <= now.getTime()) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                `Role invitation '${invitationId}' is no longer valid because inviting household_admin '${stored.invitedByActorId}' no longer holds an active household_admin lease`,
              );
            }

            const targetNodes = (stored.targetMinorParticipantIds ?? []).map((mid) => {
              const mp = graph.participants.find((n) => n.participantId === mid);
              if (!mp || mp.ageStatus !== "minor" || mp.status !== "active") {
                throw new DomainError("RESOURCE_NOT_FOUND", `Minor participant '${mid}' is not active in graph`);
              }
              return mp;
            });

            let verifiedAuthId: string | null = null;
            let verifiedAuthExp: string | null = null;
            if (role === "guardian" || role === "co_guardian") {
              if (!actor.guardianVerified) {
                throw new DomainError(
                  "GUARDIAN_VERIFICATION_REQUIRED",
                  `Claiming role '${role}' requires guardianVerified actor context`,
                );
              }
              let earliestMs = Number.POSITIVE_INFINITY;
              let firstCid: string | null = null;
              for (const minorP of targetNodes) {
                const liveAuth = await this.resolveLiveB04GuardianAuthority(
                  sys,
                  actor.actorId,
                  minorP.participantId,
                  now.getTime(),
                );
                if (!liveAuth.active || !liveAuth.consentId || !liveAuth.expiresAt) {
                  throw new DomainError(
                    "GUARDIAN_VERIFICATION_REQUIRED",
                    `Responder '${actor.actorId}' lacks live B04 guardian authority over '${minorP.participantId}'`,
                  );
                }
                if (firstCid === null) firstCid = liveAuth.consentId;
                earliestMs = Math.min(earliestMs, Date.parse(liveAuth.expiresAt));
              }
              verifiedAuthId = firstCid;
              verifiedAuthExp = new Date(earliestMs).toISOString();
            }

            const desiredExpIso = stored.roleLeaseExpiresAt ?? stored.expiresAt;
            let boundedExpMs = Date.parse(desiredExpIso);
            if (verifiedAuthExp !== null) {
              boundedExpMs = Math.min(boundedExpMs, Date.parse(verifiedAuthExp));
            }
            boundedExpMs = Math.min(boundedExpMs, grantorMaxExpMsNow);
            if (boundedExpMs <= now.getTime()) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                `Role invitation '${invitationId}' lease window has expired`,
              );
            }
            const boundedExpIso = new Date(boundedExpMs).toISOString();

            preparedRoleLease = validateB19RoleLeaseAssignment({
              leaseId: `b19lease_inv_${invitationId}`,
              graphId,
              actorId: actor.actorId,
              actorVerifiedAgeStatus: "adult",
              role,
              targetParticipants: targetNodes,
              projectScopeIds: stored.projectIds,
              verifiedGuardianAuthorityId: verifiedAuthId,
              verifiedGuardianAuthorityExpiresAt: verifiedAuthExp,
              grantedByActorId: stored.invitedByActorId,
              nowIso,
              expiresAt: boundedExpIso,
            });
          }

          const nextInv: StoredB19InvitationRecord = Object.freeze({
            ...stored,
            status: "claimed",
            claimedByActorId: actor.actorId,
            updatedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B19_INVITATIONS_COLLECTION,
              id: invitationId,
              expectedVersion: invEnv.version,
              data: nextInv as unknown as JsonObject,
              idempotencyKey: `b19-inv-claim:${invitationId}:v${invEnv.version}`,
            });
            claimedInv = nextInv;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        if (!claimedInv) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention claiming invitation; retry", {
            retryable: true,
          });
        }

        // Step 2 — Apply graph activation (for adult_participant) OR create bounded role lease (for B19GraphRole)
        let finalGraph: B19FamilyGraphRecord | null = null;
        if (claimedInv.proposedRole === "adult_participant") {
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
            if (gEnv === undefined) {
              throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
            }
            const graph = gEnv.data as unknown as B19FamilyGraphRecord;
            const targetNode = graph.participants.find(
              (p) => p.participantId === claimedInv!.targetParticipantId,
            );
            if (
              !targetNode ||
              targetNode.ageStatus !== "adult" ||
              targetNode.status !== "invited_unregistered" ||
              targetNode.actorId !== null
            ) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                `Target participant '${claimedInv.targetParticipantId}' is no longer claimable`,
              );
            }
            const nextParticipants = graph.participants.map((p) =>
              p.participantId === claimedInv!.targetParticipantId
                ? Object.freeze({
                    ...p,
                    actorId: actor.actorId,
                    status: "active" as const,
                  })
                : p,
            );
            const updatedGraph: B19FamilyGraphRecord = Object.freeze({
              ...graph,
              participants: Object.freeze(nextParticipants),
              updatedAt: nowIso,
            });
            try {
              await this.runtime.updateRecord(sys, {
                collection: B19_GRAPHS_COLLECTION,
                id: graphId,
                expectedVersion: gEnv.version,
                data: updatedGraph as unknown as JsonObject,
                idempotencyKey: `b19-fg-claim:${graphId}:v${gEnv.version}:${invitationId}`,
              });
              finalGraph = updatedGraph;
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
          if (!finalGraph) {
            throw new DomainError("VERSION_CONFLICT", "CAS contention updating graph after invitation claim; retry", {
              retryable: true,
            });
          }
        } else {
          if (!preparedRoleLease) {
            throw new DomainError("INTERNAL_ERROR", "Missing prepared role lease for role invitation");
          }
          await this.runtime.createRecord(sys, {
            collection: B19_ROLE_LEASES_COLLECTION,
            id: preparedRoleLease.leaseId,
            processingPurpose: "family_graph",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: preparedRoleLease as unknown as JsonObject,
            idempotencyKey: `b19-lease-invclaim:${preparedRoleLease.leaseId}`,
          });
          const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
          if (gEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
          }
          finalGraph = gEnv.data as unknown as B19FamilyGraphRecord;
        }

        await this.runtime.appendAudit(sys, {
          action: "family.b19.invitation_claimed",
          resourceType: B19_INVITATIONS_COLLECTION,
          resourceId: invitationId,
          details: {
            actorId: actor.actorId,
            graphId,
            targetParticipantId: claimedInv.targetParticipantId,
            proposedRole: claimedInv.proposedRole,
            grantedLeaseId: preparedRoleLease?.leaseId ?? null,
          },
        });

        return Object.freeze({
          invitation: projectInvitationView(claimedInv, nowIso),
          graph: finalGraph,
          grantedRoleLease: preparedRoleLease,
        });
      },
    );
  }

  // =========================================================================
  // 4. Independent Role Leases (B19-R04)
  // =========================================================================

  async assignRoleLease(
    actor: ActorContext,
    graphIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B19RoleLeaseRecord; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const obj = asPlainObject(rawBody, "assignRoleLeaseBody");
    assertB19ClosedObjectKeys(
      obj,
      ["leaseId", "subjectActorId", "role", "targetParticipantIds", "projectScopeIds", "requestedActions", "expiresAt"],
      "assignRoleLeaseBody",
    );
    const leaseId =
      obj.leaseId === undefined
        ? `b19lease_${randomUUID().replace(/-/g, "")}`
        : requireB19Identifier(obj.leaseId, "leaseId");
    const subjectActorId = requireB19Identifier(obj.subjectActorId, "subjectActorId");
    const role = parseB19GraphRole(obj.role);
    const targetParticipantIds = Array.isArray(obj.targetParticipantIds)
      ? [...new Set(obj.targetParticipantIds.map((id, i) => requireB19Identifier(id, `targetParticipantIds[${i}]`)))]
      : [];
    const projectScopeIds = Array.isArray(obj.projectScopeIds)
      ? [...new Set(obj.projectScopeIds.map((id, i) => requireB19Identifier(id, `projectScopeIds[${i}]`)))]
      : [];
    const requestedActions = Array.isArray(obj.requestedActions)
      ? ([...new Set(obj.requestedActions)] as B19RoleAction[])
      : undefined;
    const expiresAt = requireB19IsoTimestamp(obj.expiresAt, "expiresAt");

    return this.runIdempotentAction(
      actor,
      "b19.assignRoleLease",
      idempotencyKey,
      {
        graphId,
        leaseId: obj.leaseId ?? null,
        subjectActorId,
        role,
        targetParticipantIds,
        projectScopeIds,
        requestedActions: requestedActions ?? null,
        expiresAt,
      },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();

        const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
        if (gEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
        }
        const graph = gEnv.data as unknown as B19FamilyGraphRecord;
        const activeFreezes = await this.loadActiveFreezes(sys, graphId);
        if (activeFreezes.some((f) => f.blocksRoleEscalation)) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "Family graph is under active high-risk freeze; role assignments are blocked",
          );
        }

        const leases = await this.loadGraphLeases(sys, graphId);
        const adminPerm = evaluateB19RoleActionPermission({
          leases,
          actorId: actor.actorId,
          action: "role:grant_bounded_collaborator",
          nowIso,
        });
        if (!adminPerm.allowed) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Assigning role leases requires an active household_admin lease in this family graph",
          );
        }

        // F-05: Attenuate delegated lease expiry so it can never outlive the grantor's active household_admin lease!
        const grantorMaxExpMs = this.getMaxActiveAdminLeaseExpiryMs(leases, actor.actorId, now.getTime());
        if (grantorMaxExpMs <= 0 || Date.parse(expiresAt) > grantorMaxExpMs) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Delegated role lease expiresAt cannot exceed the granting household_admin's active lease expiry",
          );
        }

        // F-05: Fail-closed server-verified adult identity required on subjectActorId!
        const subjectVid = await this.requireVerifiedAdultIdentity(sys, subjectActorId, "Role lease subject");

        const targetNodes = targetParticipantIds.map((pid) => {
          const p = graph.participants.find((n) => n.participantId === pid);
          if (!p) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Target participant '${pid}' not found in graph`);
          }
          return p;
        });

        let verifiedAuthId: string | null = null;
        let verifiedAuthExp: string | null = null;
        if (role === "guardian" || role === "co_guardian") {
          let earliestExpMs = Number.POSITIVE_INFINITY;
          let firstConsentId: string | null = null;
          for (const minorP of targetNodes) {
            const liveAuth = await this.resolveLiveB04GuardianAuthority(
              sys,
              subjectActorId,
              minorP.participantId,
              now.getTime(),
            );
            if (!liveAuth.active || !liveAuth.consentId || !liveAuth.expiresAt) {
              throw new DomainError(
                "GUARDIAN_VERIFICATION_REQUIRED",
                `Subject '${subjectActorId}' lacks live B04 guardian authority over minor '${minorP.participantId}'`,
              );
            }
            if (firstConsentId === null) firstConsentId = liveAuth.consentId;
            earliestExpMs = Math.min(earliestExpMs, Date.parse(liveAuth.expiresAt));
          }
          verifiedAuthId = firstConsentId;
          verifiedAuthExp = new Date(earliestExpMs).toISOString();
        }

        for (const pid of projectScopeIds) {
          const pEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_PROJECTS_COLLECTION, pid);
          if (pEnv === undefined || pEnv.data.graphId !== graphId) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Project '${pid}' not found in family graph`);
          }
        }

        const validatedLease = validateB19RoleLeaseAssignment({
          leaseId,
          graphId,
          actorId: subjectActorId,
          actorVerifiedAgeStatus: subjectVid.verifiedAgeStatus,
          role,
          targetParticipants: targetNodes,
          projectScopeIds,
          ...(requestedActions === undefined ? {} : { requestedActions }),
          verifiedGuardianAuthorityId: verifiedAuthId,
          verifiedGuardianAuthorityExpiresAt: verifiedAuthExp,
          grantedByActorId: actor.actorId,
          nowIso,
          expiresAt,
        });

        const existingLease = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B19_ROLE_LEASES_COLLECTION,
          leaseId,
        );
        if (existingLease !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Role lease '${leaseId}' already exists`);
        }

        await this.runtime.createRecord(sys, {
          collection: B19_ROLE_LEASES_COLLECTION,
          id: leaseId,
          processingPurpose: "family_graph",
          ownerActorId: subjectActorId,
          participantIds: [],
          data: validatedLease as unknown as JsonObject,
          idempotencyKey: `b19-lease-assign:${leaseId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "family.b19.role_lease_assigned",
          resourceType: B19_ROLE_LEASES_COLLECTION,
          resourceId: leaseId,
          details: {
            actorId: actor.actorId,
            graphId,
            subjectActorId,
            role,
            expiresAt,
          },
        });

        return validatedLease;
      },
    );
  }

  async revokeRoleLease(
    actor: ActorContext,
    graphIdRaw: unknown,
    leaseIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B19RoleLeaseRecord; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const leaseId = requireB19Identifier(leaseIdRaw, "leaseId");
    const obj = asPlainObject(rawBody, "revokeRoleLeaseBody");
    assertB19ClosedObjectKeys(obj, ["reason"], "revokeRoleLeaseBody");
    const reason = requireB19SafeText(obj.reason, "reason", 160);

    return this.runIdempotentAction(
      actor,
      "b19.revokeRoleLease",
      idempotencyKey,
      { graphId, leaseId, reason },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const nowIso = this.clock().toISOString();
        const lEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B19_ROLE_LEASES_COLLECTION,
          leaseId,
        );
        if (lEnv === undefined || lEnv.data.graphId !== graphId) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Role lease '${leaseId}' not found in graph`);
        }
        const stored = lEnv.data as unknown as B19RoleLeaseRecord;
        const leases = await this.loadGraphLeases(sys, graphId);
        const isSelfRelinquish = stored.actorId === actor.actorId;
        const adminPerm = evaluateB19RoleActionPermission({
          leases,
          actorId: actor.actorId,
          action: "graph:manage_structure",
          nowIso,
        });
        if (!isSelfRelinquish && !adminPerm.allowed) {
          throw new DomainError("AUTH_FORBIDDEN", "Only the lease holder or an active household_admin may revoke a role lease");
        }
        if (!isSelfRelinquish && (stored.role === "guardian" || stored.role === "co_guardian")) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "household_admin cannot unilaterally strip another verified guardian/co_guardian lease; use guardianship_change freeze & minimized-evidence adjudication",
          );
        }

        const updated: B19RoleLeaseRecord = Object.freeze({
          ...stored,
          status: "revoked",
          revokedAt: nowIso,
          revokedReason: reason,
        });
        await this.runtime.updateRecord(sys, {
          collection: B19_ROLE_LEASES_COLLECTION,
          id: leaseId,
          expectedVersion: lEnv.version,
          data: updated as unknown as JsonObject,
          idempotencyKey: `b19-lease-rev:${leaseId}:v${lEnv.version}`,
        });

        // P2-F03: When revoking a household_admin lease, if that actor has no remaining active household_admin lease,
        // cascade-revoke any still-pending role invitations issued by that revoked admin!
        if (stored.role === "household_admin") {
          const nowMs = Date.parse(nowIso);
          const hasOtherActiveAdminLease = leases.some(
            (l) =>
              l.leaseId !== stored.leaseId &&
              l.actorId === stored.actorId &&
              l.role === "household_admin" &&
              l.status === "active" &&
              l.revokedAt === null &&
              Date.parse(l.expiresAt) > nowMs,
          );
          if (!hasOtherActiveAdminLease) {
            const pendingAdminRoleInvs = await this.scanAllInCollection<StoredB19InvitationRecord>(
              sys,
              B19_INVITATIONS_COLLECTION,
              (d) =>
                d.graphId === graphId &&
                d.invitedByActorId === stored.actorId &&
                d.proposedRole !== "adult_participant" &&
                d.status === "pending",
            );
            for (const pInvEnv of pendingAdminRoleInvs) {
              const pInv = pInvEnv.data as unknown as StoredB19InvitationRecord;
              await this.runtime.updateRecord(sys, {
                collection: B19_INVITATIONS_COLLECTION,
                id: pInv.invitationId,
                expectedVersion: pInvEnv.version,
                data: {
                  ...pInv,
                  status: "revoked",
                  revokedReason: `INVITING_ADMIN_LEASE_REVOKED:${leaseId}`,
                  updatedAt: nowIso,
                } as unknown as JsonObject,
                idempotencyKey: `b19-inv-adminrev:${leaseId}:${pInv.invitationId}:v${pInvEnv.version}`,
              });
            }
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "family.b19.role_lease_revoked",
          resourceType: B19_ROLE_LEASES_COLLECTION,
          resourceId: leaseId,
          details: { actorId: actor.actorId, graphId, role: stored.role, reason },
        });
        return updated;
      },
    );
  }

  // =========================================================================
  // 5. Family Projects, Per-Person Stage Consent & 5-Stage Matrix (B19-R02, B19-R03)
  // =========================================================================

  /**
   * F-02: Verifies that every `sourceAssetId`, `linkedWorkId`, and `linkedExportId` attached
   * to a B19 project actually exists and belongs to an active adult member of the graph
   * (or the graph's `linkedHouseholdId`), preventing cross-account B10 share sabotage.
   */
  private async validateProjectBoundReferences(
    sys: ActorContext,
    graph: B19FamilyGraphRecord,
    projectParticipantIds: readonly string[],
    sourceAssetIds: readonly string[],
    linkedWorkIds: readonly string[],
    linkedExportIds: readonly string[],
  ): Promise<void> {
    const allowedActorIds = new Set<string>([graph.createdByActorId]);
    for (const p of graph.participants) {
      if (p.status === "active" && p.actorId !== null) {
        allowedActorIds.add(p.actorId);
      }
    }
    const projParticipantsSet = new Set<string>(projectParticipantIds);
    const linkedHouseholdScope =
      graph.linkedHouseholdId !== null ? `household:${graph.linkedHouseholdId}` : null;

    const assertParticipantsCovered = (rawPids: unknown, refLabel: string): void => {
      if (!Array.isArray(rawPids)) return;
      for (const pid of rawPids) {
        if (typeof pid === "string" && !projParticipantsSet.has(pid)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `${refLabel} depicts participant '${pid}' who is missing from project.participantIds`,
          );
        }
      }
    };

    for (const assetId of sourceAssetIds) {
      const intakeEnv = await tryGetRecord<JsonObject>(this.runtime, sys, MEDIA_INTAKE_COLLECTION, assetId);
      const b11Env =
        intakeEnv === undefined
          ? await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId)
          : undefined;
      const env = intakeEnv ?? b11Env;
      if (env === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Referenced sourceAssetId '${assetId}' does not exist in media intake or B11 library`,
        );
      }
      const ownerId =
        typeof env.data.ownerActorId === "string"
          ? env.data.ownerActorId
          : env.ownerActorId;
      const inLinkedHousehold =
        linkedHouseholdScope !== null && env.data.libraryScopeId === linkedHouseholdScope;
      if (!inLinkedHousehold && (ownerId === null || !allowedActorIds.has(ownerId))) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Caller and family graph members do not own sourceAssetId '${assetId}'`,
        );
      }
      assertParticipantsCovered(env.data.participantIds ?? env.participantIds, `sourceAssetId '${assetId}'`);
    }

    for (const workId of linkedWorkIds) {
      const certEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B17_CERTIFICATES_COLLECTION, workId);
      if (certEnv === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Referenced linkedWorkId '${workId}' does not have a verified B17 certificate`,
        );
      }
      const ownerId =
        typeof certEnv.data.ownerActorId === "string"
          ? certEnv.data.ownerActorId
          : certEnv.ownerActorId;
      if (ownerId === null || !allowedActorIds.has(ownerId)) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Family graph members do not own linkedWorkId '${workId}'`,
        );
      }
      assertParticipantsCovered(certEnv.data.participantIds ?? certEnv.participantIds, `linkedWorkId '${workId}'`);
    }

    for (const exportId of linkedExportIds) {
      const expEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B10_EXPORTS_COLLECTION, exportId);
      if (expEnv === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Referenced linkedExportId '${exportId}' does not exist in B10 exports`,
        );
      }
      const ownerId =
        typeof expEnv.data.ownerActorId === "string"
          ? expEnv.data.ownerActorId
          : expEnv.ownerActorId;
      if (ownerId === null || !allowedActorIds.has(ownerId)) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Family graph members do not own linkedExportId '${exportId}'`,
        );
      }
      assertParticipantsCovered(expEnv.data.participantIds ?? expEnv.participantIds, `linkedExportId '${exportId}'`);
    }
  }

  async createFamilyProject(
    actor: ActorContext,
    graphIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B19FamilyProjectRecord; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const obj = asPlainObject(rawBody, "createFamilyProjectBody");
    assertB19ClosedObjectKeys(
      obj,
      ["projectId", "title", "participantIds", "sourceAssetIds", "linkedWorkIds", "linkedExportIds"],
      "createFamilyProjectBody",
    );
    const projectId =
      obj.projectId === undefined
        ? `b19proj_${randomUUID().replace(/-/g, "")}`
        : requireB19Identifier(obj.projectId, "projectId");
    const title = requireB19SafeText(obj.title, "title", 120);
    if (!Array.isArray(obj.participantIds) || obj.participantIds.length === 0) {
      throw new DomainError("VALIDATION_FAILED", "participantIds must contain at least 1 participant");
    }
    const participantIds = [
      ...new Set(obj.participantIds.map((id, i) => requireB19Identifier(id, `participantIds[${i}]`))),
    ];
    const sourceAssetIds = Array.isArray(obj.sourceAssetIds)
      ? [...new Set(obj.sourceAssetIds.map((id, i) => requireB19Identifier(id, `sourceAssetIds[${i}]`)))]
      : [];
    const linkedWorkIds = Array.isArray(obj.linkedWorkIds)
      ? [...new Set(obj.linkedWorkIds.map((id, i) => requireB19Identifier(id, `linkedWorkIds[${i}]`)))]
      : [];
    const linkedExportIds = Array.isArray(obj.linkedExportIds)
      ? [...new Set(obj.linkedExportIds.map((id, i) => requireB19Identifier(id, `linkedExportIds[${i}]`)))]
      : [];

    return this.runIdempotentAction(
      actor,
      "b19.createFamilyProject",
      idempotencyKey,
      { graphId, projectId: obj.projectId ?? null, title, participantIds, sourceAssetIds, linkedWorkIds, linkedExportIds },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const nowIso = this.clock().toISOString();
        const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
        if (gEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
        }
        const graph = gEnv.data as unknown as B19FamilyGraphRecord;
        const leases = await this.loadGraphLeases(sys, graphId);
        const createPerm = evaluateB19RoleActionPermission({
          leases,
          actorId: actor.actorId,
          action: "project:create",
          nowIso,
        });
        const isActiveAdultParticipant = graph.participants.some(
          (p) => p.actorId === actor.actorId && p.ageStatus === "adult" && p.status === "active",
        );
        if (!createPerm.allowed && !isActiveAdultParticipant) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Creating a family project requires an active adult participant or household_admin lease",
          );
        }

        for (const pid of participantIds) {
          const p = graph.participants.find((n) => n.participantId === pid);
          if (!p) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Participant '${pid}' is not registered in family graph`);
          }
          if (p.status === "exited") {
            throw new DomainError("PROCESSING_RESTRICTED", `Cannot include exited participant '${pid}' in new project`);
          }
        }

        await this.validateProjectBoundReferences(
          sys,
          graph,
          participantIds,
          sourceAssetIds,
          linkedWorkIds,
          linkedExportIds,
        );

        const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B19_PROJECTS_COLLECTION, projectId);
        if (existing !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Project '${projectId}' already exists`);
        }

        const activeFreezes = await this.loadActiveFreezes(sys, graphId);
        const projectFrozen = activeFreezes.some(
          (f) =>
            f.affectedProjectIds.length === 0 ||
            f.affectedParticipantIds.some((pid) => participantIds.includes(pid)),
        );

        const record: B19FamilyProjectRecord = Object.freeze({
          projectId,
          graphId,
          tenantId: actor.tenantId,
          title,
          createdByActorId: actor.actorId,
          participantIds: Object.freeze(participantIds),
          sourceAssetIds: Object.freeze(sourceAssetIds),
          linkedWorkIds: Object.freeze(linkedWorkIds),
          linkedExportIds: Object.freeze(linkedExportIds),
          illustrativeLabelRequired: true,
          status: projectFrozen ? "high_risk_frozen" : "active",
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B19_PROJECTS_COLLECTION,
          id: projectId,
          processingPurpose: "family_graph",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b19-proj-create:${projectId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "family.b19.project_created",
          resourceType: B19_PROJECTS_COLLECTION,
          resourceId: projectId,
          details: { actorId: actor.actorId, graphId, participantIds },
        });

        return record;
      },
    );
  }

  async recordParticipantStageConsent(
    actor: ActorContext,
    projectIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
    internalOptions?: { readonly isRollbackOrCancelOperation?: boolean },
  ): Promise<{
    readonly value: {
      readonly consentDecision: B19ParticipantProjectConsentRecord;
      readonly revokedB10ShareIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB19Actor(actor);
    const projectId = requireB19Identifier(projectIdRaw, "projectId");
    const obj = asPlainObject(rawBody, "recordParticipantStageConsentBody");
    assertB19ClosedObjectKeys(
      obj,
      ["participantId", "decision", "allowedStages", "upstreamB04ConsentId", "expiresAt"],
      "recordParticipantStageConsentBody",
    );
    const participantId = requireB19Identifier(obj.participantId, "participantId");
    const isRollbackOrCancelOperation = internalOptions?.isRollbackOrCancelOperation === true;

    return this.runIdempotentAction(
      actor,
      "b19.recordParticipantStageConsent",
      idempotencyKey,
      {
        projectId,
        participantId,
        decision: obj.decision,
        allowedStages: obj.allowedStages ?? null,
        upstreamB04ConsentId: obj.upstreamB04ConsentId ?? null,
        expiresAt: obj.expiresAt ?? null,
        isRollbackOrCancelOperation,
      },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();

        const pEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_PROJECTS_COLLECTION, projectId);
        if (pEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Project '${projectId}' not found`);
        }
        const project = pEnv.data as unknown as B19FamilyProjectRecord;
        if (!project.participantIds.includes(participantId)) {
          throw new DomainError("VALIDATION_FAILED", `Participant '${participantId}' is not depicted in project '${projectId}'`);
        }

        const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, project.graphId);
        if (gEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${project.graphId}' not found`);
        }
        const graph = gEnv.data as unknown as B19FamilyGraphRecord;
        const participant = graph.participants.find((n) => n.participantId === participantId);
        if (!participant) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Participant '${participantId}' not found in graph`);
        }
        if (participant.status === "exited") {
          throw new DomainError("PROCESSING_RESTRICTED", "Exited participant cannot grant new project stage consents");
        }

        const leases = await this.loadGraphLeases(sys, graph.graphId);
        let grantorRole: "self_adult" | "guardian" | "co_guardian";
        if (participant.ageStatus === "adult") {
          if (participant.status !== "active" || participant.actorId !== actor.actorId) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Adult identifiable participant consent can only be decided directly by that active adult participant (no household_admin or uploader proxy)",
            );
          }
          grantorRole = "self_adult";
        } else {
          if (!actor.guardianVerified) {
            throw new DomainError("GUARDIAN_VERIFICATION_REQUIRED", "Minor consent decision requires guardianVerified actor");
          }
          const activeGuardianLease = leases.find(
            (l) =>
              l.actorId === actor.actorId &&
              (l.role === "guardian" || l.role === "co_guardian") &&
              l.targetParticipantIds.includes(participantId) &&
              l.status === "active" &&
              l.revokedAt === null &&
              Date.parse(l.expiresAt) > now.getTime(),
          );
          if (!activeGuardianLease) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `Actor '${actor.actorId}' does not hold an active guardian or co_guardian lease over minor '${participantId}'`,
            );
          }
          const liveB04 = await this.resolveLiveB04GuardianAuthority(sys, actor.actorId, participantId, now.getTime());
          if (!liveB04.active) {
            throw new DomainError(
              "GUARDIAN_VERIFICATION_REQUIRED",
              "Underlying B04 guardian authority is inactive, expired, restricted, or withdrawn",
            );
          }
          grantorRole = activeGuardianLease.role === "co_guardian" ? "co_guardian" : "guardian";
        }

        if (obj.upstreamB04ConsentId !== undefined && obj.upstreamB04ConsentId !== null) {
          const cid = requireB19Identifier(obj.upstreamB04ConsentId, "upstreamB04ConsentId");
          const b04Consents = await this.runtime.listConsents(sys, participantId);
          const matched = b04Consents.find((c) => c.id === cid && c.status === "active");
          if (!matched || !matched.scope.actions[0]) {
            throw new DomainError(
              "CONSENT_REQUIRED",
              `Referenced upstreamB04ConsentId '${cid}' is not active for participant '${participantId}'`,
            );
          }
          await this.runtime.requireConsent(
            { ...sys, purpose: matched.purpose },
            {
              participantIds: [participantId],
              purpose: matched.purpose,
              scope: { resource: matched.scope.resource, action: matched.scope.actions[0] },
              at: nowIso,
            },
          );
        }

        const decisionKey = `${projectId}:${participantId}:${actor.actorId}`;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const prevEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B19_CONSENT_DECISIONS_COLLECTION,
            decisionKey,
          );
          const prevRecord =
            prevEnv !== undefined ? (prevEnv.data as unknown as B19ParticipantProjectConsentRecord) : null;

          const normalized = normalizeB19ParticipantConsentDecision({
            decisionId: `b19dec_${b19Sha256(decisionKey).slice(0, 24)}`,
            projectId,
            graphId: graph.graphId,
            participant,
            grantorActorId: actor.actorId,
            grantorRole,
            decision: obj.decision,
            ...(Array.isArray(obj.allowedStages) ? { allowedStages: obj.allowedStages } : {}),
            upstreamB04ConsentId:
              obj.upstreamB04ConsentId === undefined || obj.upstreamB04ConsentId === null
                ? null
                : String(obj.upstreamB04ConsentId),
            expiresAt:
              obj.expiresAt === undefined || obj.expiresAt === null ? null : String(obj.expiresAt),
            previousRecord: prevRecord,
            isRollbackOrCancelOperation,
            nowIso,
          });

          try {
            if (prevEnv === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B19_CONSENT_DECISIONS_COLLECTION,
                id: decisionKey,
                processingPurpose: "family_graph",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: normalized as unknown as JsonObject,
                idempotencyKey: `b19-dec-create:${decisionKey}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B19_CONSENT_DECISIONS_COLLECTION,
                id: decisionKey,
                expectedVersion: prevEnv.version,
                data: normalized as unknown as JsonObject,
                idempotencyKey: `b19-dec-upd:${decisionKey}:v${prevEnv.version}`,
              });
            }
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }

          let revokedB10ShareIds: readonly string[] = [];
          const shouldRevokeShares =
            normalized.decision === "withdraw" ||
            normalized.decision === "reject" ||
            !normalized.allowedStages.includes("public_sharing");
          if (shouldRevokeShares) {
            revokedB10ShareIds = await this.revokeB10SharesForProjects(
              sys,
              graph,
              [project],
              now.getTime(),
              nowIso,
              `dec-${normalized.decision}:${participantId}`,
            );
          }

          await this.runtime.appendAudit(sys, {
            action: `family.b19.participant_consent_${normalized.decision}`,
            resourceType: B19_PROJECTS_COLLECTION,
            resourceId: projectId,
            details: {
              actorId: actor.actorId,
              participantId,
              grantorRole,
              allowedStages: [...normalized.allowedStages],
              revokedB10ShareCount: revokedB10ShareIds.length,
            },
          });

          return Object.freeze({
            consentDecision: normalized,
            revokedB10ShareIds,
          });
        }

        throw new DomainError("VERSION_CONFLICT", "CAS contention recording participant consent; retry", {
          retryable: true,
        });
      },
    );
  }

  async evaluateProjectStageMatrix(
    actor: ActorContext,
    projectIdRaw: unknown,
    stageRaw: unknown,
  ): Promise<B19StageAuthorizationMatrixResult> {
    assertAuthenticatedB19Actor(actor);
    const projectId = requireB19Identifier(projectIdRaw, "projectId");
    const stage = parseB19ProjectStage(stageRaw);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const now = this.clock();
    const nowIso = now.toISOString();

    const pEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_PROJECTS_COLLECTION, projectId);
    if (pEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Project '${projectId}' not found`);
    }
    const project = pEnv.data as unknown as B19FamilyProjectRecord;

    const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, project.graphId);
    if (gEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${project.graphId}' not found`);
    }
    const graph = gEnv.data as unknown as B19FamilyGraphRecord;
    const access = await this.assertGraphReadAccess(sys, actor, graph, nowIso, projectId);

    const activeFreezes = await this.loadActiveFreezes(sys, graph.graphId);
    const invEnvs = await this.scanAllInCollection<StoredB19InvitationRecord>(
      sys,
      B19_INVITATIONS_COLLECTION,
      (d) => d.graphId === graph.graphId,
    );
    const decEnvs = await this.scanAllInCollection<B19ParticipantProjectConsentRecord>(
      sys,
      B19_CONSENT_DECISIONS_COLLECTION,
      (d) => d.projectId === projectId,
    );
    const decisions = decEnvs.map((e) => e.data as unknown as B19ParticipantProjectConsentRecord);

    const participantInputs: B19StageParticipantEvaluationInput[] = [];
    for (const pid of project.participantIds) {
      const pNode = graph.participants.find((n) => n.participantId === pid);
      if (!pNode) {
        throw new DomainError("RESOURCE_NOT_FOUND", `Project participant '${pid}' missing from graph`);
      }

      const pInvs = invEnvs
        .map((e) => e.data as unknown as StoredB19InvitationRecord)
        .filter((inv) => inv.targetParticipantId === pid && inv.proposedRole === "adult_participant");
      let invEffectiveStatus: "not_required" | "pending" | "claimed" | "revoked" | "expired_no_response" =
        "not_required";
      if (pNode.status === "invited_unregistered") {
        if (pInvs.length === 0) {
          invEffectiveStatus = "pending";
        } else {
          const latestInv = pInvs[pInvs.length - 1]!;
          invEffectiveStatus = evaluateB19InvitationResponseStatus({
            currentStatus: latestInv.status,
            expiresAt: latestInv.expiresAt,
            nowIso,
          }).effectiveStatus;
        }
      }

      if (pNode.ageStatus === "adult") {
        const selfDec =
          pNode.actorId !== null
            ? (decisions.find(
                (d) => d.participantId === pid && d.grantorRole === "self_adult" && d.grantorActorId === pNode.actorId,
              ) ?? null)
            : null;
        const upstreamB04Active =
          pNode.status === "active" && pNode.actorId !== null
            ? await this.checkLiveB04ParticipantConsentActive(
                sys,
                pNode,
                stage,
                selfDec?.upstreamB04ConsentId ?? null,
                project.sourceAssetIds,
                project.linkedWorkIds,
                now.getTime(),
              )
            : false;
        participantInputs.push({
          participant: pNode,
          invitationEffectiveStatus: invEffectiveStatus,
          adultSelfDecision: selfDec,
          activeGuardianLeases: [],
          guardianDecisionsByActorId: {},
          upstreamB04ConsentActive: upstreamB04Active,
          upstreamB04GuardianAuthoritiesActiveByActorId: {},
        });
      } else {
        const guardianLeases = access.leases.filter(
          (l) => (l.role === "guardian" || l.role === "co_guardian") && l.targetParticipantIds.includes(pid),
        );
        const guardianDecs: Record<string, B19ParticipantProjectConsentRecord | undefined> = {};
        const upstreamGuardianAuth: Record<string, boolean | undefined> = {};
        for (const gl of guardianLeases) {
          guardianDecs[gl.actorId] = decisions.find(
            (d) =>
              d.participantId === pid &&
              (d.grantorRole === "guardian" || d.grantorRole === "co_guardian") &&
              d.grantorActorId === gl.actorId,
          );
          const liveAuth = await this.resolveLiveB04GuardianAuthority(sys, gl.actorId, pid, now.getTime());
          upstreamGuardianAuth[gl.actorId] = liveAuth.active;
        }
        const upstreamB04Active = await this.checkLiveB04ParticipantConsentActive(
          sys,
          pNode,
          stage,
          null,
          project.sourceAssetIds,
          project.linkedWorkIds,
          now.getTime(),
        );
        participantInputs.push({
          participant: pNode,
          invitationEffectiveStatus: "not_required",
          adultSelfDecision: null,
          activeGuardianLeases: guardianLeases,
          guardianDecisionsByActorId: guardianDecs,
          upstreamB04ConsentActive: upstreamB04Active,
          upstreamB04GuardianAuthoritiesActiveByActorId: upstreamGuardianAuth,
        });
      }
    }

    const depictedSet = new Set(project.participantIds);
    const projectRelationshipEdges = graph.edges
      .filter((e) => depictedSet.has(e.fromParticipantId) || depictedSet.has(e.toParticipantId))
      .map((e) => ({
        edgeId: e.edgeId,
        fromParticipantId: e.fromParticipantId,
        toParticipantId: e.toParticipantId,
        status: e.status,
      }));

    return evaluateB19StageAuthorizationMatrix({
      projectId,
      graphId: graph.graphId,
      stage,
      requestingActorId: actor.actorId,
      requestingActorRoleLeases: access.leases,
      participants: participantInputs,
      activeFreezes,
      projectRelationshipEdges,
      nowIso,
    });
  }

  /**
   * F-02 & F-07: Lists related works for `participantId` strictly scoped to projects in `graphId`,
   * caller-owned or `linkedHouseholdId` B11 assets, and caller-owned or graph-project-bound B17 certificates.
   */
  async listParticipantRelatedWorks(
    actor: ActorContext,
    graphIdRaw: unknown,
    participantIdRaw: unknown,
  ): Promise<readonly B19RelatedWorkSummary[]> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const participantId = requireB19Identifier(participantIdRaw, "participantId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();

    const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
    if (gEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
    }
    const graph = gEnv.data as unknown as B19FamilyGraphRecord;
    const targetNode = graph.participants.find((n) => n.participantId === participantId);
    if (!targetNode) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Participant '${participantId}' not found in graph`);
    }

    const leases = await this.loadGraphLeases(sys, graphId);
    const liveCallerLeases = await this.filterLiveAuthorizedCallerLeases(
      sys,
      actor,
      leases,
      Date.parse(nowIso),
    );
    const isSelfAdult = targetNode.ageStatus === "adult" && targetNode.actorId === actor.actorId;
    const isMinorGuardian =
      targetNode.ageStatus === "minor" &&
      evaluateB19RoleActionPermission({
        leases: liveCallerLeases,
        actorId: actor.actorId,
        action: "project:view_minor_related",
        targetParticipantId: participantId,
        nowIso,
      }).allowed;

    if (!isSelfAdult && !isMinorGuardian) {
      if (hasAnyRole(actor, PRIVILEGED_OPERATOR_ROLES)) {
        assertFreshHumanStepUp(actor, this.clock(), "Cross-participant B19 related-works inspection");
      } else {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Only the participant themselves (for adults) or an active verified guardian (for minors) may inspect participant related works",
        );
      }
    }

    const activeFreezes = await this.loadActiveFreezes(sys, graphId);
    const allGraphProjEnvs = await this.scanAllInCollection<B19FamilyProjectRecord>(
      sys,
      B19_PROJECTS_COLLECTION,
      (d) => d.graphId === graphId,
    );
    const graphProjectIds = new Set<string>();
    const graphVerifiedWorkIds = new Set<string>();
    const participantProjects: B19FamilyProjectRecord[] = [];
    for (const pe of allGraphProjEnvs) {
      const pr = pe.data as unknown as B19FamilyProjectRecord;
      graphProjectIds.add(pr.projectId);
      for (const wid of pr.linkedWorkIds) graphVerifiedWorkIds.add(wid);
      if (pr.participantIds.includes(participantId)) {
        participantProjects.push(pr);
      }
    }

    const decEnvs = await this.scanAllInCollection<B19ParticipantProjectConsentRecord>(
      sys,
      B19_CONSENT_DECISIONS_COLLECTION,
      (d) => d.graphId === graphId && d.participantId === participantId,
    );
    const decByProj = new Map<string, B19ParticipantProjectConsentRecord>();
    for (const dEnv of decEnvs) {
      const d = dEnv.data as unknown as B19ParticipantProjectConsentRecord;
      if (d.grantorActorId === actor.actorId || targetNode.actorId === d.grantorActorId) {
        decByProj.set(d.projectId, d);
      }
    }

    const items: {
      workRefId: string;
      sourceKind: "b19_project" | "b11_library_asset" | "b17_certificate";
      projectId: string | null;
      title: string;
      depictedParticipantIds: readonly string[];
      viewerDecision: B19ParticipantProjectConsentRecord | null;
      frozen: boolean;
    }[] = [];

    for (const proj of participantProjects) {
      const isFrozen =
        targetNode.status === "exited" ||
        proj.status === "high_risk_frozen" ||
        activeFreezes.some(
          (f) =>
            f.affectedProjectIds.length === 0 ||
            f.affectedProjectIds.includes(proj.projectId) ||
            f.affectedParticipantIds.includes(participantId),
        );
      items.push({
        workRefId: proj.projectId,
        sourceKind: "b19_project",
        projectId: proj.projectId,
        title: proj.title,
        depictedParticipantIds: proj.participantIds,
        viewerDecision: decByProj.get(proj.projectId) ?? null,
        frozen: isFrozen,
      });
    }

    const linkedHouseholdScope =
      graph.linkedHouseholdId !== null ? `household:${graph.linkedHouseholdId}` : null;
    const ownerActorForFilter = targetNode.ageStatus === "adult" ? targetNode.actorId : actor.actorId;

    const b11Assets = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B11_ASSETS_COLLECTION,
      (d) =>
        d.lifecycleState !== "deleted" &&
        Array.isArray(d.participantIds) &&
        d.participantIds.includes(participantId),
    );
    for (const aEnv of b11Assets) {
      const a = aEnv.data as Record<string, unknown>;
      const projId = typeof a.projectId === "string" ? a.projectId : null;
      const aOwner = typeof a.ownerActorId === "string" ? a.ownerActorId : aEnv.ownerActorId;
      const authorizedByScope =
        (ownerActorForFilter !== null && aOwner === ownerActorForFilter) ||
        (linkedHouseholdScope !== null && a.libraryScopeId === linkedHouseholdScope) ||
        (projId !== null && graphProjectIds.has(projId));
      if (!authorizedByScope) continue;

      items.push({
        workRefId: String(a.assetId ?? aEnv.id),
        sourceKind: "b11_library_asset",
        projectId: projId,
        title: String(a.title ?? "Library Asset"),
        depictedParticipantIds: (a.participantIds as string[]) ?? [participantId],
        viewerDecision: projId !== null ? (decByProj.get(projId) ?? null) : null,
        frozen: targetNode.status === "exited" || a.lifecycleState === "deletion_conflict_frozen",
      });
    }

    const b17Certs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B17_CERTIFICATES_COLLECTION,
      (d) => Array.isArray(d.participantIds) && d.participantIds.includes(participantId),
    );
    for (const cEnv of b17Certs) {
      const c = cEnv.data as Record<string, unknown>;
      const workId = String(c.workId ?? cEnv.id);
      const cOwner = typeof c.ownerActorId === "string" ? c.ownerActorId : cEnv.ownerActorId;
      const authorizedByScope =
        (ownerActorForFilter !== null && cOwner === ownerActorForFilter) ||
        graphVerifiedWorkIds.has(workId);
      if (!authorizedByScope) continue;

      items.push({
        workRefId: workId,
        sourceKind: "b17_certificate",
        projectId: null,
        title: `Certified Work ${workId}`,
        depictedParticipantIds: (c.participantIds as string[]) ?? [participantId],
        viewerDecision: null,
        frozen: targetNode.status === "exited" || c.lifecycleStatus !== "certified_active",
      });
    }

    return projectB19ParticipantRelatedWorks({
      viewerParticipantId: participantId,
      items,
    });
  }

  // =========================================================================
  // 6. Dispute, Divorce, Guardianship Change & Member Exit Freeze (B19-R05)
  // =========================================================================

  private async createFreezeHoldInternal(
    sys: ActorContext,
    params: {
      readonly tenantId: string;
      readonly graph: B19FamilyGraphRecord;
      readonly triggeredByActorId: string;
      readonly trigger: B19FreezeTrigger;
      readonly affectedParticipantIds: readonly string[];
      readonly minimizedEvidence: B19MinimizedEvidenceSubmission;
      readonly proposedRevokedGuardianActorId: string | null;
      readonly nowMs: number;
      readonly nowIso: string;
    },
  ): Promise<B19FreezeRecord> {
    const freezeId = `b19frz_${randomUUID().replace(/-/g, "")}`;
    const involvesMinor = params.affectedParticipantIds.some((pid) => {
      const p = params.graph.participants.find((n) => n.participantId === pid);
      return p?.ageStatus === "minor";
    });
    const plan = evaluateB19FreezeRules({
      trigger: params.trigger,
      involvesMinorOrForgedKinship: involvesMinor || params.trigger === "relationship_dispute",
    });

    const projEnvs = await this.scanAllInCollection<B19FamilyProjectRecord>(
      sys,
      B19_PROJECTS_COLLECTION,
      (d) =>
        d.graphId === params.graph.graphId &&
        (params.affectedParticipantIds.length === 0 ||
          d.participantIds.some((pid) => params.affectedParticipantIds.includes(pid))),
    );
    const affectedProjects = projEnvs.map((e) => e.data as unknown as B19FamilyProjectRecord);
    const affectedProjectIds = affectedProjects.map((p) => p.projectId);

    for (const pEnv of projEnvs) {
      const proj = pEnv.data as unknown as B19FamilyProjectRecord;
      if (proj.status !== "high_risk_frozen") {
        await this.runtime.updateRecord(sys, {
          collection: B19_PROJECTS_COLLECTION,
          id: proj.projectId,
          expectedVersion: pEnv.version,
          data: {
            ...proj,
            status: "high_risk_frozen",
            updatedAt: params.nowIso,
          } as unknown as JsonObject,
          idempotencyKey: `b19-proj-frz:${freezeId}:${proj.projectId}:v${pEnv.version}`,
        });
      }
    }

    // F-04: NEVER revoke guardian/co_guardian leases before step-up adjudication!
    // Only on voluntary member_exit do we revoke the exiting member's own leases AND auto-withdraw their active consent decisions (F-07).
    if (params.trigger === "member_exit") {
      const exitingPids = new Set(params.affectedParticipantIds);
      const exitingActorIds = new Set<string>();
      for (const p of params.graph.participants) {
        if (exitingPids.has(p.participantId) && p.actorId !== null) {
          exitingActorIds.add(p.actorId);
        }
      }

      const leaseEnvs = await this.scanAllInCollection<B19RoleLeaseRecord>(
        sys,
        B19_ROLE_LEASES_COLLECTION,
        (d) =>
          d.graphId === params.graph.graphId &&
          exitingActorIds.has(d.actorId) &&
          d.status === "active",
      );
      for (const lEnv of leaseEnvs) {
        const stored = lEnv.data as unknown as B19RoleLeaseRecord;
        await this.runtime.updateRecord(sys, {
          collection: B19_ROLE_LEASES_COLLECTION,
          id: stored.leaseId,
          expectedVersion: lEnv.version,
          data: {
            ...stored,
            status: "revoked",
            revokedAt: params.nowIso,
            revokedReason: "MEMBER_EXIT",
          } as unknown as JsonObject,
          idempotencyKey: `b19-lease-exitrev:${freezeId}:${stored.leaseId}:v${lEnv.version}`,
        });
      }

      // F-07: Transition all non-withdrawn consent decisions of the exiting participant to withdraw
      const decEnvs = await this.scanAllInCollection<B19ParticipantProjectConsentRecord>(
        sys,
        B19_CONSENT_DECISIONS_COLLECTION,
        (d) =>
          d.graphId === params.graph.graphId &&
          exitingPids.has(d.participantId) &&
          d.decision !== "withdraw",
      );
      for (const dEnv of decEnvs) {
        const prev = dEnv.data as unknown as B19ParticipantProjectConsentRecord;
        const withdrawn: B19ParticipantProjectConsentRecord = Object.freeze({
          ...prev,
          decision: "withdraw",
          allowedStages: Object.freeze([]),
          decidedAt: params.nowIso,
          withdrawnAt: params.nowIso,
          version: prev.version + 1,
        });
        await this.runtime.updateRecord(sys, {
          collection: B19_CONSENT_DECISIONS_COLLECTION,
          id: dEnv.id,
          expectedVersion: dEnv.version,
          data: withdrawn as unknown as JsonObject,
          idempotencyKey: `b19-dec-exitwd:${freezeId}:${dEnv.id}:v${dEnv.version}`,
        });
      }
    }

    const revokedB10ShareIds = await this.revokeB10SharesForProjects(
      sys,
      params.graph,
      affectedProjects,
      params.nowMs,
      params.nowIso,
      `frz:${freezeId}`,
    );

    const freezeRecord: B19FreezeRecord = Object.freeze({
      freezeId,
      graphId: params.graph.graphId,
      tenantId: params.tenantId,
      trigger: params.trigger,
      status: "active_frozen",
      triggeredByActorId: params.triggeredByActorId,
      proposedRevokedGuardianActorId: params.proposedRevokedGuardianActorId,
      affectedParticipantIds: Object.freeze([...params.affectedParticipantIds]),
      affectedProjectIds: Object.freeze(affectedProjectIds),
      frozenStages: plan.frozenStages,
      blocksRoleEscalation: true,
      minimizedEvidence: params.minimizedEvidence,
      revokedB10ShareIds: Object.freeze(revokedB10ShareIds),
      revokedGuardianLeaseIds: Object.freeze([]),
      resolution: null,
      createdAt: params.nowIso,
      updatedAt: params.nowIso,
    });

    await this.runtime.createRecord(sys, {
      collection: B19_FREEZES_COLLECTION,
      id: freezeId,
      processingPurpose: "family_graph",
      ownerActorId: params.triggeredByActorId,
      participantIds: [],
      data: freezeRecord as unknown as JsonObject,
      idempotencyKey: `b19-frz-create:${freezeId}`,
    });

    return freezeRecord;
  }

  async triggerDisputeOrLifecycleFreeze(
    actor: ActorContext,
    graphIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B19FreezeRecord; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const obj = asPlainObject(rawBody, "triggerB19FreezeBody");
    assertB19ClosedObjectKeys(
      obj,
      ["trigger", "affectedParticipantIds", "revokedGuardianActorId", "minimizedEvidence"],
      "triggerB19FreezeBody",
    );
    const trigger = parseB19FreezeTrigger(obj.trigger);
    if (!Array.isArray(obj.affectedParticipantIds) || obj.affectedParticipantIds.length === 0) {
      throw new DomainError("VALIDATION_FAILED", "affectedParticipantIds must contain at least 1 participantId");
    }
    const affectedParticipantIds = [
      ...new Set(obj.affectedParticipantIds.map((id, i) => requireB19Identifier(id, `affectedParticipantIds[${i}]`))),
    ];
    const proposedRevokedGuardianActorId =
      obj.revokedGuardianActorId === undefined || obj.revokedGuardianActorId === null
        ? null
        : requireB19Identifier(obj.revokedGuardianActorId, "revokedGuardianActorId");
    const minimizedEvidence = validateB19MinimizedEvidencePackage(obj.minimizedEvidence);

    return this.runIdempotentAction(
      actor,
      "b19.triggerDisputeOrLifecycleFreeze",
      idempotencyKey,
      { graphId, trigger, affectedParticipantIds, proposedRevokedGuardianActorId, minimizedEvidence },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
          if (gEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
          }
          const graph = gEnv.data as unknown as B19FamilyGraphRecord;
          const leases = await this.loadGraphLeases(sys, graphId);

          const callerParticipant = graph.participants.find(
            (p) => p.actorId === actor.actorId && p.status === "active",
          );
          const liveCallerLeases = await this.filterLiveAuthorizedCallerLeases(
            sys,
            actor,
            leases,
            now.getTime(),
          );
          const activeAdminOrGuardianLeases = liveCallerLeases.filter(
            (l) =>
              l.role === "household_admin" ||
              l.role === "guardian" ||
              l.role === "co_guardian",
          );
          const isPrivilegedOp = hasAnyRole(actor, ADJUDICATOR_ROLES);
          const isOperatorInvocation =
            isPrivilegedOp && !callerParticipant && activeAdminOrGuardianLeases.length === 0;
          if (isOperatorInvocation) {
            assertFreshHumanStepUp(actor, now, "Operator-triggered B19 family graph freeze");
          } else if (!callerParticipant && activeAdminOrGuardianLeases.length === 0 && !isServiceAccount(actor)) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Only an active graph participant, guardian/admin lease holder, or step-up privacy/support operator may trigger a B19 freeze",
            );
          }

          for (const pid of affectedParticipantIds) {
            if (!graph.participants.some((n) => n.participantId === pid)) {
              throw new DomainError("RESOURCE_NOT_FOUND", `Participant '${pid}' not found in graph`);
            }
          }

          // F-04: Enforce trigger-specific caller standing for non-operator calls!
          if (!isOperatorInvocation && !isServiceAccount(actor)) {
            if (trigger === "member_exit") {
              if (
                !callerParticipant ||
                affectedParticipantIds.length !== 1 ||
                affectedParticipantIds[0] !== callerParticipant.participantId
              ) {
                throw new DomainError(
                  "AUTH_FORBIDDEN",
                  "Voluntary member_exit can only target the exiting adult participant themselves",
                );
              }
            } else if (trigger === "guardianship_change") {
              const minorTargets = affectedParticipantIds.filter((pid) => {
                const n = graph.participants.find((p) => p.participantId === pid);
                return n?.ageStatus === "minor";
              });
              if (minorTargets.length === 0) {
                throw new DomainError(
                  "VALIDATION_FAILED",
                  "guardianship_change freeze must reference at least one minor participant in affectedParticipantIds",
                );
              }
              const hasStandingOverMinor = activeAdminOrGuardianLeases.some(
                (l) =>
                  l.role === "household_admin" ||
                  minorTargets.every((mid) => l.targetParticipantIds.includes(mid)),
              );
              if (!hasStandingOverMinor) {
                throw new DomainError(
                  "AUTH_FORBIDDEN",
                  "Triggering guardianship_change requires an active guardian/co_guardian or household_admin lease covering the minor",
                );
              }
            } else {
              // relationship_dispute | divorce_separation: caller must be one of the affected participants!
              if (!callerParticipant || !affectedParticipantIds.includes(callerParticipant.participantId)) {
                throw new DomainError(
                  "AUTH_FORBIDDEN",
                  `Caller must be an affected party to trigger '${trigger}' (unrelated members cannot freeze other adults' relationships)`,
                );
              }
            }
          }

          const nextParticipants =
            trigger === "member_exit"
              ? graph.participants.map((p) =>
                  affectedParticipantIds.includes(p.participantId)
                    ? Object.freeze({ ...p, status: "exited" as const })
                    : p,
                )
              : graph.participants;

          // F-04: Preserve priorStatusBeforeFreeze ONLY for active_confirmed / pending_counterparty_confirmation edges!
          // Never overwrite rejected_by_counterparty or severed edges!
          const nextEdges = graph.edges.map((e) => {
            const touchesAffected =
              affectedParticipantIds.includes(e.fromParticipantId) ||
              affectedParticipantIds.includes(e.toParticipantId);
            if (!touchesAffected) return e;
            if (trigger === "member_exit") {
              return Object.freeze({
                ...e,
                status: "severed" as const,
                priorStatusBeforeFreeze: null,
              });
            }
            if (trigger === "relationship_dispute" || trigger === "divorce_separation") {
              if (
                e.status === "active_confirmed" ||
                e.status === "pending_counterparty_confirmation"
              ) {
                return Object.freeze({
                  ...e,
                  status: "contested_frozen" as const,
                  priorStatusBeforeFreeze: e.status,
                });
              }
            }
            return e;
          });

          const updatedGraph: B19FamilyGraphRecord = Object.freeze({
            ...graph,
            status: "high_risk_frozen",
            participants: Object.freeze(nextParticipants),
            edges: Object.freeze(nextEdges),
            updatedAt: nowIso,
          });

          try {
            await this.runtime.updateRecord(sys, {
              collection: B19_GRAPHS_COLLECTION,
              id: graphId,
              expectedVersion: gEnv.version,
              data: updatedGraph as unknown as JsonObject,
              idempotencyKey: `b19-fg-frz:${graphId}:v${gEnv.version}:${trigger}`,
            });
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }

          const freezeRecord = await this.createFreezeHoldInternal(sys, {
            tenantId: actor.tenantId,
            graph: updatedGraph,
            triggeredByActorId: actor.actorId,
            trigger,
            affectedParticipantIds,
            minimizedEvidence,
            proposedRevokedGuardianActorId:
              trigger === "guardianship_change" ? proposedRevokedGuardianActorId : null,
            nowMs: now.getTime(),
            nowIso,
          });

          await this.runtime.appendAudit(sys, {
            action: `family.b19.freeze_triggered.${trigger}`,
            resourceType: B19_FREEZES_COLLECTION,
            resourceId: freezeRecord.freezeId,
            details: {
              actorId: actor.actorId,
              graphId,
              trigger,
              affectedParticipantIds,
              evidenceClass: minimizedEvidence.evidenceClass,
              caseTicketId: minimizedEvidence.caseTicketId,
              revokedB10ShareCount: freezeRecord.revokedB10ShareIds.length,
            },
          });

          return freezeRecord;
        }

        throw new DomainError("VERSION_CONFLICT", "CAS contention triggering freeze; retry", {
          retryable: true,
        });
      },
    );
  }

  async resolveDisputeFreeze(
    actor: ActorContext,
    graphIdRaw: unknown,
    freezeIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B19FreezeRecord; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const now = this.clock();
    if (!hasAnyRole(actor, ADJUDICATOR_ROLES)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Resolving a B19 dispute/lifecycle freeze requires privacy_officer, platform_admin, or support_agent",
      );
    }
    assertFreshHumanStepUp(actor, now, "B19 dispute freeze adjudication");

    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const freezeId = requireB19Identifier(freezeIdRaw, "freezeId");
    const obj = asPlainObject(rawBody, "resolveB19FreezeBody");
    assertB19ClosedObjectKeys(
      obj,
      ["outcome", "newGuardianActorId", "revokedGuardianActorId", "minorParticipantId", "resolutionEvidence"],
      "resolveB19FreezeBody",
    );
    if (
      typeof obj.outcome !== "string" ||
      !(B19_FREEZE_RESOLUTION_OUTCOMES as readonly string[]).includes(obj.outcome)
    ) {
      throw new DomainError("VALIDATION_FAILED", "unsupported B19 freeze resolution outcome");
    }
    const outcome = obj.outcome as B19FreezeResolutionOutcome;
    const newGuardianActorId =
      obj.newGuardianActorId === undefined || obj.newGuardianActorId === null
        ? null
        : requireB19Identifier(obj.newGuardianActorId, "newGuardianActorId");
    const explicitRevokedGuardianActorId =
      obj.revokedGuardianActorId === undefined || obj.revokedGuardianActorId === null
        ? null
        : requireB19Identifier(obj.revokedGuardianActorId, "revokedGuardianActorId");
    const minorParticipantId =
      obj.minorParticipantId === undefined || obj.minorParticipantId === null
        ? null
        : requireB19Identifier(obj.minorParticipantId, "minorParticipantId");
    const resolutionEvidence = validateB19MinimizedEvidencePackage(obj.resolutionEvidence);

    return this.runIdempotentAction(
      actor,
      "b19.resolveDisputeFreeze",
      idempotencyKey,
      {
        graphId,
        freezeId,
        outcome,
        newGuardianActorId,
        explicitRevokedGuardianActorId,
        minorParticipantId,
        resolutionEvidence,
      },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const nowMs = this.clock().getTime();
        const nowIso = new Date(nowMs).toISOString();

        const fEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_FREEZES_COLLECTION, freezeId);
        if (fEnv === undefined || fEnv.data.graphId !== graphId) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Freeze '${freezeId}' not found in graph`);
        }
        const freeze = fEnv.data as unknown as B19FreezeRecord;
        if (freeze.status !== "active_frozen") {
          throw new DomainError("VERSION_CONFLICT", `Freeze '${freezeId}' is already resolved`);
        }
        if (!isOutcomeCompatibleWithTrigger(freeze.trigger, outcome)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Resolution outcome '${outcome}' is incompatible with freeze trigger '${freeze.trigger}'`,
          );
        }

        const leases = await this.loadGraphLeases(sys, graphId);
        const gEnvInitial = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
        if (gEnvInitial === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
        }
        const graphInitial = gEnvInitial.data as unknown as B19FamilyGraphRecord;

        // F-04: Complete Separation-of-Duties check across triggerer, graph creator, participants, role leases, and newGuardianActorId!
        if (
          freeze.triggeredByActorId === actor.actorId ||
          graphInitial.createdByActorId === actor.actorId ||
          newGuardianActorId === actor.actorId ||
          graphInitial.participants.some((p) => p.actorId === actor.actorId) ||
          leases.some((l) => l.actorId === actor.actorId)
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Separation of duties violation: an actor involved in the family graph or appointed as guardian cannot adjudicate its dispute freeze",
          );
        }

        const revokedGuardianLeaseIds: string[] = [];
        if (outcome === "reassign_guardianship") {
          if (!newGuardianActorId || !minorParticipantId) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "reassign_guardianship requires both newGuardianActorId and minorParticipantId",
            );
          }
          // P2-F04: Verify minorParticipantId is actually covered by this freeze's affectedParticipantIds!
          if (!freeze.affectedParticipantIds.includes(minorParticipantId)) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `reassign_guardianship minorParticipantId '${minorParticipantId}' must be included in freeze.affectedParticipantIds`,
            );
          }
          const targetRevokedGuardian =
            explicitRevokedGuardianActorId ?? freeze.proposedRevokedGuardianActorId;
          if (!targetRevokedGuardian) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "reassign_guardianship requires revokedGuardianActorId (either on freeze trigger or resolution body) so displaced guardian leases are revoked",
            );
          }
          if (targetRevokedGuardian === newGuardianActorId) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "revokedGuardianActorId and newGuardianActorId must be distinct actors",
            );
          }
          const newGuardianVid = await this.requireVerifiedAdultIdentity(
            sys,
            newGuardianActorId,
            "New guardian",
          );
          const minorNode = graphInitial.participants.find(
            (p) => p.participantId === minorParticipantId && p.ageStatus === "minor",
          );
          if (!minorNode) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Minor participant '${minorParticipantId}' not found in graph`);
          }
          const liveNewAuth = await this.resolveLiveB04GuardianAuthority(
            sys,
            newGuardianActorId,
            minorParticipantId,
            nowMs,
          );
          if (!liveNewAuth.active || !liveNewAuth.consentId || !liveNewAuth.expiresAt) {
            throw new DomainError(
              "GUARDIAN_VERIFICATION_REQUIRED",
              `New guardian '${newGuardianActorId}' lacks active verified B04 guardian authority over '${minorParticipantId}'`,
            );
          }

          // P2-F04: Verify and revoke (or narrow if multi-minor) the displaced guardian's active lease(s) covering minorParticipantId!
          const priorLeaseEnvs = await this.scanAllInCollection<B19RoleLeaseRecord>(
            sys,
            B19_ROLE_LEASES_COLLECTION,
            (d) =>
              d.graphId === graphId &&
              d.actorId === targetRevokedGuardian &&
              (d.role === "guardian" || d.role === "co_guardian") &&
              d.status === "active" &&
              d.targetParticipantIds.includes(minorParticipantId),
          );
          if (priorLeaseEnvs.length === 0) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Displaced guardian '${targetRevokedGuardian}' has no active guardian/co_guardian lease covering '${minorParticipantId}'`,
            );
          }
          for (const plEnv of priorLeaseEnvs) {
            const storedL = plEnv.data as unknown as B19RoleLeaseRecord;
            const remainingTargets = storedL.targetParticipantIds.filter(
              (tid) => tid !== minorParticipantId,
            );
            const updatedPriorLease: JsonObject =
              remainingTargets.length === 0
                ? ({
                    ...storedL,
                    status: "revoked",
                    revokedAt: nowIso,
                    revokedReason: `ADJUDICATED_GUARDIANSHIP_REASSIGNMENT:${freezeId}`,
                  } as unknown as JsonObject)
                : ({
                    ...storedL,
                    targetParticipantIds: remainingTargets,
                  } as unknown as JsonObject);
            await this.runtime.updateRecord(sys, {
              collection: B19_ROLE_LEASES_COLLECTION,
              id: storedL.leaseId,
              expectedVersion: plEnv.version,
              data: updatedPriorLease,
              idempotencyKey: `b19-lease-adjrev:${freezeId}:${storedL.leaseId}:v${plEnv.version}`,
            });
            revokedGuardianLeaseIds.push(storedL.leaseId);
          }

          const newLease = validateB19RoleLeaseAssignment({
            leaseId: `b19lease_reassigned_${freezeId}_${newGuardianActorId}`,
            graphId,
            actorId: newGuardianActorId,
            actorVerifiedAgeStatus: newGuardianVid.verifiedAgeStatus,
            role: "guardian",
            targetParticipants: [minorNode],
            projectScopeIds: [],
            verifiedGuardianAuthorityId: liveNewAuth.consentId,
            verifiedGuardianAuthorityExpiresAt: liveNewAuth.expiresAt,
            grantedByActorId: actor.actorId,
            nowIso,
            expiresAt: liveNewAuth.expiresAt,
          });
          await this.runtime.createRecord(sys, {
            collection: B19_ROLE_LEASES_COLLECTION,
            id: newLease.leaseId,
            processingPurpose: "family_graph",
            ownerActorId: newGuardianActorId,
            participantIds: [],
            data: newLease as unknown as JsonObject,
            idempotencyKey: `b19-lease-reassign:${newLease.leaseId}`,
          });
        }

        const updatedFreeze: B19FreezeRecord = Object.freeze({
          ...freeze,
          status: "resolved",
          revokedGuardianLeaseIds: Object.freeze(revokedGuardianLeaseIds),
          resolution: Object.freeze({
            outcome,
            resolvedByActorId: actor.actorId,
            resolutionEvidence,
            resolvedAt: nowIso,
          }),
          updatedAt: nowIso,
        });

        await this.runtime.updateRecord(sys, {
          collection: B19_FREEZES_COLLECTION,
          id: freezeId,
          expectedVersion: fEnv.version,
          data: updatedFreeze as unknown as JsonObject,
          idempotencyKey: `b19-frz-resolve:${freezeId}:v${fEnv.version}`,
        });

        const remainingFreezes = (await this.loadActiveFreezes(sys, graphId)).filter(
          (f) => f.freezeId !== freezeId,
        );

        let updatedGraphFinal: B19FamilyGraphRecord | null = null;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
          if (gEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
          }
          const graph = gEnv.data as unknown as B19FamilyGraphRecord;

          // F-04: Symmetric `||` edge matching + exact restoration of priorStatusBeforeFreeze on dismiss_with_audit!
          const nextEdges = graph.edges.map((e) => {
            const touchesAffected =
              freeze.affectedParticipantIds.includes(e.fromParticipantId) ||
              freeze.affectedParticipantIds.includes(e.toParticipantId);
            if (!touchesAffected || e.status !== "contested_frozen") return e;
            if (outcome === "uphold_claim_and_sever" || outcome === "confirm_member_exit_detach") {
              return Object.freeze({
                ...e,
                status: "severed" as const,
                priorStatusBeforeFreeze: null,
              });
            }
            if (outcome === "dismiss_with_audit") {
              const restoredStatus: B19RelationshipStatus =
                e.priorStatusBeforeFreeze === "active_confirmed"
                  ? "active_confirmed"
                  : "pending_counterparty_confirmation";
              return Object.freeze({
                ...e,
                status: restoredStatus,
                priorStatusBeforeFreeze: null,
              });
            }
            return e;
          });

          const nextGraph: B19FamilyGraphRecord = Object.freeze({
            ...graph,
            status: remainingFreezes.length === 0 ? "active" : "high_risk_frozen",
            edges: Object.freeze(nextEdges),
            updatedAt: nowIso,
          });

          try {
            await this.runtime.updateRecord(sys, {
              collection: B19_GRAPHS_COLLECTION,
              id: graphId,
              expectedVersion: gEnv.version,
              data: nextGraph as unknown as JsonObject,
              idempotencyKey: `b19-fg-unfrz:${graphId}:v${gEnv.version}:${freezeId}`,
            });
            updatedGraphFinal = nextGraph;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        if (!updatedGraphFinal) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention updating graph after freeze resolution; retry", {
            retryable: true,
          });
        }

        // F-04: Recompute project status across ALL affectedProjectIds so unaffected/reassigned projects unfreeze cleanly!
        for (const pid of freeze.affectedProjectIds) {
          const pEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_PROJECTS_COLLECTION, pid);
          if (pEnv === undefined) continue;
          const proj = pEnv.data as unknown as B19FamilyProjectRecord;
          const stillBlockedByFreeze = remainingFreezes.some(
            (rf) =>
              rf.affectedProjectIds.length === 0 ||
              rf.affectedProjectIds.includes(pid) ||
              rf.affectedParticipantIds.some((ap) => proj.participantIds.includes(ap)),
          );
          const hasExitedDepictee = proj.participantIds.some((depId) => {
            const node = updatedGraphFinal!.participants.find((n) => n.participantId === depId);
            return node?.status === "exited";
          });
          const depSet = new Set(proj.participantIds);
          const hasContestedOrSeveredPairWithoutConfirmed = (() => {
            for (const edge of updatedGraphFinal!.edges) {
              if (
                (depSet.has(edge.fromParticipantId) || depSet.has(edge.toParticipantId)) &&
                edge.status === "contested_frozen"
              ) {
                return true;
              }
              if (
                depSet.has(edge.fromParticipantId) &&
                depSet.has(edge.toParticipantId) &&
                edge.status === "severed"
              ) {
                const pairHasConfirmed = updatedGraphFinal!.edges.some(
                  (o) =>
                    ((o.fromParticipantId === edge.fromParticipantId &&
                      o.toParticipantId === edge.toParticipantId) ||
                      (o.fromParticipantId === edge.toParticipantId &&
                        o.toParticipantId === edge.fromParticipantId)) &&
                    o.status === "active_confirmed",
                );
                if (!pairHasConfirmed) return true;
              }
            }
            return false;
          })();

          const nextProjStatus: "active" | "high_risk_frozen" =
            stillBlockedByFreeze || hasExitedDepictee || hasContestedOrSeveredPairWithoutConfirmed
              ? "high_risk_frozen"
              : "active";

          if (proj.status !== nextProjStatus) {
            await this.runtime.updateRecord(sys, {
              collection: B19_PROJECTS_COLLECTION,
              id: pid,
              expectedVersion: pEnv.version,
              data: {
                ...proj,
                status: nextProjStatus,
                updatedAt: nowIso,
              } as unknown as JsonObject,
              idempotencyKey: `b19-proj-recomp:${freezeId}:${pid}:v${pEnv.version}`,
            });
          }
        }

        await this.runtime.appendAudit(sys, {
          action: `family.b19.freeze_resolved.${outcome}`,
          resourceType: B19_FREEZES_COLLECTION,
          resourceId: freezeId,
          details: {
            actorId: actor.actorId,
            graphId,
            outcome,
            revokedGuardianLeaseIds,
            caseTicketId: resolutionEvidence.caseTicketId,
          },
        });

        return updatedFreeze;
      },
    );
  }
}
