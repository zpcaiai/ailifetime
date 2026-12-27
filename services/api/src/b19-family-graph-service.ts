import { randomBytes, randomUUID } from "node:crypto";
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
import { B10_SHARES_COLLECTION } from "./b10-export-share-service.js";
import { B11_ASSETS_COLLECTION, B11_HOUSEHOLDS_COLLECTION } from "./b11-family-library-service.js";
import { B17_CERTIFICATES_COLLECTION } from "./b17-safety-provenance-service.js";
import {
  B19_CO_GUARDIAN_QUORUM_MODES,
  B19_FREEZE_RESOLUTION_OUTCOMES,
  assertB19ClosedObjectKeys,
  assertB19NoBiometricOrSurnameOrProfilingSignals,
  b19CanonicalJson,
  b19Sha256,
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
  readonly maskedEmailHint: string;
  readonly proposedRole: B19GraphRole | "adult_participant";
  readonly projectIds: readonly string[];
  readonly requestedStages: readonly B19ProjectStage[];
  readonly status: "pending" | "claimed" | "revoked" | "expired_no_response";
  readonly claimedByActorId: string | null;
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
    permissions: ["*", "consent:read:any"],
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
    maskedEmailHint: stored.maskedEmailHint,
    proposedRole: stored.proposedRole,
    projectIds: stored.projectIds,
    requestedStages: stored.requestedStages,
    status: statusEval.effectiveStatus,
    claimedByActorId: stored.claimedByActorId,
    issuedAt: stored.issuedAt,
    expiresAt: stored.expiresAt,
    updatedAt: stored.updatedAt,
  });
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
          return { value: existing.data.result as unknown as T, replayed: true };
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
            result: result as unknown as JsonObject,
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

  private async getVerifiedIdentityOrThrow(
    sys: ActorContext,
    actorId: string,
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
        `Actor '${actorId}' does not have a server-verified B19 identity & email record`,
      );
    }
    return env.data as unknown as B19VerifiedIdentityRecord;
  }

  private async assertActorIsNotVerifiedMinor(sys: ActorContext, actorId: string): Promise<void> {
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B19_VERIFIED_IDENTITIES_COLLECTION,
      actorId,
    );
    if (
      env !== undefined &&
      (env.data as unknown as B19VerifiedIdentityRecord).verifiedAgeStatus === "minor"
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Minor accounts cannot create family graphs, claim adult invitations, or hold administrative/agent roles",
      );
    }
  }

  /**
   * Verifies live B04 guardian authority via `@ltm/core` `listConsents(sys, minorParticipantId)`.
   * Never trusts client-supplied guardian claims without an active B04 guardian ConsentRecord.
   */
  private async resolveLiveB04GuardianAuthority(
    sys: ActorContext,
    guardianActorId: string,
    minorParticipantId: string,
    nowMs: number,
  ): Promise<{ readonly active: boolean; readonly consentId: string | null; readonly expiresAt: string | null }> {
    const consents: readonly ConsentRecord[] = await this.runtime.listConsents(sys, minorParticipantId);
    let best: ConsentRecord | null = null;
    for (const c of consents) {
      if (!c.isMinor) continue;
      if (c.grantorCapacity !== "guardian" || c.grantorActorId !== guardianActorId) continue;
      if (c.status !== "active") continue;
      if (c.expiresAt !== null && (!Number.isFinite(Date.parse(c.expiresAt)) || Date.parse(c.expiresAt) <= nowMs)) {
        continue;
      }
      best = c;
      break;
    }
    if (!best) {
      return { active: false, consentId: null, expiresAt: null };
    }
    const fallbackExp = new Date(nowMs + 365 * 24 * 3600_000).toISOString();
    return {
      active: true,
      consentId: best.id,
      expiresAt: best.expiresAt ?? fallbackExp,
    };
  }

  private async checkLiveB04ParticipantConsentActive(
    sys: ActorContext,
    participant: B19ParticipantNode,
    upstreamB04ConsentId: string | null,
    sourceAssetIds: readonly string[],
    linkedWorkIds: readonly string[],
    nowMs: number,
  ): Promise<boolean> {
    const consents = await this.runtime.listConsents(sys, participant.participantId);
    if (upstreamB04ConsentId !== null) {
      return consents.some(
        (c) =>
          c.id === upstreamB04ConsentId &&
          c.status === "active" &&
          (c.expiresAt === null || Date.parse(c.expiresAt) > nowMs),
      );
    }
    // If project binds upstream media assets or works, require at least one active B04 consent matching them;
    // if project has no upstream media/work yet and no explicit B04 consentId, check if participant had any B04 consents
    // and ensure none of their relevant consents were withdrawn without replacement.
    if (sourceAssetIds.length > 0 || linkedWorkIds.length > 0) {
      const targetResources = new Set<string>([
        ...sourceAssetIds.map((id) => `media.asset:${id}`),
        ...linkedWorkIds.map((id) => `work:${id}`),
      ]);
      return consents.some(
        (c) =>
          c.status === "active" &&
          (c.expiresAt === null || Date.parse(c.expiresAt) > nowMs) &&
          targetResources.has(c.scope.resource),
      );
    }
    if (consents.length === 0) {
      return true;
    }
    return consents.some(
      (c) => c.status === "active" && (c.expiresAt === null || Date.parse(c.expiresAt) > nowMs),
    );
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

  private async revokeB10SharesForProjects(
    sys: ActorContext,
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

    const revokedIds: string[] = [];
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
        const policy = (data.policy ?? {}) as Record<string, unknown>;
        const expMs = typeof policy.expiresAt === "string" ? Date.parse(policy.expiresAt) : 0;
        if (data.status !== "active" || expMs <= nowMs) continue;
        const matchesWork = typeof data.workId === "string" && targetWorkIds.has(data.workId);
        const matchesExport = typeof data.exportId === "string" && targetExportIds.has(data.exportId);
        if (!matchesWork && !matchesExport) continue;

        await this.runtime.updateRecord(sys, {
          collection: B10_SHARES_COLLECTION,
          id: rec.id,
          expectedVersion: rec.version,
          data: {
            ...rec.data,
            status: "revoked",
            revokedAt: nowIso,
            updatedAt: nowIso,
          },
          idempotencyKey: `b19-revshare:${tag}:${rec.id}:v${rec.version}`,
        });
        revokedIds.push(rec.id);
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }
    return revokedIds;
  }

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
    const activeRoleLeases = leases.filter(
      (l) =>
        l.actorId === actor.actorId &&
        l.status === "active" &&
        l.revokedAt === null &&
        Date.parse(l.expiresAt) > nowMs &&
        (projectIdScope === undefined ||
          projectIdScope === null ||
          l.projectScopeIds.length === 0 ||
          l.projectScopeIds.includes(projectIdScope)),
    );

    if (memberParticipant !== undefined || activeRoleLeases.length > 0 || isServiceAccount(actor)) {
      // If caller ONLY holds project-scoped leases (photographer_agent / temporary_collaborator) and is NOT
      // an active graph participant or household_admin/guardian, require projectIdScope on project reads or redact
      if (
        memberParticipant === undefined &&
        !isServiceAccount(actor) &&
        projectIdScope !== undefined &&
        projectIdScope !== null &&
        !activeRoleLeases.some(
          (l) => l.projectScopeIds.length === 0 || l.projectScopeIds.includes(projectIdScope),
        )
      ) {
        throw new DomainError("AUTH_FORBIDDEN", "Scoped collaborator lease does not cover this project");
      }
      return {
        leases,
        isActiveMemberParticipant: memberParticipant !== undefined,
        isPrivilegedCrossGraphRead: false,
      };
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

    throw new DomainError("AUTH_FORBIDDEN", "Caller is not an active member or active role-lease holder of this family graph");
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
      { subjectActorId, emailPepperMacHex: hashed.emailPepperMacHex, verifiedAgeStatus },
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
  ): Promise<{ readonly value: { readonly graph: B19FamilyGraphRecord; readonly adminLease: B19RoleLeaseRecord }; readonly replayed: boolean }> {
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
      { graphId: obj.graphId ?? null, title, creatorParticipantId, linkedHouseholdId, policyVersion },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        await this.assertActorIsNotVerifiedMinor(sys, actor.actorId);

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
        await this.assertActorIsNotVerifiedMinor(sys, actor.actorId);
        const now = this.clock();
        const nowIso = now.toISOString();

        const liveB04 = await this.resolveLiveB04GuardianAuthority(sys, actor.actorId, participantId, now.getTime());
        if (!liveB04.active || !liveB04.consentId || !liveB04.expiresAt) {
          throw new DomainError(
            "GUARDIAN_VERIFICATION_REQUIRED",
            `No active B04 verified guardian consent/authority exists for actor '${actor.actorId}' over minor '${participantId}'`,
          );
        }

        const effectiveExp =
          requestedExp !== null && Date.parse(requestedExp) <= Date.parse(liveB04.expiresAt)
            ? requestedExp
            : liveB04.expiresAt;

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
    // Enforce anti-biometric/anti-surname/anti-profiling firewall BEFORE key filtering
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

  /**
   * Counterparty adult confirmation, rejection, or malicious forgery challenge (`关系被恶意伪造`).
   * Reporting `report_forged` immediately marks the edge `contested_frozen` AND opens a B19-R05
   * high-risk freeze over all affected projects + cascades B10 share revocation!
   */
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
    assertB19ClosedObjectKeys(
      obj,
      ["response", "minimizedEvidence"],
      "respondRelationshipBody",
    );
    if (
      obj.response !== "confirm" &&
      obj.response !== "reject" &&
      obj.response !== "report_forged"
    ) {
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

          const nextStatus: B19RelationshipStatus =
            response === "confirm"
              ? "active_confirmed"
              : response === "reject"
                ? "rejected_by_counterparty"
                : "contested_frozen";

          const updatedEdge: ValidatedB19DeclaredRelationshipEdge = Object.freeze({
            ...edge,
            status: nextStatus,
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
              revokedGuardianActorId: null,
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
        "inviteeEmail",
        "proposedRole",
        "projectIds",
        "requestedStages",
        "expiresInHours",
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
    const projectIds = Array.isArray(obj.projectIds)
      ? obj.projectIds.map((id, i) => requireB19Identifier(id, `projectIds[${i}]`))
      : [];
    const requestedStages = Array.isArray(obj.requestedStages)
      ? obj.requestedStages.map((s) => parseB19ProjectStage(s))
      : (["generation"] as B19ProjectStage[]);
    const expiresInHours = typeof obj.expiresInHours === "number" ? obj.expiresInHours : 72;

    return this.runIdempotentAction(
      actor,
      "b19.sendParticipantOrRoleInvitation",
      idempotencyKey,
      {
        graphId,
        invitationId: obj.invitationId ?? null,
        targetParticipantId,
        proposedRole,
        projectIds,
        requestedStages,
        expiresInHours,
      },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();
        const secrets = await this.ensureTenantSecrets(sys, nowIso);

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
          const requiredAction: B19RoleAction =
            proposedRole === "adult_participant"
              ? "invitation:send"
              : "invitation:send";
          const canSendAsAdmin = evaluateB19RoleActionPermission({
            leases,
            actorId: actor.actorId,
            action: requiredAction,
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

          // If targetParticipantId is not yet in graph and proposedRole is adult_participant, register placeholder invited_unregistered node
          let updatedParticipants = graph.participants;
          const existingP = graph.participants.find((p) => p.participantId === targetParticipantId);
          if (existingP === undefined) {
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
          } else if (existingP.status === "exited") {
            throw new DomainError("PROCESSING_RESTRICTED", "Cannot re-invite exited participant while exit record stands");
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
            maskedEmailHint: minted.maskedEmailHint,
            emailPepperMacHex: minted.emailPepperMacHex,
            proposedRole: minted.proposedRole,
            projectIds: minted.projectIds,
            requestedStages: minted.requestedStages,
            tokenDigestSha256: minted.tokenDigestSha256,
            status: "pending",
            claimedByActorId: null,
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
    );
  }

  async revokeInvitation(
    actor: ActorContext,
    graphIdRaw: unknown,
    invitationIdRaw: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B19InvitationView; readonly replayed: boolean }> {
    assertAuthenticatedB19Actor(actor);
    const graphId = requireB19Identifier(graphIdRaw, "graphId");
    const invitationId = requireB19Identifier(invitationIdRaw, "invitationId");

    return this.runIdempotentAction(
      actor,
      "b19.revokeInvitation",
      idempotencyKey,
      { graphId, invitationId },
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
          details: { actorId: actor.actorId, graphId },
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
        const verifiedIdentity = await this.getVerifiedIdentityOrThrow(sys, actor.actorId);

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
              "Family graph is under active high-risk freeze; invitation claims are blocked until adjudication",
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

          const nextParticipants = graph.participants.map((p) =>
            p.participantId === stored.targetParticipantId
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
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }

          const updatedInv: StoredB19InvitationRecord = Object.freeze({
            ...stored,
            status: "claimed",
            claimedByActorId: actor.actorId,
            updatedAt: nowIso,
          });
          await this.runtime.updateRecord(sys, {
            collection: B19_INVITATIONS_COLLECTION,
            id: invitationId,
            expectedVersion: invEnv.version,
            data: updatedInv as unknown as JsonObject,
            idempotencyKey: `b19-inv-claim:${invitationId}:v${invEnv.version}`,
          });

          await this.runtime.appendAudit(sys, {
            action: "family.b19.invitation_claimed",
            resourceType: B19_INVITATIONS_COLLECTION,
            resourceId: invitationId,
            details: {
              actorId: actor.actorId,
              graphId,
              targetParticipantId: stored.targetParticipantId,
              proposedRole: stored.proposedRole,
            },
          });

          return Object.freeze({
            invitation: projectInvitationView(updatedInv, nowIso),
            graph: updatedGraph,
          });
        }

        throw new DomainError("VERSION_CONFLICT", "CAS contention claiming invitation; retry", {
          retryable: true,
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
      ? obj.targetParticipantIds.map((id, i) => requireB19Identifier(id, `targetParticipantIds[${i}]`))
      : [];
    const projectScopeIds = Array.isArray(obj.projectScopeIds)
      ? obj.projectScopeIds.map((id, i) => requireB19Identifier(id, `projectScopeIds[${i}]`))
      : [];
    const requestedActions = Array.isArray(obj.requestedActions)
      ? (obj.requestedActions as B19RoleAction[])
      : undefined;
    const expiresAt = requireB19IsoTimestamp(obj.expiresAt, "expiresAt");

    return this.runIdempotentAction(
      actor,
      "b19.assignRoleLease",
      idempotencyKey,
      { graphId, leaseId: obj.leaseId ?? null, subjectActorId, role, targetParticipantIds, projectScopeIds, expiresAt },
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

        // Verify subject actor is not a minor
        const subjectVidEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B19_VERIFIED_IDENTITIES_COLLECTION,
          subjectActorId,
        );
        const subjectAgeStatus: "adult" | "minor" =
          subjectVidEnv !== undefined
            ? (subjectVidEnv.data as unknown as B19VerifiedIdentityRecord).verifiedAgeStatus
            : "adult";
        if (subjectAgeStatus !== "adult") {
          throw new DomainError("AUTH_FORBIDDEN", "Cannot assign B19 graph role lease to a minor account");
        }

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
          actorVerifiedAgeStatus: subjectAgeStatus,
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
        // Prevent household_admin from unilaterally stripping another verified co_guardian's lease without B19-R05 dispute/guardianship_change workflow!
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
              "Underlying B04 guardian authority is inactive or withdrawn",
            );
          }
          grantorRole = activeGuardianLease.role === "co_guardian" ? "co_guardian" : "guardian";
        }

        if (obj.upstreamB04ConsentId !== undefined && obj.upstreamB04ConsentId !== null) {
          const cid = requireB19Identifier(obj.upstreamB04ConsentId, "upstreamB04ConsentId");
          const b04Consents = await this.runtime.listConsents(sys, participantId);
          const matched = b04Consents.find(
            (c) =>
              c.id === cid &&
              c.status === "active" &&
              (c.expiresAt === null || Date.parse(c.expiresAt) > now.getTime()),
          );
          if (!matched) {
            throw new DomainError(
              "CONSENT_REQUIRED",
              `Referenced upstreamB04ConsentId '${cid}' is not active for participant '${participantId}'`,
            );
          }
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

      // Check latest invitation status if participant was invited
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
        const upstreamB04Active = await this.checkLiveB04ParticipantConsentActive(
          sys,
          pNode,
          selfDec?.upstreamB04ConsentId ?? null,
          project.sourceAssetIds,
          project.linkedWorkIds,
          now.getTime(),
        );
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
    const relevantEdges = graph.edges
      .filter(
        (e) =>
          depictedSet.has(e.fromParticipantId) &&
          depictedSet.has(e.toParticipantId) &&
          e.status !== "active_confirmed",
      )
      .map((e) => ({ edgeId: e.edgeId, status: e.status }));

    return evaluateB19StageAuthorizationMatrix({
      projectId,
      graphId: graph.graphId,
      stage,
      requestingActorId: actor.actorId,
      requestingActorRoleLeases: access.leases,
      participants: participantInputs,
      activeFreezes,
      unconfirmedOrContestedEdgesForProject: relevantEdges,
      nowIso,
    });
  }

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
    const isSelfAdult = targetNode.ageStatus === "adult" && targetNode.actorId === actor.actorId;
    const isMinorGuardian =
      targetNode.ageStatus === "minor" &&
      evaluateB19RoleActionPermission({
        leases,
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
    const projEnvs = await this.scanAllInCollection<B19FamilyProjectRecord>(
      sys,
      B19_PROJECTS_COLLECTION,
      (d) => d.graphId === graphId && d.participantIds.includes(participantId),
    );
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

    for (const pEnv of projEnvs) {
      const proj = pEnv.data as unknown as B19FamilyProjectRecord;
      const isFrozen =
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

    // Also include B11 library assets & B17 certificates depicting this participantId within the tenant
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
      items.push({
        workRefId: String(a.assetId ?? aEnv.id),
        sourceKind: "b11_library_asset",
        projectId: projId,
        title: String(a.title ?? "Library Asset"),
        depictedParticipantIds: (a.participantIds as string[]) ?? [participantId],
        viewerDecision: projId !== null ? (decByProj.get(projId) ?? null) : null,
        frozen: a.lifecycleState === "deletion_conflict_frozen",
      });
    }

    const b17Certs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B17_CERTIFICATES_COLLECTION,
      (d) => Array.isArray(d.participantIds) && d.participantIds.includes(participantId),
    );
    for (const cEnv of b17Certs) {
      const c = cEnv.data as Record<string, unknown>;
      items.push({
        workRefId: String(c.workId ?? cEnv.id),
        sourceKind: "b17_certificate",
        projectId: null,
        title: `Certified Work ${String(c.workId ?? cEnv.id)}`,
        depictedParticipantIds: (c.participantIds as string[]) ?? [participantId],
        viewerDecision: null,
        frozen: c.lifecycleStatus !== "certified_active",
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
      readonly revokedGuardianActorId: string | null;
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

    const revokedGuardianLeaseIds: string[] = [];
    if (plan.revokesPriorGuardianLeases && params.revokedGuardianActorId !== null) {
      const leaseEnvs = await this.scanAllInCollection<B19RoleLeaseRecord>(
        sys,
        B19_ROLE_LEASES_COLLECTION,
        (d) =>
          d.graphId === params.graph.graphId &&
          d.actorId === params.revokedGuardianActorId &&
          (d.role === "guardian" || d.role === "co_guardian") &&
          d.status === "active" &&
          d.targetParticipantIds.some((pid) => params.affectedParticipantIds.includes(pid)),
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
            revokedReason: `FROZEN_BY_${params.trigger.toUpperCase()}`,
          } as unknown as JsonObject,
          idempotencyKey: `b19-lease-frzrev:${freezeId}:${stored.leaseId}:v${lEnv.version}`,
        });
        revokedGuardianLeaseIds.push(stored.leaseId);
      }
    }

    if (params.trigger === "member_exit") {
      const leaseEnvs = await this.scanAllInCollection<B19RoleLeaseRecord>(
        sys,
        B19_ROLE_LEASES_COLLECTION,
        (d) =>
          d.graphId === params.graph.graphId &&
          d.actorId === params.triggeredByActorId &&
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
    }

    const revokedB10ShareIds = await this.revokeB10SharesForProjects(
      sys,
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
      affectedParticipantIds: Object.freeze([...params.affectedParticipantIds]),
      affectedProjectIds: Object.freeze(affectedProjectIds),
      frozenStages: plan.frozenStages,
      blocksRoleEscalation: true,
      minimizedEvidence: params.minimizedEvidence,
      revokedB10ShareIds: Object.freeze(revokedB10ShareIds),
      revokedGuardianLeaseIds: Object.freeze(revokedGuardianLeaseIds),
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
    const revokedGuardianActorId =
      obj.revokedGuardianActorId === undefined || obj.revokedGuardianActorId === null
        ? null
        : requireB19Identifier(obj.revokedGuardianActorId, "revokedGuardianActorId");
    const minimizedEvidence = validateB19MinimizedEvidencePackage(obj.minimizedEvidence);

    return this.runIdempotentAction(
      actor,
      "b19.triggerDisputeOrLifecycleFreeze",
      idempotencyKey,
      { graphId, trigger, affectedParticipantIds, revokedGuardianActorId, minimizedEvidence },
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
          const callerHasGuardianOrAdminLease = leases.some(
            (l) =>
              l.actorId === actor.actorId &&
              (l.role === "household_admin" || l.role === "guardian" || l.role === "co_guardian") &&
              l.status === "active" &&
              l.revokedAt === null &&
              Date.parse(l.expiresAt) > now.getTime(),
          );
          const isPrivilegedOp = hasAnyRole(actor, ADJUDICATOR_ROLES);
          if (isPrivilegedOp && !callerParticipant && !callerHasGuardianOrAdminLease) {
            assertFreshHumanStepUp(actor, now, "Operator-triggered B19 family graph freeze");
          } else if (!callerParticipant && !callerHasGuardianOrAdminLease && !isServiceAccount(actor)) {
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

          if (trigger === "member_exit") {
            if (!callerParticipant || !affectedParticipantIds.includes(callerParticipant.participantId) || affectedParticipantIds.length !== 1) {
              if (!isPrivilegedOp && !isServiceAccount(actor)) {
                throw new DomainError(
                  "AUTH_FORBIDDEN",
                  "Voluntary member_exit can only target the exiting adult participant themselves (household_admin cannot forcibly exit another adult as voluntary exit)",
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

          const nextEdges = graph.edges.map((e) => {
            const touchesAffected =
              affectedParticipantIds.includes(e.fromParticipantId) ||
              affectedParticipantIds.includes(e.toParticipantId);
            if (!touchesAffected) return e;
            if (trigger === "relationship_dispute" || trigger === "divorce_separation") {
              return Object.freeze({ ...e, status: "contested_frozen" as const });
            }
            if (trigger === "member_exit") {
              return Object.freeze({ ...e, status: "severed" as const });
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
            revokedGuardianActorId,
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
      ["outcome", "newGuardianActorId", "minorParticipantId", "resolutionEvidence"],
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
    const minorParticipantId =
      obj.minorParticipantId === undefined || obj.minorParticipantId === null
        ? null
        : requireB19Identifier(obj.minorParticipantId, "minorParticipantId");
    const resolutionEvidence = validateB19MinimizedEvidencePackage(obj.resolutionEvidence);

    return this.runIdempotentAction(
      actor,
      "b19.resolveDisputeFreeze",
      idempotencyKey,
      { graphId, freezeId, outcome, newGuardianActorId, minorParticipantId, resolutionEvidence },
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

        const gEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_GRAPHS_COLLECTION, graphId);
        if (gEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Family graph '${graphId}' not found`);
        }
        const graph = gEnv.data as unknown as B19FamilyGraphRecord;

        // Separation-of-duties: adjudicator cannot be a participant or party in the disputed graph
        if (
          freeze.triggeredByActorId === actor.actorId ||
          graph.participants.some((p) => p.actorId === actor.actorId)
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Separation of duties violation: an actor involved in the family graph cannot adjudicate its dispute freeze",
          );
        }

        if (outcome === "reassign_guardianship") {
          if (!newGuardianActorId || !minorParticipantId) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "reassign_guardianship requires both newGuardianActorId and minorParticipantId",
            );
          }
          const minorNode = graph.participants.find(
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
          const newLease = validateB19RoleLeaseAssignment({
            leaseId: `b19lease_reassigned_${freezeId}_${newGuardianActorId}`,
            graphId,
            actorId: newGuardianActorId,
            actorVerifiedAgeStatus: "adult",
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

        // Update graph edges & unfreeze graph if no other active freezes remain
        const remainingFreezes = (await this.loadActiveFreezes(sys, graphId)).filter(
          (f) => f.freezeId !== freezeId,
        );
        const nextEdges = graph.edges.map((e) => {
          const touchesAffected =
            freeze.affectedParticipantIds.includes(e.fromParticipantId) &&
            freeze.affectedParticipantIds.includes(e.toParticipantId);
          if (!touchesAffected || e.status !== "contested_frozen") return e;
          if (outcome === "uphold_claim_and_sever" || outcome === "confirm_member_exit_detach") {
            return Object.freeze({ ...e, status: "severed" as const });
          }
          if (outcome === "dismiss_with_audit") {
            return Object.freeze({ ...e, status: "active_confirmed" as const });
          }
          return e;
        });

        await this.runtime.updateRecord(sys, {
          collection: B19_GRAPHS_COLLECTION,
          id: graphId,
          expectedVersion: gEnv.version,
          data: {
            ...graph,
            status: remainingFreezes.length === 0 ? "active" : "high_risk_frozen",
            edges: Object.freeze(nextEdges),
            updatedAt: nowIso,
          } as unknown as JsonObject,
          idempotencyKey: `b19-fg-unfrz:${graphId}:v${gEnv.version}:${freezeId}`,
        });

        if (remainingFreezes.length === 0 && outcome === "dismiss_with_audit") {
          for (const pid of freeze.affectedProjectIds) {
            const pEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B19_PROJECTS_COLLECTION, pid);
            if (pEnv !== undefined) {
              await this.runtime.updateRecord(sys, {
                collection: B19_PROJECTS_COLLECTION,
                id: pid,
                expectedVersion: pEnv.version,
                data: {
                  ...pEnv.data,
                  status: "active",
                  updatedAt: nowIso,
                },
                idempotencyKey: `b19-proj-unfrz:${freezeId}:${pid}:v${pEnv.version}`,
              });
            }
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
            caseTicketId: resolutionEvidence.caseTicketId,
          },
        });

        return updatedFreeze;
      },
    );
  }
}
