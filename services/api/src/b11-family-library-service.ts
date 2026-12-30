import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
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
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
  type B17WorkCertificateRecord,
} from "./b17-safety-provenance-service.js";
import {
  B10_EXPORTS_COLLECTION,
  B10_SHARES_COLLECTION,
  type B10ExportPackageRecord,
} from "./b10-export-share-service.js";
import {
  B11_ASSET_LAYERS,
  B11_DERIVED_ITEM_KINDS,
  B11_LIFECYCLE_EVENT_KINDS,
  B11_PAID_ORDER_STATUSES,
  B11_STORAGE_PLAN_TABLE,
  assertB11ClosedObjectKeys,
  assertB11NoAdultProxyMarketingOrPublicShare,
  b11CanonicalJson,
  b11Sha256,
  buildB11AssetGovernanceCard,
  buildB11LayeredLibraryView,
  computeB11LibraryQuotaSummary,
  computeB11TenantScopedDedupKey,
  evaluateB11LifecycleTransitionRules,
  evaluateB11QuotaMutationAdmission,
  evaluateB11SharedDeletionConflict,
  mintB11HouseholdInvitationToken,
  normalizeAndHashB11Email,
  parseB11HouseholdRole,
  parseB11PolicyVersion,
  parseB11StoragePlanTier,
  requireB11IdempotencyKey,
  requireB11Identifier,
  requireB11SafeText,
  validateB11ExplicitPersonAlias,
  verifyB11HouseholdInvitationAcceptance,
  type B11AssetGovernanceCard,
  type B11AssetLayer,
  type B11AssetLifecycleState,
  type B11AssetRecordProjectionInput,
  type B11DerivedItemKind,
  type B11HouseholdMemberEntry,
  type B11HouseholdRole,
  type B11LifecycleEventKind,
  type B11LifecycleTransitionDecision,
  type B11PaidOrderStatus,
  type B11ParticipantConsentSummary,
  type B11PolicyVersion,
  type B11QuotaSummary,
  type B11StoragePlanTier,
  type B11UnifiedLayeredLibraryView,
  type B11ValidatedPersonAlias,
} from "./b11-family-library-engine.js";

export const B11_TENANT_SECRETS_COLLECTION = "library.b11-tenant-secrets";
export const B11_VERIFIED_EMAILS_COLLECTION = "library.b11-verified-emails";
export const B11_STORAGE_ENTITLEMENTS_COLLECTION = "library.b11-storage-entitlements";
export const B11_HOUSEHOLDS_COLLECTION = "library.b11-households";
export const B11_INVITATIONS_COLLECTION = "library.b11-invitations";
export const B11_ASSETS_COLLECTION = "library.b11-assets";
export const B11_PERSON_ALIASES_COLLECTION = "library.b11-person-aliases";
export const B11_ALBUMS_COLLECTION = "library.b11-albums";
export const B11_DELETION_CONFLICTS_COLLECTION = "library.b11-deletion-conflicts";
export const B11_ACTIONS_COLLECTION = "library.b11-actions";

const MEDIA_INTAKE_COLLECTION = "media.intake-results";
const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";

export const ALLOWED_B11_PURPOSES = new Set([
  "family_library",
  "age_transformation",
  "sharing",
  "product_operation",
  "finance_operations",
  "safety_moderation",
  "privacy_rights",
  "compliance_audit",
]);

const SUBJECT_ROLES = new Set([
  "consumer",
  "guardian",
  "household_admin",
  "studio_operator",
  "partner_employee",
  "partner_admin",
]);

const PRIVILEGED_READER_ROLES = new Set([
  "platform_admin",
  "privacy_officer",
  "moderator",
  "auditor",
  "support_agent",
]);

const SIGNED_DOWNLOAD_TTL_SECONDS = 300;
const MAX_CAS_RETRIES = 6;

interface B11TenantSecrets {
  readonly tenantId: string;
  readonly dedupSecretHex: string;
  readonly inviteSecretHex: string;
  readonly downloadSigningSecretHex: string;
  readonly createdAt: string;
}

export interface B11VerifiedEmailRecord {
  readonly actorId: string;
  readonly tenantId: string;
  readonly maskedEmailHint: string;
  readonly emailPepperMacHex: string;
  readonly verifiedAgeStatus: "adult" | "minor";
  readonly verifiedByActorId: string;
  readonly updatedAt: string;
}

export interface B11StorageEntitlementRecord {
  readonly libraryScopeId: string;
  readonly tenantId: string;
  readonly planTier: B11StoragePlanTier;
  readonly expiresAt: string | null;
  readonly updatedByActorId: string;
  readonly caseTicketId: string | null;
  readonly updatedAt: string;
}

export interface B11HouseholdRecord {
  readonly householdId: string;
  readonly libraryScopeId: string;
  readonly tenantId: string;
  readonly name: string;
  readonly status: "active" | "admin_succession_pending_freeze" | "closed_empty";
  readonly createdByActorId: string;
  readonly members: readonly B11HouseholdMemberEntry[];
  readonly policyVersion: B11PolicyVersion;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B11InvitationOwnerView {
  readonly invitationId: string;
  readonly householdId: string;
  readonly tenantId: string;
  readonly invitedByActorId: string;
  readonly maskedEmailHint: string;
  readonly role: B11HouseholdRole;
  readonly status: "pending" | "accepted" | "revoked" | "expired";
  readonly acceptedByActorId: string | null;
  readonly expiresAt: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface StoredB11InvitationRecord extends B11InvitationOwnerView {
  readonly tokenLookupId: string;
  readonly tokenMacHex: string;
  readonly inviteeEmailMacHex: string;
}

interface StoredB11AssetRecord extends B11AssetRecordProjectionInput {
  readonly tenantId: string;
  readonly upstreamRefId: string;
  readonly upstreamWorkId: string | null;
  readonly dedupKey: string;
  readonly contentSha256: string;
  readonly revokedGuardianActorIds: readonly string[];
  readonly externalRedistributionRestricted: boolean;
  readonly marketingApprovedByAllAdults: boolean;
  readonly publicSharingApprovedByAllAdults: boolean;
  readonly updatedAt: string;
}

export interface B11AlbumRecord {
  readonly albumId: string;
  readonly libraryScopeId: string;
  readonly tenantId: string;
  readonly title: string;
  readonly createdByActorId: string;
  readonly assetIds: readonly string[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B11DeletionConflictAppealEntry {
  readonly appealId: string;
  readonly appellantActorId: string;
  readonly statement: string;
  readonly submittedAt: string;
}

export interface B11DeletionConflictRecord {
  readonly conflictId: string;
  readonly tenantId: string;
  readonly libraryScopeId: string;
  readonly assetId: string;
  readonly requestedByActorId: string;
  readonly requestReason: string;
  readonly conflictingStakeholderActorIds: readonly string[];
  readonly suspendedExternalShareIds: readonly string[];
  readonly status:
    | "frozen_open_for_appeal"
    | "appealed_pending_resolution"
    | "resolved_retained"
    | "resolved_deleted";
  readonly appeals: readonly B11DeletionConflictAppealEntry[];
  readonly resolution: {
    readonly outcome: "retain_in_library" | "approve_deletion";
    readonly decidedByActorId: string;
    readonly caseTicketId: string;
    readonly reason: string;
    readonly decidedAt: string;
  } | null;
  readonly explanation: string;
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

function assertAuthenticatedB11Actor(actor: ActorContext): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B11 account and family library operations; upgrade account first",
    );
  }
  if (!ALLOWED_B11_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted for B11 family library operations`,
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

function systemActor(tenantId: string, requestId = `b11-sys-${randomUUID()}`): ActorContext {
  return {
    actorId: "b11-family-library-authority",
    tenantId,
    roles: ["service_account"],
    guardianVerified: true,
    permissions: ["*", "consent:read:any"],
    purpose: "family_library",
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

export function personalLibraryScopeId(actorId: string): string {
  return `personal:${requireB11Identifier(actorId, "actorId")}`;
}

export function householdLibraryScopeId(householdId: string): string {
  return `household:${requireB11Identifier(householdId, "householdId")}`;
}

function parseLibraryScopeId(rawScopeId: unknown): {
  readonly libraryScopeId: string;
  readonly scopeKind: "personal" | "household";
  readonly targetId: string;
} {
  const scopeId = requireB11Identifier(rawScopeId, "libraryScopeId");
  if (scopeId.startsWith("personal:")) {
    const targetId = requireB11Identifier(scopeId.slice("personal:".length), "personalActorId");
    return { libraryScopeId: scopeId, scopeKind: "personal", targetId };
  }
  if (scopeId.startsWith("household:")) {
    const targetId = requireB11Identifier(scopeId.slice("household:".length), "householdId");
    return { libraryScopeId: scopeId, scopeKind: "household", targetId };
  }
  throw new DomainError(
    "VALIDATION_FAILED",
    "libraryScopeId must start with 'personal:' or 'household:'",
  );
}

function projectAssetRecord(stored: StoredB11AssetRecord): B11AssetRecordProjectionInput {
  return Object.freeze({
    assetId: stored.assetId,
    libraryScopeId: stored.libraryScopeId,
    scopeKind: stored.scopeKind,
    layer: stored.layer,
    derivedKind: stored.derivedKind,
    title: stored.title,
    ownerActorId: stored.ownerActorId,
    uploaderActorId: stored.uploaderActorId,
    participantIds: stored.participantIds,
    projectId: stored.projectId,
    sourceRawAssetId: stored.sourceRawAssetId,
    versionNumber: stored.versionNumber,
    byteLength: stored.byteLength,
    lifecycleState: stored.lifecycleState,
    purposes: stored.purposes,
    albumIds: stored.albumIds,
    favoritedByActorIds: stored.favoritedByActorIds,
    boundOrders: stored.boundOrders,
    activeShareIds: stored.activeShareIds,
    externalRedistributionRestricted: stored.externalRedistributionRestricted === true,
    activeRetentionUntil: stored.activeRetentionUntil,
    archiveRetentionUntil: stored.archiveRetentionUntil,
    createdAt: stored.createdAt,
  });
}

function projectInvitationForOwner(stored: StoredB11InvitationRecord): B11InvitationOwnerView {
  return Object.freeze({
    invitationId: stored.invitationId,
    householdId: stored.householdId,
    tenantId: stored.tenantId,
    invitedByActorId: stored.invitedByActorId,
    maskedEmailHint: stored.maskedEmailHint,
    role: stored.role,
    status: stored.status,
    acceptedByActorId: stored.acceptedByActorId,
    expiresAt: stored.expiresAt,
    createdAt: stored.createdAt,
    updatedAt: stored.updatedAt,
  });
}

export class B11FamilyLibraryService {
  private readonly clock: () => Date;

  constructor(
    private readonly runtime: LifeTimeMachineRuntimePort,
    options: { readonly now?: () => Date } = {},
  ) {
    this.clock = options.now ?? (() => this.runtime.currentTime());
  }

  private async ensureTenantSecrets(sys: ActorContext, nowIso: string): Promise<B11TenantSecrets> {
    const id = `b11-secrets:${sys.tenantId}`;
    const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B11_TENANT_SECRETS_COLLECTION, id);
    if (existing !== undefined) {
      return existing.data as unknown as B11TenantSecrets;
    }
    const fresh: B11TenantSecrets = {
      tenantId: sys.tenantId,
      dedupSecretHex: randomBytes(32).toString("hex"),
      inviteSecretHex: randomBytes(32).toString("hex"),
      downloadSigningSecretHex: randomBytes(32).toString("hex"),
      createdAt: nowIso,
    };
    try {
      const created = await this.runtime.createRecord(sys, {
        collection: B11_TENANT_SECRETS_COLLECTION,
        id,
        processingPurpose: "family_library",
        ownerActorId: null,
        participantIds: [],
        data: fresh as unknown as JsonObject,
        idempotencyKey: `b11-init-secrets:${sys.tenantId}`,
      });
      return created.value.data as unknown as B11TenantSecrets;
    } catch (err) {
      if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
        const raced = await tryGetRecord<JsonObject>(this.runtime, sys, B11_TENANT_SECRETS_COLLECTION, id);
        if (raced !== undefined) {
          return raced.data as unknown as B11TenantSecrets;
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
    const idempotencyKey = requireB11IdempotencyKey(idempotencyKeyValue);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const actionId = b11Sha256(`b11-action:${actor.tenantId}:${actor.actorId}:${idempotencyKey}`);
    const fingerprint = b11Sha256(
      b11CanonicalJson({
        operation,
        actorId: actor.actorId,
        payload: requestPayloadForFingerprint,
      }),
    );

    for (let attempt = 0; attempt < 8; attempt += 1) {
      const claimNonce = randomUUID();
      const nowIso = this.clock().toISOString();
      const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ACTIONS_COLLECTION, actionId);

      if (existing === undefined) {
        try {
          const created = await this.runtime.createRecord(sys, {
            collection: B11_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "family_library",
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
            idempotencyKey: `b11-act-claim:${actionId}:${claimNonce}`,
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
            `Idempotency-Key '${idempotencyKey}' was already used with a different B11 payload or operation`,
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
            collection: B11_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            data: {
              ...existing.data,
              status: "in_progress",
              claimNonce,
              startedAt: nowIso,
              updatedAt: nowIso,
            },
            idempotencyKey: `b11-act-reclaim:${actionId}:v${existing.version}:${claimNonce}`,
          });
          if (reclaimed.replayed || reclaimed.value.data.claimNonce !== claimNonce) {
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

      try {
        const result = await executeFn();
        const cur = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ACTIONS_COLLECTION, actionId);
        if (cur !== undefined && cur.data.claimNonce === claimNonce) {
          await this.runtime.updateRecord(sys, {
            collection: B11_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: cur.version,
            data: {
              ...cur.data,
              status: "completed",
              result: result as unknown as JsonObject,
              completedAt: this.clock().toISOString(),
              updatedAt: this.clock().toISOString(),
            },
            idempotencyKey: `b11-act-done:${actionId}:v${cur.version}:${claimNonce}`,
          });
        }
        return { value: result, replayed: false };
      } catch (execErr) {
        const cur = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ACTIONS_COLLECTION, actionId);
        if (cur !== undefined && cur.data.claimNonce === claimNonce) {
          try {
            await this.runtime.updateRecord(sys, {
              collection: B11_ACTIONS_COLLECTION,
              id: actionId,
              expectedVersion: cur.version,
              data: {
                ...cur.data,
                status: "failed_rolled_back",
                failedAt: this.clock().toISOString(),
                updatedAt: this.clock().toISOString(),
              },
              idempotencyKey: `b11-act-fail:${actionId}:v${cur.version}:${claimNonce}`,
            });
          } catch {
            // Preserve primary error
          }
        }
        throw execErr;
      }
    }

    throw new DomainError("VERSION_CONFLICT", "Concurrent B11 idempotent action contention; retry", {
      retryable: true,
    });
  }

  private async resolveScopeMembership(
    sys: ActorContext,
    actor: ActorContext,
    libraryScopeIdRaw: unknown,
    minimumAccess: "read" | "curate" | "admin",
  ): Promise<{
    readonly libraryScopeId: string;
    readonly scopeKind: "personal" | "household";
    readonly household: B11HouseholdRecord | null;
    readonly householdEnvelope: RecordEnvelope<JsonObject> | null;
    readonly activeMemberActorIds: readonly string[];
    readonly isCrossScopePrivilegedRead: boolean;
  }> {
    const parsed = parseLibraryScopeId(libraryScopeIdRaw);
    const hasPrivilegedReaderRole =
      minimumAccess === "read" && (isServiceAccount(actor) || hasAnyRole(actor, PRIVILEGED_READER_ROLES));

    if (parsed.scopeKind === "personal") {
      const isOwner = parsed.targetId === actor.actorId;
      if (!isOwner && !hasPrivilegedReaderRole && !isServiceAccount(actor)) {
        throw new DomainError("AUTH_FORBIDDEN", "Caller is not authorized to access another user's personal library");
      }
      const isCrossScopePrivilegedRead = !isOwner && !isServiceAccount(actor);
      if (isCrossScopePrivilegedRead) {
        assertFreshHumanStepUp(actor, this.clock(), "Cross-account personal library inspection");
        await this.runtime.appendAudit(sys, {
          action: "library.b11.privileged_cross_scope_read",
          resourceType: "library.b11-scope",
          resourceId: parsed.libraryScopeId,
          details: {
            actorId: actor.actorId,
            actorRoles: [...actor.roles],
            scopeKind: "personal",
          },
        });
      }
      return {
        libraryScopeId: parsed.libraryScopeId,
        scopeKind: "personal",
        household: null,
        householdEnvelope: null,
        activeMemberActorIds: [parsed.targetId],
        isCrossScopePrivilegedRead,
      };
    }

    const hhEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B11_HOUSEHOLDS_COLLECTION,
      parsed.targetId,
    );
    if (hhEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Household '${parsed.targetId}' was not found`);
    }
    const hh = hhEnv.data as unknown as B11HouseholdRecord;
    const activeMembers = hh.members.filter((m) => m.status === "active");
    const member = activeMembers.find((m) => m.actorId === actor.actorId);

    if (member === undefined && !hasPrivilegedReaderRole && !isServiceAccount(actor)) {
      throw new DomainError("AUTH_FORBIDDEN", "Caller is not an active member of this household space");
    }
    const isCrossScopePrivilegedRead = member === undefined && !isServiceAccount(actor);
    if (isCrossScopePrivilegedRead) {
      assertFreshHumanStepUp(actor, this.clock(), "Cross-account household library inspection");
      await this.runtime.appendAudit(sys, {
        action: "library.b11.privileged_cross_scope_read",
        resourceType: B11_HOUSEHOLDS_COLLECTION,
        resourceId: hh.householdId,
        details: {
          actorId: actor.actorId,
          actorRoles: [...actor.roles],
          scopeKind: "household",
        },
      });
    }

    if (minimumAccess === "curate") {
      if (hh.status !== "active") {
        throw new DomainError(
          "VERSION_CONFLICT",
          `Household '${hh.householdId}' is currently in status '${hh.status}' and restricted from mutations`,
        );
      }
      if (
        !isServiceAccount(actor) &&
        (member === undefined || !["household_admin", "editor", "guardian"].includes(member.role))
      ) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Curating household library assets or albums requires 'household_admin', 'editor', or 'guardian' role",
        );
      }
    } else if (minimumAccess === "admin") {
      if (!isServiceAccount(actor) && (member === undefined || member.role !== "household_admin")) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Household administration requires an active 'household_admin' member",
        );
      }
    }

    return {
      libraryScopeId: parsed.libraryScopeId,
      scopeKind: "household",
      household: hh,
      householdEnvelope: hhEnv,
      activeMemberActorIds: activeMembers.map((m) => m.actorId),
      isCrossScopePrivilegedRead,
    };
  }

  private async loadAssetsInScope(
    sys: ActorContext,
    libraryScopeId: string,
  ): Promise<readonly RecordEnvelope<JsonObject>[]> {
    const out: RecordEnvelope<JsonObject>[] = [];
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B11_ASSETS_COLLECTION,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        if (rec.data.libraryScopeId === libraryScopeId) {
          out.push(rec);
        }
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }
    return out;
  }

  private async loadEntitlementRecord(
    sys: ActorContext,
    libraryScopeId: string,
  ): Promise<{ readonly planTier: B11StoragePlanTier; readonly expiresAtIso: string | null }> {
    const rec = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B11_STORAGE_ENTITLEMENTS_COLLECTION,
      libraryScopeId,
    );
    if (rec === undefined) {
      return { planTier: "free", expiresAtIso: null };
    }
    const ent = rec.data as unknown as B11StorageEntitlementRecord;
    return {
      planTier: parseB11StoragePlanTier(ent.planTier),
      expiresAtIso: ent.expiresAt,
    };
  }

  private async computeScopeQuotaSummary(
    sys: ActorContext,
    libraryScopeId: string,
    assetEnvelopes: readonly RecordEnvelope<JsonObject>[],
    nowIso: string,
  ): Promise<B11QuotaSummary> {
    const ent = await this.loadEntitlementRecord(sys, libraryScopeId);
    const entries = assetEnvelopes.map((env) => {
      const stored = env.data as unknown as StoredB11AssetRecord;
      return {
        assetId: stored.assetId,
        dedupKey: stored.dedupKey,
        byteLength: stored.byteLength,
        lifecycleState: stored.lifecycleState,
        boundOrders: stored.boundOrders,
      };
    });
    return computeB11LibraryQuotaSummary({
      configuredPlanTier: ent.planTier,
      planExpiresAtIso: ent.expiresAtIso,
      nowIso,
      assets: entries,
    });
  }

  private assertNotRevokedPriorGuardian(stored: StoredB11AssetRecord, actor: ActorContext): void {
    if (
      !isServiceAccount(actor) &&
      Array.isArray(stored.revokedGuardianActorIds) &&
      stored.revokedGuardianActorIds.includes(actor.actorId)
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Prior guardian access to this minor participant's asset has been revoked",
        { details: { catalogCode: "PRIOR_GUARDIAN_ACCESS_REVOKED" } },
      );
    }
  }

  private async loadActiveB10SharesMap(
    sys: ActorContext,
    nowMs: number,
  ): Promise<{
    readonly byWorkId: ReadonlyMap<string, readonly RecordEnvelope<JsonObject>[]>;
    readonly byExportId: ReadonlyMap<string, readonly RecordEnvelope<JsonObject>[]>;
  }> {
    const byWork = new Map<string, RecordEnvelope<JsonObject>[]>();
    const byExport = new Map<string, RecordEnvelope<JsonObject>[]>();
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
        if (data.status === "active" && expMs > nowMs) {
          if (typeof data.workId === "string") {
            const list = byWork.get(data.workId) ?? [];
            list.push(rec);
            byWork.set(data.workId, list);
          }
          if (typeof data.exportId === "string") {
            const list = byExport.get(data.exportId) ?? [];
            list.push(rec);
            byExport.set(data.exportId, list);
          }
        }
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }
    return { byWorkId: byWork, byExportId: byExport };
  }

  private resolveActiveSharesForStoredAsset(
    stored: StoredB11AssetRecord,
    sharesMap: {
      readonly byWorkId: ReadonlyMap<string, readonly RecordEnvelope<JsonObject>[]>;
      readonly byExportId: ReadonlyMap<string, readonly RecordEnvelope<JsonObject>[]>;
    },
  ): readonly RecordEnvelope<JsonObject>[] {
    if (stored.layer !== "derived_work") return [];
    const seen = new Map<string, RecordEnvelope<JsonObject>>();
    const effectiveWorkId =
      stored.upstreamWorkId ??
      (stored.derivedKind === "export_package" || stored.derivedKind === "future_self_time_capsule"
        ? null
        : stored.upstreamRefId);
    if (effectiveWorkId !== null) {
      for (const rec of sharesMap.byWorkId.get(effectiveWorkId) ?? []) {
        seen.set(rec.id, rec);
      }
    }
    if (stored.derivedKind === "export_package") {
      for (const rec of sharesMap.byExportId.get(stored.upstreamRefId) ?? []) {
        seen.set(rec.id, rec);
      }
    }
    return [...seen.values()];
  }

  private async revokeActiveB10SharesForAsset(
    sys: ActorContext,
    stored: StoredB11AssetRecord,
    nowMs: number,
    nowIso: string,
    idempotencyTag: string,
    onlyOwnedByActorId?: string,
  ): Promise<readonly string[]> {
    if (stored.layer !== "derived_work") return [];
    const sharesMap = await this.loadActiveB10SharesMap(sys, nowMs);
    const matches = this.resolveActiveSharesForStoredAsset(stored, sharesMap);
    const revokedIds: string[] = [];
    for (const shEnv of matches) {
      if (
        onlyOwnedByActorId !== undefined &&
        String(shEnv.data.ownerActorId ?? shEnv.ownerActorId ?? "") !== onlyOwnedByActorId
      ) {
        continue;
      }
      await this.runtime.updateRecord(sys, {
        collection: B10_SHARES_COLLECTION,
        id: shEnv.id,
        expectedVersion: shEnv.version,
        data: {
          ...shEnv.data,
          status: "revoked",
          revokedAt: nowIso,
          updatedAt: nowIso,
        },
        idempotencyKey: `b11-revshare:${idempotencyTag}:${stored.assetId}:${shEnv.id}:v${shEnv.version}`,
      });
      revokedIds.push(shEnv.id);
    }
    return revokedIds;
  }

  private async stripAssetsFromScopeAlbums(
    sys: ActorContext,
    libraryScopeId: string,
    removedAssetIds: readonly string[],
    nowIso: string,
    idempotencyTag: string,
  ): Promise<void> {
    if (removedAssetIds.length === 0) return;
    const removeSet = new Set(removedAssetIds);
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B11_ALBUMS_COLLECTION,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null || rec.data.libraryScopeId !== libraryScopeId) continue;
        const alb = rec.data as unknown as B11AlbumRecord;
        if (alb.assetIds.some((id) => removeSet.has(id))) {
          const nextIds = alb.assetIds.filter((id) => !removeSet.has(id));
          await this.runtime.updateRecord(sys, {
            collection: B11_ALBUMS_COLLECTION,
            id: rec.id,
            expectedVersion: rec.version,
            data: {
              ...alb,
              assetIds: Object.freeze(nextIds),
              updatedAt: nowIso,
            } as unknown as JsonObject,
            idempotencyKey: `b11-alb-strip:${idempotencyTag}:${rec.id}:v${rec.version}`,
          });
        }
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }
  }

  private async checkLiveUpstreamLiveness(
    sys: ActorContext,
    stored: StoredB11AssetRecord,
  ): Promise<string | null> {
    const rawId = stored.layer === "raw_media" ? stored.upstreamRefId : stored.sourceRawAssetId;
    if (rawId !== null) {
      const delEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        MEDIA_DELETION_RECEIPTS_COLLECTION,
        rawId,
      );
      if (delEnv !== undefined) {
        return "UPSTREAM_MEDIA_ERASED";
      }
      const intakeEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        MEDIA_INTAKE_COLLECTION,
        rawId,
      );
      if (intakeEnv === undefined || intakeEnv.data.malwareState !== "clean") {
        return "UPSTREAM_MEDIA_ERASED";
      }
    }

    if (stored.layer === "derived_work") {
      let effectiveWorkId = stored.upstreamWorkId;
      if (stored.derivedKind === "export_package") {
        const expEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B10_EXPORTS_COLLECTION,
          stored.upstreamRefId,
        );
        if (expEnv === undefined || (expEnv.data as unknown as B10ExportPackageRecord).status !== "active") {
          return "UPSTREAM_EXPORT_REVOKED";
        }
        effectiveWorkId = (expEnv.data as unknown as B10ExportPackageRecord).workId;
      } else if (stored.derivedKind === "future_self_time_capsule") {
        const narEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          "future-self.b22-narratives",
          stored.upstreamRefId,
        );
        if (narEnv === undefined || narEnv.data.status !== "active") {
          return "UPSTREAM_NARRATIVE_PURGED";
        }
        effectiveWorkId = stored.upstreamWorkId ?? null;
      } else if (effectiveWorkId === null || effectiveWorkId === undefined) {
        effectiveWorkId = stored.upstreamRefId;
      }

      if (effectiveWorkId !== null) {
        const certEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B17_CERTIFICATES_COLLECTION,
          effectiveWorkId,
        );
        if (certEnv === undefined) {
          return "UPSTREAM_SAFETY_TAKEDOWN";
        }
        const cert = certEnv.data as unknown as B17WorkCertificateRecord;
        if (cert.lifecycleStatus !== "certified_active") {
          return "UPSTREAM_SAFETY_TAKEDOWN";
        }
        if (typeof cert.sourceAssetId === "string" && cert.sourceAssetId.length > 0) {
          const certRawDel = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            MEDIA_DELETION_RECEIPTS_COLLECTION,
            cert.sourceAssetId,
          );
          if (certRawDel !== undefined) {
            return "UPSTREAM_MEDIA_ERASED";
          }
        }
        for (const [kind, val] of [
          ["model", cert.modelVersion],
          ["template", cert.templateId],
          ["channel", cert.channel],
        ] as const) {
          const circuit = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B17_RISK_CIRCUITS_COLLECTION,
            `${kind}:${val}`,
          );
          if (circuit !== undefined && circuit.data.status !== "closed") {
            return "UPSTREAM_SAFETY_CIRCUIT_OPEN";
          }
        }
      }
    }
    return null;
  }

  private consentScopeMatchesAsset(
    c: ConsentRecord,
    assetTarget: {
      readonly sourceRawAssetId: string | null;
      readonly upstreamWorkId: string | null;
      readonly layer: B11AssetLayer;
      readonly derivedKind?: B11DerivedItemKind | null | undefined;
      readonly upstreamRefId?: string | null | undefined;
    },
  ): boolean {
    const scopeObj = (c.scope ?? {}) as { readonly resource?: unknown; readonly actions?: unknown };
    const resource = typeof scopeObj.resource === "string" ? scopeObj.resource : "";
    const actions = Array.isArray(scopeObj.actions)
      ? scopeObj.actions.filter((a): a is string => typeof a === "string")
      : [];
    const rawRes =
      assetTarget.sourceRawAssetId !== null ? `media.asset:${assetTarget.sourceRawAssetId}` : null;
    const workRes =
      assetTarget.upstreamWorkId !== null ? `work:${assetTarget.upstreamWorkId}` : null;

    if (assetTarget.derivedKind === "future_self_time_capsule") {
      const matchesFutureSelfOrLibrary =
        resource.startsWith("future-self:") ||
        resource.startsWith("library:") ||
        resource.startsWith("family:") ||
        (rawRes !== null && resource === rawRes) ||
        (workRes !== null && resource === workRes);
      if (!matchesFutureSelfOrLibrary) return false;
      return actions.some((a) =>
        ["process", "transform", "share", "publish", "archive", "store"].includes(a),
      );
    }

    if (c.purpose === "age_transformation") {
      if (rawRes === null || resource !== rawRes) return false;
      return assetTarget.layer === "raw_media"
        ? actions.includes("ingest") || actions.includes("transform")
        : actions.includes("transform") || actions.includes("process");
    }
    const matchesTargetResource =
      (rawRes !== null && resource === rawRes) || (workRes !== null && resource === workRes);
    if (!matchesTargetResource) return false;
    return actions.some((a) => a === "share" || a === "process" || a === "publish");
  }

  private async resolveLiveParticipantConsentSummaries(
    sys: ActorContext,
    participantIds: readonly string[],
    nowMs: number,
    assetTarget?: {
      readonly sourceRawAssetId: string | null;
      readonly upstreamWorkId: string | null;
      readonly layer: B11AssetLayer;
      readonly derivedKind?: B11DerivedItemKind | null | undefined;
      readonly upstreamRefId?: string | null | undefined;
    },
  ): Promise<readonly B11ParticipantConsentSummary[]> {
    const summaries: B11ParticipantConsentSummary[] = [];
    for (const pid of participantIds) {
      const consents: readonly ConsentRecord[] = await this.runtime.listConsents(sys, pid);
      let ownerActorId = "";
      let minorStatus: "adult" | "minor" = "adult";
      let verifiedGuardianActorId: string | null = null;
      const activeSelfPurposes = new Set<string>();
      const activeGuardianPurposes = new Set<string>();

      for (const c of consents) {
        if (c.isMinor) {
          minorStatus = "minor";
        }
        const notExpired =
          c.expiresAt === null || (Number.isFinite(Date.parse(c.expiresAt)) && Date.parse(c.expiresAt) > nowMs);
        if (c.grantorCapacity === "self" && ownerActorId === "") {
          ownerActorId = c.grantorActorId;
        }
        if (c.grantorCapacity === "guardian" && ownerActorId === "") {
          ownerActorId = c.grantorActorId;
        }
        if (c.status === "active" && notExpired) {
          const scopeMatches = assetTarget === undefined || this.consentScopeMatchesAsset(c, assetTarget);
          if (c.grantorCapacity === "self") {
            ownerActorId = c.grantorActorId;
            if (scopeMatches) {
              activeSelfPurposes.add(c.purpose);
            }
          } else if (c.grantorCapacity === "guardian") {
            if (scopeMatches) {
              verifiedGuardianActorId = c.grantorActorId;
              activeGuardianPurposes.add(c.purpose);
            } else if (verifiedGuardianActorId === null && assetTarget === undefined) {
              verifiedGuardianActorId = c.grantorActorId;
            }
          }
        }
      }

      summaries.push(
        Object.freeze({
          participantId: pid,
          ownerActorId,
          minorStatus,
          activeSelfPurposes: Object.freeze([...activeSelfPurposes]),
          activeGuardianPurposes: Object.freeze([...activeGuardianPurposes]),
          verifiedGuardianActorId,
        }),
      );
    }
    return Object.freeze(summaries);
  }

  private signDownloadToken(input: {
    readonly downloadSigningSecretHex: string;
    readonly tenantId: string;
    readonly assetId: string;
    readonly actorId: string;
    readonly contentSha256: string;
    readonly expSec: number;
  }): string {
    return createHmac("sha256", input.downloadSigningSecretHex)
      .update(
        `ltm.b11.dl-sig.v1|${input.tenantId}|${input.assetId}|${input.actorId}|${input.contentSha256}|${input.expSec}`,
        "utf8",
      )
      .digest("hex");
  }

  // =========================================================================
  // 1. Server-Governed Verified Account Email & Storage Plan Entitlements
  // =========================================================================

  async bindVerifiedAccountEmail(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11VerifiedEmailRecord; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const now = this.clock();
    const canBind =
      isServiceAccount(actor) ||
      actor.roles.includes("platform_admin") ||
      actor.roles.includes("support_agent");
    if (!canBind) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Verified account email binding requires service_account, platform_admin, or support_agent",
      );
    }
    if (!isServiceAccount(actor)) {
      assertFreshHumanStepUp(actor, now, "Verified account email binding");
    }

    const obj = asPlainObject(rawBody, "bindVerifiedEmailBody");
    assertB11ClosedObjectKeys(
      obj,
      ["subjectActorId", "verifiedEmail", "verifiedAgeStatus", "caseTicketId", "reason"],
      "bindVerifiedEmailBody",
    );
    const subjectActorId = requireB11Identifier(obj.subjectActorId, "subjectActorId");
    const verifiedAgeStatus: "adult" | "minor" =
      obj.verifiedAgeStatus === undefined
        ? "adult"
        : obj.verifiedAgeStatus === "adult" || obj.verifiedAgeStatus === "minor"
          ? obj.verifiedAgeStatus
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "verifiedAgeStatus must be 'adult' or 'minor'");
            })();
    if (!isServiceAccount(actor)) {
      requireB11Identifier(obj.caseTicketId, "caseTicketId");
      requireB11SafeText(obj.reason, "reason", 200);
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    const secrets = await this.ensureTenantSecrets(sys, now.toISOString());
    const hashed = normalizeAndHashB11Email(obj.verifiedEmail, secrets.inviteSecretHex);

    return this.runIdempotentAction(
      actor,
      "b11.bindVerifiedAccountEmail",
      idempotencyKey,
      { subjectActorId, emailPepperMacHex: hashed.emailPepperMacHex, verifiedAgeStatus },
      async () => {
        const nowIso = this.clock().toISOString();
        const record: B11VerifiedEmailRecord = Object.freeze({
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
          B11_VERIFIED_EMAILS_COLLECTION,
          subjectActorId,
        );
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B11_VERIFIED_EMAILS_COLLECTION,
            id: subjectActorId,
            processingPurpose: "family_library",
            ownerActorId: subjectActorId,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b11-vemail-create:${subjectActorId}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B11_VERIFIED_EMAILS_COLLECTION,
            id: subjectActorId,
            expectedVersion: existing.version,
            data: record as unknown as JsonObject,
            idempotencyKey: `b11-vemail-upd:${subjectActorId}:v${existing.version}`,
          });
        }
        await this.runtime.appendAudit(sys, {
          action: "library.b11.verified_email_bound",
          resourceType: B11_VERIFIED_EMAILS_COLLECTION,
          resourceId: subjectActorId,
          details: {
            actorId: actor.actorId,
            actorRoles: [...actor.roles],
            subjectActorId,
            maskedEmailHint: hashed.maskedEmailHint,
          },
        });
        return record;
      },
    );
  }

  async upsertStorageEntitlement(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11StorageEntitlementRecord; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const now = this.clock();
    const canManage =
      isServiceAccount(actor) ||
      actor.roles.includes("platform_admin") ||
      actor.roles.includes("finance_operator");
    if (!canManage) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only service_account, platform_admin, or finance_operator may provision B11 storage entitlements",
      );
    }
    if (!isServiceAccount(actor)) {
      assertFreshHumanStepUp(actor, now, "B11 storage plan entitlement provisioning");
    }

    const obj = asPlainObject(rawBody, "storageEntitlementBody");
    assertB11ClosedObjectKeys(
      obj,
      ["libraryScopeId", "planTier", "expiresAt", "caseTicketId", "reason"],
      "storageEntitlementBody",
    );
    const parsedScope = parseLibraryScopeId(obj.libraryScopeId);
    const planTier = parseB11StoragePlanTier(obj.planTier);
    let expiresAt: string | null = null;
    if (obj.expiresAt !== undefined && obj.expiresAt !== null) {
      const expMs = typeof obj.expiresAt === "string" ? Date.parse(obj.expiresAt) : NaN;
      if (!Number.isFinite(expMs)) {
        throw new DomainError("VALIDATION_FAILED", "expiresAt must be a valid ISO-8601 timestamp");
      }
      expiresAt = new Date(expMs).toISOString();
    }
    let caseTicketId: string | null = null;
    let reason: string | null = null;
    if (!isServiceAccount(actor)) {
      caseTicketId = requireB11Identifier(obj.caseTicketId, "caseTicketId");
      reason = requireB11SafeText(obj.reason, "reason", 200);
    }

    return this.runIdempotentAction(
      actor,
      "b11.upsertStorageEntitlement",
      idempotencyKey,
      { libraryScopeId: parsedScope.libraryScopeId, planTier, expiresAt, caseTicketId, reason },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const nowIso = this.clock().toISOString();
        const record: B11StorageEntitlementRecord = Object.freeze({
          libraryScopeId: parsedScope.libraryScopeId,
          tenantId: actor.tenantId,
          planTier,
          expiresAt,
          updatedByActorId: actor.actorId,
          caseTicketId,
          updatedAt: nowIso,
        });
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_STORAGE_ENTITLEMENTS_COLLECTION,
          parsedScope.libraryScopeId,
        );
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B11_STORAGE_ENTITLEMENTS_COLLECTION,
            id: parsedScope.libraryScopeId,
            processingPurpose: "family_library",
            ownerActorId: parsedScope.scopeKind === "personal" ? parsedScope.targetId : null,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b11-ent-create:${parsedScope.libraryScopeId}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B11_STORAGE_ENTITLEMENTS_COLLECTION,
            id: parsedScope.libraryScopeId,
            expectedVersion: existing.version,
            data: record as unknown as JsonObject,
            idempotencyKey: `b11-ent-upd:${parsedScope.libraryScopeId}:v${existing.version}`,
          });
        }
        await this.runtime.appendAudit(sys, {
          action: "library.b11.storage_entitlement_upserted",
          resourceType: B11_STORAGE_ENTITLEMENTS_COLLECTION,
          resourceId: parsedScope.libraryScopeId,
          details: {
            actorId: actor.actorId,
            actorRoles: [...actor.roles],
            libraryScopeId: parsedScope.libraryScopeId,
            planTier,
            expiresAt,
            caseTicketId,
            reason,
          },
        });
        return record;
      },
    );
  }

  // =========================================================================
  // 2. B11-R02 & Negative Case 1: Household Spaces & Email-Bound Invitations
  // =========================================================================

  async createHouseholdSpace(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11HouseholdRecord; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    if (!hasAnyRole(actor, SUBJECT_ROLES)) {
      throw new DomainError("AUTH_FORBIDDEN", "Only consumer/subject roles may create a household space");
    }
    const obj = asPlainObject(rawBody, "createHouseholdBody");
    assertB11ClosedObjectKeys(
      obj,
      ["householdId", "name", "policyVersion"],
      "createHouseholdBody",
    );
    const householdId =
      obj.householdId === undefined
        ? `b11hh_${randomUUID().replace(/-/g, "")}`
        : requireB11Identifier(obj.householdId, "householdId");
    const name = requireB11SafeText(obj.name, "name", 100);
    const policyVersion = parseB11PolicyVersion(obj.policyVersion);

    return this.runIdempotentAction(
      actor,
      "b11.createHouseholdSpace",
      idempotencyKey,
      { householdId: obj.householdId ?? null, name, policyVersion },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const creatorVerifiedEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_VERIFIED_EMAILS_COLLECTION,
          actor.actorId,
        );
        if (
          creatorVerifiedEnv !== undefined &&
          (creatorVerifiedEnv.data as unknown as B11VerifiedEmailRecord).verifiedAgeStatus === "minor"
        ) {
          throw new DomainError("AUTH_FORBIDDEN", "Minor accounts cannot create or administer a household space");
        }
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_HOUSEHOLDS_COLLECTION,
          householdId,
        );
        if (existing !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Household '${householdId}' already exists`);
        }

        const nowIso = this.clock().toISOString();
        const scopeId = householdLibraryScopeId(householdId);
        const record: B11HouseholdRecord = Object.freeze({
          householdId,
          libraryScopeId: scopeId,
          tenantId: actor.tenantId,
          name,
          status: "active",
          createdByActorId: actor.actorId,
          members: Object.freeze([
            Object.freeze({
              actorId: actor.actorId,
              role: "household_admin",
              isAdult: true,
              joinedAtIso: nowIso,
              status: "active",
            }),
          ]),
          policyVersion,
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B11_HOUSEHOLDS_COLLECTION,
          id: householdId,
          processingPurpose: "family_library",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b11-hh-create:${householdId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "library.b11.household_created",
          resourceType: B11_HOUSEHOLDS_COLLECTION,
          resourceId: householdId,
          details: {
            actorId: actor.actorId,
            libraryScopeId: scopeId,
            policyVersion,
          },
        });
        return record;
      },
    );
  }

  async getHouseholdSpace(actor: ActorContext, householdIdRaw: unknown): Promise<B11HouseholdRecord> {
    assertAuthenticatedB11Actor(actor);
    const householdId = requireB11Identifier(householdIdRaw, "householdId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const resolved = await this.resolveScopeMembership(
      sys,
      actor,
      householdLibraryScopeId(householdId),
      "read",
    );
    return resolved.household!;
  }

  async sendHouseholdInvitation(
    actor: ActorContext,
    householdIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly invitation: B11InvitationOwnerView;
      readonly inviteToken: string;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB11Actor(actor);
    const householdId = requireB11Identifier(householdIdRaw, "householdId");
    const obj = asPlainObject(rawBody, "sendInvitationBody");
    assertB11ClosedObjectKeys(
      obj,
      ["invitationId", "inviteeEmail", "role", "ttlSeconds"],
      "sendInvitationBody",
    );
    const invitationId =
      obj.invitationId === undefined
        ? `b11inv_${randomUUID().replace(/-/g, "")}`
        : requireB11Identifier(obj.invitationId, "invitationId");
    const role = parseB11HouseholdRole(obj.role);
    const ttlSeconds = obj.ttlSeconds === undefined ? 7 * 24 * 3600 : obj.ttlSeconds;
    if (
      typeof ttlSeconds !== "number" ||
      !Number.isSafeInteger(ttlSeconds) ||
      ttlSeconds < 60 ||
      ttlSeconds > 14 * 24 * 3600
    ) {
      throw new DomainError("VALIDATION_FAILED", "ttlSeconds must be an integer between 60 and 1209600");
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    const secrets = await this.ensureTenantSecrets(sys, this.clock().toISOString());
    const emailCheck = normalizeAndHashB11Email(obj.inviteeEmail, secrets.inviteSecretHex);

    return this.runIdempotentAction(
      actor,
      `b11.sendHouseholdInvitation:${householdId}`,
      idempotencyKey,
      {
        invitationId: obj.invitationId ?? null,
        householdId,
        emailPepperMacHex: emailCheck.emailPepperMacHex,
        role,
        ttlSeconds,
      },
      async () => {
        const now = this.clock();
        const nowIso = now.toISOString();
        const membership = await this.resolveScopeMembership(
          sys,
          actor,
          householdLibraryScopeId(householdId),
          "admin",
        );
        const hh = membership.household!;
        if (hh.status !== "active") {
          throw new DomainError("VERSION_CONFLICT", `Household '${householdId}' is not active`);
        }

        const ent = await this.loadEntitlementRecord(sys, hh.libraryScopeId);
        let effectiveTier = ent.planTier;
        if (ent.expiresAtIso !== null && Date.parse(ent.expiresAtIso) <= now.getTime()) {
          effectiveTier = "free";
        }
        const planSpec = B11_STORAGE_PLAN_TABLE[effectiveTier];
        if (!planSpec.householdCollaborationAllowed || membership.activeMemberActorIds.length >= planSpec.maxHouseholdMembers) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Household storage plan '${effectiveTier}' does not allow additional members (max ${planSpec.maxHouseholdMembers})`,
            { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
          );
        }

        const existingInv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_INVITATIONS_COLLECTION,
          invitationId,
        );
        if (existingInv !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Invitation '${invitationId}' already exists`);
        }

        const expiresAtIso = new Date(now.getTime() + ttlSeconds * 1_000).toISOString();
        const minted = mintB11HouseholdInvitationToken({
          tenantId: actor.tenantId,
          householdId,
          invitationId,
          inviteeEmail: String(obj.inviteeEmail),
          role,
          expiresAtIso,
          tenantInviteSecretHex: secrets.inviteSecretHex,
        });

        const stored: StoredB11InvitationRecord = Object.freeze({
          invitationId,
          householdId,
          tenantId: actor.tenantId,
          invitedByActorId: actor.actorId,
          maskedEmailHint: minted.maskedEmailHint,
          role,
          status: "pending",
          acceptedByActorId: null,
          tokenLookupId: minted.tokenLookupId,
          tokenMacHex: minted.tokenMacHex,
          inviteeEmailMacHex: minted.inviteeEmailMacHex,
          expiresAt: expiresAtIso,
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B11_INVITATIONS_COLLECTION,
          id: invitationId,
          processingPurpose: "family_library",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: stored as unknown as JsonObject,
          idempotencyKey: `b11-inv-create:${invitationId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "library.b11.household_invitation_sent",
          resourceType: B11_INVITATIONS_COLLECTION,
          resourceId: invitationId,
          details: {
            actorId: actor.actorId,
            householdId,
            role,
            maskedEmailHint: minted.maskedEmailHint,
            expiresAt: expiresAtIso,
          },
        });

        return {
          invitation: projectInvitationForOwner(stored),
          inviteToken: minted.rawInviteToken,
        };
      },
    );
  }

  async revokeHouseholdInvitation(
    actor: ActorContext,
    householdIdRaw: unknown,
    invitationIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11InvitationOwnerView; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const householdId = requireB11Identifier(householdIdRaw, "householdId");
    const invitationId = requireB11Identifier(invitationIdRaw, "invitationId");
    const obj = asPlainObject(rawBody ?? {}, "revokeInvitationBody");
    assertB11ClosedObjectKeys(obj, ["reason"], "revokeInvitationBody");
    const reason =
      obj.reason === undefined ? "misaddressed_or_cancelled" : requireB11SafeText(obj.reason, "reason", 200);

    return this.runIdempotentAction(
      actor,
      `b11.revokeHouseholdInvitation:${invitationId}`,
      idempotencyKey,
      { householdId, invitationId, reason },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        await this.resolveScopeMembership(sys, actor, householdLibraryScopeId(householdId), "admin");
        const invEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_INVITATIONS_COLLECTION,
          invitationId,
        );
        if (invEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Invitation '${invitationId}' was not found`);
        }
        const stored = invEnv.data as unknown as StoredB11InvitationRecord;
        if (stored.householdId !== householdId) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Invitation '${invitationId}' was not found in household`);
        }
        if (stored.status === "accepted") {
          throw new DomainError("VERSION_CONFLICT", "Accepted invitation cannot be revoked; remove member instead");
        }
        const nowIso = this.clock().toISOString();
        const updatedStored: StoredB11InvitationRecord = {
          ...stored,
          status: "revoked",
          updatedAt: nowIso,
        };
        await this.runtime.updateRecord(sys, {
          collection: B11_INVITATIONS_COLLECTION,
          id: invitationId,
          expectedVersion: invEnv.version,
          data: updatedStored as unknown as JsonObject,
          idempotencyKey: `b11-inv-rev:${invitationId}:v${invEnv.version}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "library.b11.household_invitation_revoked",
          resourceType: B11_INVITATIONS_COLLECTION,
          resourceId: invitationId,
          details: { actorId: actor.actorId, householdId, reason },
        });
        return projectInvitationForOwner(updatedStored);
      },
    );
  }

  async acceptHouseholdInvitation(
    actor: ActorContext,
    householdIdRaw: unknown,
    invitationIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11HouseholdRecord; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    if (!hasAnyRole(actor, SUBJECT_ROLES)) {
      throw new DomainError("AUTH_FORBIDDEN", "Only consumer/subject accounts can accept household invitations");
    }
    const householdId = requireB11Identifier(householdIdRaw, "householdId");
    const invitationId = requireB11Identifier(invitationIdRaw, "invitationId");
    const obj = asPlainObject(rawBody, "acceptInvitationBody");
    assertB11ClosedObjectKeys(
      obj,
      ["inviteToken", "isAdult"],
      "acceptInvitationBody",
    );
    if (obj.isAdult !== undefined && typeof obj.isAdult !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "isAdult must be a boolean");
    }
    const requestedAdultAssertion = obj.isAdult;

    return this.runIdempotentAction(
      actor,
      `b11.acceptHouseholdInvitation:${invitationId}`,
      idempotencyKey,
      { householdId, invitationId, actorId: actor.actorId, requestedAdultAssertion: requestedAdultAssertion ?? null },
      async () => {
        const now = this.clock();
        const nowIso = now.toISOString();
        const sys = systemActor(actor.tenantId, actor.requestId);
        const secrets = await this.ensureTenantSecrets(sys, nowIso);

        const invEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_INVITATIONS_COLLECTION,
          invitationId,
        );
        if (invEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Invitation '${invitationId}' was not found`);
        }
        const storedInv = invEnv.data as unknown as StoredB11InvitationRecord;
        if (storedInv.householdId !== householdId) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Invitation '${invitationId}' was not found`);
        }

        // Load server-verified email record for `actor.actorId` (never trust caller-supplied email!)
        const verifiedEmailEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_VERIFIED_EMAILS_COLLECTION,
          actor.actorId,
        );
        if (verifiedEmailEnv === undefined) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Account must have a server-verified email before accepting a household invitation",
            { details: { catalogCode: "VERIFIED_EMAIL_REQUIRED" } },
          );
        }
        const verifiedEmailRec = verifiedEmailEnv.data as unknown as B11VerifiedEmailRecord;
        const serverVerifiedAdult = (verifiedEmailRec.verifiedAgeStatus ?? "adult") === "adult";
        if (requestedAdultAssertion === true && !serverVerifiedAdult) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Client cannot assert adult status for a server-verified minor account",
          );
        }
        const isAdult = serverVerifiedAdult && (requestedAdultAssertion === undefined ? true : requestedAdultAssertion);

        // Constant-time verification of token MAC, revocation/expiry state, and server-verified email MAC!
        if (typeof obj.inviteToken !== "string") {
          throw new DomainError("VALIDATION_FAILED", "inviteToken must be a string");
        }
        // Check status & token MAC + verified email MAC
        const parts = obj.inviteToken.trim().split(".");
        if (parts.length !== 3 || parts[0] !== "b11inv" || parts[1] !== invitationId) {
          throw new DomainError("AUTH_FORBIDDEN", "Invalid household invitation token", {
            details: { catalogCode: "INVITATION_TOKEN_INVALID" },
          });
        }
        if (storedInv.status === "revoked") {
          throw new DomainError("EVIDENCE_EXPIRED", "This household invitation was revoked", {
            httpStatus: 410,
            details: { catalogCode: "INVITATION_REVOKED" },
          });
        }
        if (storedInv.status !== "pending") {
          throw new DomainError("VERSION_CONFLICT", `Invitation is already '${storedInv.status}'`);
        }
        if (Date.parse(storedInv.expiresAt) <= now.getTime()) {
          throw new DomainError("EVIDENCE_EXPIRED", "Household invitation has expired", {
            httpStatus: 410,
            details: { catalogCode: "INVITATION_EXPIRED" },
          });
        }
        const computedMac = createHmac("sha256", secrets.inviteSecretHex)
          .update(
            `ltm.b11.inv-mac.v1|${actor.tenantId}|${householdId}|${invitationId}|${storedInv.inviteeEmailMacHex}|${storedInv.role}|${storedInv.expiresAt}|${parts[2]!}`,
            "utf8",
          )
          .digest("hex");
        if (!timingSafeEqual(Buffer.from(computedMac, "hex"), Buffer.from(storedInv.tokenMacHex, "hex"))) {
          throw new DomainError("AUTH_FORBIDDEN", "Invalid household invitation token signature", {
            details: { catalogCode: "INVITATION_TOKEN_INVALID" },
          });
        }
        if (
          !timingSafeEqual(
            Buffer.from(verifiedEmailRec.emailPepperMacHex, "hex"),
            Buffer.from(storedInv.inviteeEmailMacHex, "hex"),
          )
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Household invitation email does not match the authenticated account's verified email",
            { details: { catalogCode: "INVITATION_EMAIL_MISMATCH" } },
          );
        }
        // Keep engine helper exercised against synthetic verification when needed
        void verifyB11HouseholdInvitationAcceptance;

        for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
          const hhEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B11_HOUSEHOLDS_COLLECTION,
            householdId,
          );
          if (hhEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Household '${householdId}' was not found`);
          }
          const hh = hhEnv.data as unknown as B11HouseholdRecord;
          if (hh.status !== "active") {
            throw new DomainError("VERSION_CONFLICT", `Household '${householdId}' is not active`);
          }
          if (!isAdult && storedInv.role === "household_admin") {
            throw new DomainError("AUTH_FORBIDDEN", "Minor accounts cannot hold 'household_admin' role");
          }

          const existingActive = hh.members.find((m) => m.actorId === actor.actorId && m.status === "active");
          if (existingActive !== undefined) {
            throw new DomainError("VERSION_CONFLICT", "Account is already an active member of this household");
          }

          const ent = await this.loadEntitlementRecord(sys, hh.libraryScopeId);
          const effectiveTier: B11StoragePlanTier =
            ent.expiresAtIso !== null && Date.parse(ent.expiresAtIso) <= now.getTime()
              ? "free"
              : ent.planTier;
          const planSpec = B11_STORAGE_PLAN_TABLE[effectiveTier];
          const activeMemberCount = hh.members.filter((m) => m.status === "active").length;
          if (!planSpec.householdCollaborationAllowed || activeMemberCount >= planSpec.maxHouseholdMembers) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Household storage plan '${effectiveTier}' has reached its maximum member capacity (${planSpec.maxHouseholdMembers})`,
              { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
            );
          }

          const nextMembers: B11HouseholdMemberEntry[] = [
            ...hh.members.filter((m) => m.actorId !== actor.actorId),
            {
              actorId: actor.actorId,
              role: storedInv.role,
              isAdult,
              joinedAtIso: nowIso,
              status: "active",
            },
          ];

          const updatedHh: B11HouseholdRecord = Object.freeze({
            ...hh,
            members: Object.freeze(nextMembers),
            updatedAt: nowIso,
          });

          try {
            const hhUpdated = await this.runtime.updateRecord(sys, {
              collection: B11_HOUSEHOLDS_COLLECTION,
              id: householdId,
              expectedVersion: hhEnv.version,
              data: updatedHh as unknown as JsonObject,
              idempotencyKey: `b11-hh-join:${householdId}:v${hhEnv.version}:${invitationId}`,
            });
            if (hhUpdated.replayed) continue;

            const updatedInv: StoredB11InvitationRecord = {
              ...storedInv,
              status: "accepted",
              acceptedByActorId: actor.actorId,
              updatedAt: nowIso,
            };
            await this.runtime.updateRecord(sys, {
              collection: B11_INVITATIONS_COLLECTION,
              id: invitationId,
              expectedVersion: invEnv.version,
              data: updatedInv as unknown as JsonObject,
              idempotencyKey: `b11-inv-acc:${invitationId}:v${invEnv.version}`,
            });

            await this.runtime.appendAudit(sys, {
              action: "library.b11.household_invitation_accepted",
              resourceType: B11_HOUSEHOLDS_COLLECTION,
              resourceId: householdId,
              details: {
                actorId: actor.actorId,
                invitationId,
                assignedRole: storedInv.role,
              },
            });

            return updatedHh;
          } catch (err) {
            if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
              continue;
            }
            throw err;
          }
        }
        throw new DomainError("VERSION_CONFLICT", "Concurrent household join conflict; retry", { retryable: true });
      },
    );
  }

  // =========================================================================
  // 3. B11-R01, B11-R02, B11-R04 & Constraint 2: Explicit Aliases, Layered Assets, Albums & Dedup/Quota
  // =========================================================================

  async upsertPersonAlias(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11ValidatedPersonAlias; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const validated = validateB11ExplicitPersonAlias(rawBody);
    const sys = systemActor(actor.tenantId, actor.requestId);
    await this.resolveScopeMembership(sys, actor, validated.libraryScopeId, "curate");

    // Verify live B04 self or guardian consent ownership for participantId — never allow unilateral uploader merge!
    const nowMs = this.clock().getTime();
    const summaries = await this.resolveLiveParticipantConsentSummaries(sys, [validated.participantId], nowMs);
    const summary = summaries[0]!;
    const actorAuthorizedForParticipant =
      isServiceAccount(actor) ||
      summary.ownerActorId === actor.actorId ||
      summary.verifiedGuardianActorId === actor.actorId;
    if (!actorAuthorizedForParticipant) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Actor '${actor.actorId}' cannot unilaterally bind or merge identity alias for participant '${validated.participantId}' without participant or verified guardian authority`,
        { details: { catalogCode: "IMPLICIT_IDENTITY_MERGE_FORBIDDEN" } },
      );
    }

    return this.runIdempotentAction(
      actor,
      "b11.upsertPersonAlias",
      idempotencyKey,
      validated,
      async () => {
        const recordKey = `${validated.libraryScopeId}:${validated.aliasId}`;
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_PERSON_ALIASES_COLLECTION,
          recordKey,
        );
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B11_PERSON_ALIASES_COLLECTION,
            id: recordKey,
            processingPurpose: "family_library",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: validated as unknown as JsonObject,
            idempotencyKey: `b11-alias-create:${recordKey}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B11_PERSON_ALIASES_COLLECTION,
            id: recordKey,
            expectedVersion: existing.version,
            data: validated as unknown as JsonObject,
            idempotencyKey: `b11-alias-upd:${recordKey}:v${existing.version}`,
          });
        }
        await this.runtime.appendAudit(sys, {
          action: "library.b11.person_alias_upserted",
          resourceType: B11_PERSON_ALIASES_COLLECTION,
          resourceId: recordKey,
          details: {
            actorId: actor.actorId,
            libraryScopeId: validated.libraryScopeId,
            participantId: validated.participantId,
          },
        });
        return validated;
      },
    );
  }

  async registerLibraryAsset(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly asset: B11AssetRecordProjectionInput;
      readonly deduplicatedHit: boolean;
      readonly quota: B11QuotaSummary;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB11Actor(actor);
    const obj = asPlainObject(rawBody, "registerLibraryAssetBody");
    assertB11ClosedObjectKeys(
      obj,
      [
        "assetId",
        "libraryScopeId",
        "layer",
        "derivedKind",
        "upstreamRefId",
        "title",
        "projectId",
        "versionNumber",
        "byteLength",
      ],
      "registerLibraryAssetBody",
    );

    const assetId =
      obj.assetId === undefined
        ? `b11ast_${randomUUID().replace(/-/g, "")}`
        : requireB11Identifier(obj.assetId, "assetId");
    const libraryScopeId =
      obj.libraryScopeId === undefined
        ? personalLibraryScopeId(actor.actorId)
        : requireB11Identifier(obj.libraryScopeId, "libraryScopeId");
    if (typeof obj.layer !== "string" || !(B11_ASSET_LAYERS as readonly string[]).includes(obj.layer)) {
      throw new DomainError("VALIDATION_FAILED", `layer must be one of ${B11_ASSET_LAYERS.join(", ")}`);
    }
    const layer = obj.layer as B11AssetLayer;
    let derivedKind: B11DerivedItemKind | null = null;
    if (layer === "derived_work") {
      if (
        typeof obj.derivedKind !== "string" ||
        !(B11_DERIVED_ITEM_KINDS as readonly string[]).includes(obj.derivedKind)
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `derivedKind is required for derived_work and must be one of ${B11_DERIVED_ITEM_KINDS.join(", ")}`,
        );
      }
      derivedKind = obj.derivedKind as B11DerivedItemKind;
    } else if (obj.derivedKind !== undefined && obj.derivedKind !== null) {
      throw new DomainError("VALIDATION_FAILED", "derivedKind must be omitted or null for raw_media");
    }

    const upstreamRefId = requireB11Identifier(obj.upstreamRefId, "upstreamRefId");
    const title = requireB11SafeText(obj.title, "title", 120);
    const projectId =
      obj.projectId === undefined || obj.projectId === null
        ? null
        : requireB11Identifier(obj.projectId, "projectId");
    const versionNumber = obj.versionNumber === undefined ? 1 : obj.versionNumber;
    if (typeof versionNumber !== "number" || !Number.isSafeInteger(versionNumber) || versionNumber < 1 || versionNumber > 10_000) {
      throw new DomainError("VALIDATION_FAILED", "versionNumber must be an integer 1..10000");
    }
    if (
      obj.byteLength !== undefined &&
      (typeof obj.byteLength !== "number" ||
        !Number.isSafeInteger(obj.byteLength) ||
        obj.byteLength < 1 ||
        obj.byteLength > 20 * 1024 * 1024 * 1024)
    ) {
      throw new DomainError("VALIDATION_FAILED", "byteLength must be a positive safe integer");
    }
    const requestedByteLength = obj.byteLength as number | undefined;

    return this.runIdempotentAction(
      actor,
      "b11.registerLibraryAsset",
      idempotencyKey,
      {
        assetId: obj.assetId ?? null,
        libraryScopeId,
        layer,
        derivedKind,
        upstreamRefId,
        title,
        projectId,
        versionNumber,
        byteLength: requestedByteLength ?? null,
      },
      async () => {
        const now = this.clock();
        const nowIso = now.toISOString();
        const sys = systemActor(actor.tenantId, actor.requestId);
        const scopeInfo = await this.resolveScopeMembership(sys, actor, libraryScopeId, "curate");

        const preExisting = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_ASSETS_COLLECTION,
          assetId,
        );
        if (preExisting !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Library asset '${assetId}' already exists`);
        }

        // Verify live upstream raw intake (B07/B05) or certified derived work (B17/B10) — never trust client contentSha256/participantIds!
        let participantIds: readonly string[] = [];
        let contentSha256 = "";
        let sourceRawAssetId: string | null = null;
        let upstreamWorkId: string | null = null;
        let upstreamVerifiedBytes: number | null = null;
        let containsMinor = false;

        if (layer === "raw_media") {
          const intakeEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            MEDIA_INTAKE_COLLECTION,
            upstreamRefId,
          );
          if (intakeEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Verified raw media intake '${upstreamRefId}' was not found`);
          }
          if (intakeEnv.ownerActorId !== actor.actorId && !isServiceAccount(actor)) {
            throw new DomainError("AUTH_FORBIDDEN", "Caller is not the owner of raw media intake");
          }
          const delEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            MEDIA_DELETION_RECEIPTS_COLLECTION,
            upstreamRefId,
          );
          if (delEnv !== undefined || intakeEnv.data.malwareState !== "clean") {
            throw new DomainError("EVIDENCE_EXPIRED", "Raw media intake is deleted or blocked", { httpStatus: 410 });
          }
          participantIds = Array.isArray(intakeEnv.data.participantIds)
            ? (intakeEnv.data.participantIds as string[])
            : [];
          contentSha256 =
            typeof intakeEnv.data.canonicalSha256 === "string"
              ? intakeEnv.data.canonicalSha256
              : b11Sha256(`raw:${upstreamRefId}`);
          sourceRawAssetId = upstreamRefId;
          containsMinor = intakeEnv.data.containsMinor === true;
          if (typeof intakeEnv.data.byteLength === "number" && Number.isSafeInteger(intakeEnv.data.byteLength) && intakeEnv.data.byteLength > 0) {
            upstreamVerifiedBytes = intakeEnv.data.byteLength;
          }
        } else if (derivedKind === "export_package") {
          const expEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B10_EXPORTS_COLLECTION,
            upstreamRefId,
          );
          if (expEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `B10 export package '${upstreamRefId}' was not found`);
          }
          const pkg = expEnv.data as unknown as B10ExportPackageRecord;
          if (pkg.ownerActorId !== actor.actorId && !isServiceAccount(actor)) {
            throw new DomainError("AUTH_FORBIDDEN", "Caller is not the owner of B10 export package");
          }
          if (pkg.status !== "active") {
            throw new DomainError("EVIDENCE_EXPIRED", "B10 export package is revoked", { httpStatus: 410 });
          }
          participantIds = pkg.participantIds;
          contentSha256 = pkg.bundle.exportArtifactSha256;
          sourceRawAssetId = pkg.sourceAssetId;
          upstreamWorkId = pkg.workId;
          containsMinor = pkg.containsMinor;
          const maybePkgBytes = (pkg.bundle as unknown as { readonly byteLength?: unknown }).byteLength;
          if (typeof maybePkgBytes === "number" && Number.isSafeInteger(maybePkgBytes) && maybePkgBytes > 0) {
            upstreamVerifiedBytes = maybePkgBytes;
          }
        } else if (derivedKind === "future_self_time_capsule") {
          const narEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            "future-self.b22-narratives",
            upstreamRefId,
          );
          if (narEnv === undefined) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `B22 future-self narrative '${upstreamRefId}' was not found`,
            );
          }
          if (narEnv.data.ownerActorId !== actor.actorId && !isServiceAccount(actor)) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Caller is not the owner of B22 future-self narrative",
            );
          }
          if (narEnv.data.status !== "active") {
            throw new DomainError(
              "EVIDENCE_EXPIRED",
              "B22 future-self narrative has been purged",
              { httpStatus: 410 },
            );
          }
          participantIds =
            typeof narEnv.data.participantId === "string" ? [narEnv.data.participantId] : [];
          contentSha256 =
            typeof narEnv.data.capsuleContentSha256 === "string"
              ? narEnv.data.capsuleContentSha256
              : b11Sha256(`b22-capsule:${upstreamRefId}`);
          containsMinor = narEnv.data.containsMinor === true;
          const maybeNarBytes = narEnv.data.capsuleByteLength;
          if (
            typeof maybeNarBytes === "number" &&
            Number.isSafeInteger(maybeNarBytes) &&
            maybeNarBytes > 0
          ) {
            upstreamVerifiedBytes = maybeNarBytes;
          }
          const linkedProv = narEnv.data.linkedWorkProvenance as
            | { readonly workId?: unknown }
            | null
            | undefined;
          upstreamWorkId =
            linkedProv && typeof linkedProv.workId === "string" ? linkedProv.workId : null;
          if (upstreamWorkId !== null) {
            const certEnv = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B17_CERTIFICATES_COLLECTION,
              upstreamWorkId,
            );
            if (certEnv === undefined || certEnv.data.lifecycleStatus !== "certified_active") {
              throw new DomainError(
                "EVIDENCE_EXPIRED",
                `Linked B17 work '${upstreamWorkId}' is inactive or taken down`,
                { httpStatus: 410 },
              );
            }
            const maybeSourceId = certEnv.data.sourceAssetId;
            if (typeof maybeSourceId === "string" && maybeSourceId.length > 0) {
              const delEnv = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                MEDIA_DELETION_RECEIPTS_COLLECTION,
                maybeSourceId,
              );
              if (delEnv !== undefined) {
                throw new DomainError(
                  "EVIDENCE_EXPIRED",
                  `Source media '${maybeSourceId}' for linked B17 work '${upstreamWorkId}' was erased`,
                  { httpStatus: 410 },
                );
              }
              const intakeEnv = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                MEDIA_INTAKE_COLLECTION,
                maybeSourceId,
              );
              if (intakeEnv !== undefined) {
                if (intakeEnv.data.malwareState !== "clean") {
                  throw new DomainError("EVIDENCE_EXPIRED", "Linked raw media intake is blocked", {
                    httpStatus: 410,
                  });
                }
                sourceRawAssetId = maybeSourceId;
              }
            }
          }
        } else {
          const certEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B17_CERTIFICATES_COLLECTION,
            upstreamRefId,
          );
          if (certEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Certified B17 work '${upstreamRefId}' was not found`);
          }
          const cert = certEnv.data as unknown as B17WorkCertificateRecord;
          if (cert.ownerActorId !== actor.actorId && !isServiceAccount(actor)) {
            throw new DomainError("AUTH_FORBIDDEN", "Caller is not the owner of certified B17 work");
          }
          if (cert.lifecycleStatus !== "certified_active") {
            throw new DomainError("EVIDENCE_EXPIRED", `Certified B17 work is '${cert.lifecycleStatus}'`, {
              httpStatus: 410,
            });
          }
          participantIds = cert.participantIds;
          contentSha256 = cert.outputSha256;
          sourceRawAssetId = cert.sourceAssetId;
          upstreamWorkId = upstreamRefId;
          containsMinor = cert.containsMinor;
          const maybeCertBytes = (cert as unknown as { readonly byteLength?: unknown }).byteLength;
          if (typeof maybeCertBytes === "number" && Number.isSafeInteger(maybeCertBytes) && maybeCertBytes > 0) {
            upstreamVerifiedBytes = maybeCertBytes;
          }
        }

        if (upstreamVerifiedBytes !== null) {
          if (requestedByteLength !== undefined && requestedByteLength !== upstreamVerifiedBytes) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `Supplied byteLength (${requestedByteLength}) does not match upstream verified artifact byteLength (${upstreamVerifiedBytes})`,
            );
          }
        } else if (requestedByteLength === undefined) {
          throw new DomainError("VALIDATION_FAILED", "byteLength must be a positive safe integer");
        }
        const byteLength = upstreamVerifiedBytes ?? requestedByteLength!;

        // Verify live asset-scoped B04 participant consents at registration time
        if (participantIds.length === 0) {
          throw new DomainError("CONSENT_REQUIRED", "Asset must bind at least one consented participant");
        }
        const regConsentSummaries = await this.resolveLiveParticipantConsentSummaries(
          sys,
          participantIds,
          now.getTime(),
          { sourceRawAssetId, upstreamWorkId, layer, derivedKind, upstreamRefId },
        );
        for (const pSum of regConsentSummaries) {
          if (derivedKind === "future_self_time_capsule") {
            const hasActiveNarrative =
              pSum.activeSelfPurposes.includes("future_self_narrative") ||
              pSum.activeGuardianPurposes.includes("future_self_narrative");
            const hasActiveLibrary =
              pSum.activeSelfPurposes.includes("family_library") ||
              pSum.activeGuardianPurposes.includes("family_library");
            if (!hasActiveNarrative || !hasActiveLibrary) {
              throw new DomainError(
                "CONSENT_REQUIRED",
                `Participant '${pSum.participantId}' requires active B04 'future_self_narrative' and 'family_library' consents to archive a B22 time capsule`,
              );
            }
          } else {
            const hasActiveTransform =
              pSum.activeSelfPurposes.includes("age_transformation") ||
              pSum.activeGuardianPurposes.includes("age_transformation");
            if (!hasActiveTransform) {
              throw new DomainError(
                "CONSENT_REQUIRED",
                `Participant '${pSum.participantId}' does not have active scoped age_transformation consent for this asset`,
              );
            }
            if (
              scopeInfo.scopeKind === "household" &&
              pSum.ownerActorId !== actor.actorId &&
              pSum.verifiedGuardianActorId !== actor.actorId
            ) {
              const hasActiveShare =
                pSum.activeSelfPurposes.includes("sharing") ||
                pSum.activeSelfPurposes.includes("family_library") ||
                pSum.activeGuardianPurposes.includes("sharing") ||
                pSum.activeGuardianPurposes.includes("family_library");
              if (!hasActiveShare) {
                throw new DomainError(
                  "CONSENT_REQUIRED",
                  `Participant '${pSum.participantId}' does not have active scoped sharing or family_library consent for household storage`,
                );
              }
            }
          }
        }

        const secrets = await this.ensureTenantSecrets(sys, nowIso);
        const dedupKey = computeB11TenantScopedDedupKey({
          tenantDedupSecretHex: secrets.dedupSecretHex,
          tenantId: actor.tenantId,
          libraryScopeId,
          layer,
          contentSha256,
        });

        const existingScopeEnvs = await this.loadAssetsInScope(sys, libraryScopeId);
        const existingSameDedup = existingScopeEnvs
          .map((e) => e.data as unknown as StoredB11AssetRecord)
          .find((s) => s.dedupKey === dedupKey && s.lifecycleState !== "deleted");
        if (existingSameDedup !== undefined && existingSameDedup.byteLength !== byteLength) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Supplied byteLength (${byteLength}) conflicts with existing deduplicated content byteLength (${existingSameDedup.byteLength})`,
          );
        }

        const preQuota = await this.computeScopeQuotaSummary(sys, libraryScopeId, existingScopeEnvs, nowIso);
        const deduplicatedHit = existingScopeEnvs.some((env) => {
          const s = env.data as unknown as StoredB11AssetRecord;
          return (
            s.dedupKey === dedupKey &&
            (s.lifecycleState === "active" || s.lifecycleState === "deletion_conflict_frozen")
          );
        });

        evaluateB11QuotaMutationAdmission({
          quotaSummary: preQuota,
          operation: "register_active",
          incomingPhysicalBytesDelta: byteLength,
          isDeduplicatedHit: deduplicatedHit,
          targetAssetHasActivePaidPrintOrder: false,
        });

        const planSpec = B11_STORAGE_PLAN_TABLE[preQuota.verifiedPlanTier];
        if (scopeInfo.scopeKind === "household" && !planSpec.householdCollaborationAllowed) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Household storage plan '${preQuota.verifiedPlanTier}' does not allow household library collaboration; upgrade storage plan first`,
            { httpStatus: 422, details: { catalogCode: "QUOTA_EXCEEDED" } },
          );
        }
        const activeRetentionUntil = new Date(
          now.getTime() + planSpec.activeRetentionDays * 24 * 3600 * 1_000,
        ).toISOString();
        const archiveRetentionUntil = new Date(
          now.getTime() + planSpec.archiveRetentionDays * 24 * 3600 * 1_000,
        ).toISOString();

        const stored: StoredB11AssetRecord = Object.freeze({
          assetId,
          tenantId: actor.tenantId,
          libraryScopeId,
          scopeKind: scopeInfo.scopeKind,
          layer,
          derivedKind,
          upstreamRefId,
          upstreamWorkId,
          title,
          ownerActorId: actor.actorId,
          uploaderActorId: actor.actorId,
          participantIds: Object.freeze([...participantIds]),
          projectId,
          sourceRawAssetId,
          versionNumber,
          byteLength,
          dedupKey,
          contentSha256,
          revokedGuardianActorIds: Object.freeze([]),
          externalRedistributionRestricted: false,
          lifecycleState: "active",
          purposes: Object.freeze(
            derivedKind === "future_self_time_capsule"
              ? ["future_self_narrative", "family_library"]
              : scopeInfo.scopeKind === "household"
                ? ["age_transformation", "family_library"]
                : ["age_transformation"],
          ),
          albumIds: Object.freeze([]),
          favoritedByActorIds: Object.freeze([]),
          boundOrders: Object.freeze([]),
          activeShareIds: Object.freeze([]),
          marketingApprovedByAllAdults: false,
          publicSharingApprovedByAllAdults: false,
          activeRetentionUntil,
          archiveRetentionUntil,
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        const createdEnv = await this.runtime.createRecord(sys, {
          collection: B11_ASSETS_COLLECTION,
          id: assetId,
          processingPurpose: "family_library",
          ownerActorId: actor.actorId,
          participantIds: [],
          containsMinor,
          data: stored as unknown as JsonObject,
          idempotencyKey: `b11-ast-create:${assetId}`,
        });

        const postQuota = await this.computeScopeQuotaSummary(
          sys,
          libraryScopeId,
          [...existingScopeEnvs, createdEnv.value],
          nowIso,
        );

        await this.runtime.appendAudit(sys, {
          action: "library.b11.asset_registered",
          resourceType: B11_ASSETS_COLLECTION,
          resourceId: assetId,
          details: {
            actorId: actor.actorId,
            libraryScopeId,
            layer,
            derivedKind,
            versionNumber,
            byteLength,
            deduplicatedHit,
          },
        });

        return {
          asset: projectAssetRecord(stored),
          deduplicatedHit,
          quota: postQuota,
        };
      },
    );
  }

  async upsertAlbum(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11AlbumRecord; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const obj = asPlainObject(rawBody, "upsertAlbumBody");
    assertB11ClosedObjectKeys(
      obj,
      ["albumId", "libraryScopeId", "title", "assetIds"],
      "upsertAlbumBody",
    );
    const albumId =
      obj.albumId === undefined
        ? `b11alb_${randomUUID().replace(/-/g, "")}`
        : requireB11Identifier(obj.albumId, "albumId");
    const libraryScopeId =
      obj.libraryScopeId === undefined
        ? personalLibraryScopeId(actor.actorId)
        : requireB11Identifier(obj.libraryScopeId, "libraryScopeId");
    const title = requireB11SafeText(obj.title, "title", 100);
    if (!Array.isArray(obj.assetIds) || obj.assetIds.length > 500) {
      throw new DomainError("VALIDATION_FAILED", "assetIds must be an array of at most 500 asset identifiers");
    }
    const assetIds = [...new Set(obj.assetIds.map((id, i) => requireB11Identifier(id, `assetIds[${i}]`)))];

    return this.runIdempotentAction(
      actor,
      "b11.upsertAlbum",
      idempotencyKey,
      { albumId: obj.albumId ?? null, libraryScopeId, title, assetIds },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        await this.resolveScopeMembership(sys, actor, libraryScopeId, "curate");
        const nowIso = this.clock().toISOString();

        const recordKey = `${libraryScopeId}:${albumId}`;
        const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ALBUMS_COLLECTION, recordKey);

        for (const aid of assetIds) {
          const aEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, aid);
          if (aEnv === undefined || aEnv.data.libraryScopeId !== libraryScopeId || aEnv.data.lifecycleState === "deleted") {
            throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${aid}' was not found in library scope '${libraryScopeId}'`);
          }
          const aStored = aEnv.data as unknown as StoredB11AssetRecord;
          this.assertNotRevokedPriorGuardian(aStored, actor);
          if (!aStored.albumIds.includes(albumId)) {
            const updatedAsset: StoredB11AssetRecord = {
              ...aStored,
              albumIds: Object.freeze([...aStored.albumIds, albumId]),
              updatedAt: nowIso,
            };
            await this.runtime.updateRecord(sys, {
              collection: B11_ASSETS_COLLECTION,
              id: aid,
              expectedVersion: aEnv.version,
              data: updatedAsset as unknown as JsonObject,
              idempotencyKey: `b11-ast-alb:${aid}:${albumId}:v${aEnv.version}`,
            });
          }
        }

        if (existing !== undefined) {
          const prevAlb = existing.data as unknown as B11AlbumRecord;
          const removedIds = prevAlb.assetIds.filter((id) => !assetIds.includes(id));
          for (const remId of removedIds) {
            const remEnv = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, remId);
            if (remEnv !== undefined) {
              const remStored = remEnv.data as unknown as StoredB11AssetRecord;
              if (remStored.albumIds.includes(albumId)) {
                await this.runtime.updateRecord(sys, {
                  collection: B11_ASSETS_COLLECTION,
                  id: remId,
                  expectedVersion: remEnv.version,
                  data: {
                    ...remStored,
                    albumIds: Object.freeze(remStored.albumIds.filter((a) => a !== albumId)),
                    updatedAt: nowIso,
                  } as unknown as JsonObject,
                  idempotencyKey: `b11-ast-unalb:${remId}:${albumId}:v${remEnv.version}`,
                });
              }
            }
          }
        }

        const record: B11AlbumRecord = Object.freeze({
          albumId,
          libraryScopeId,
          tenantId: actor.tenantId,
          title,
          createdByActorId: existing === undefined ? actor.actorId : String(existing.data.createdByActorId),
          assetIds: Object.freeze(assetIds),
          createdAt: existing === undefined ? nowIso : String(existing.data.createdAt),
          updatedAt: nowIso,
        });

        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B11_ALBUMS_COLLECTION,
            id: recordKey,
            processingPurpose: "family_library",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b11-alb-create:${recordKey}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B11_ALBUMS_COLLECTION,
            id: recordKey,
            expectedVersion: existing.version,
            data: record as unknown as JsonObject,
            idempotencyKey: `b11-alb-upd:${recordKey}:v${existing.version}`,
          });
        }

        await this.runtime.appendAudit(sys, {
          action: "library.b11.album_upserted",
          resourceType: B11_ALBUMS_COLLECTION,
          resourceId: recordKey,
          details: { actorId: actor.actorId, libraryScopeId, albumId, assetCount: assetIds.length },
        });
        return record;
      },
    );
  }

  async setAssetFavorite(
    actor: ActorContext,
    assetIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11AssetRecordProjectionInput; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const assetId = requireB11Identifier(assetIdRaw, "assetId");
    const obj = asPlainObject(rawBody, "setFavoriteBody");
    assertB11ClosedObjectKeys(obj, ["favorited"], "setFavoriteBody");
    if (typeof obj.favorited !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "favorited must be a boolean");
    }
    const favorited = obj.favorited;

    return this.runIdempotentAction(
      actor,
      `b11.setAssetFavorite:${assetId}`,
      idempotencyKey,
      { assetId, favorited },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
          const env = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId);
          if (env === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
          }
          const stored = env.data as unknown as StoredB11AssetRecord;
          await this.resolveScopeMembership(sys, actor, stored.libraryScopeId, "read");
          this.assertNotRevokedPriorGuardian(stored, actor);
          if (stored.lifecycleState === "deleted" || stored.lifecycleState === "pending_erasure") {
            throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
          }

          const nextFavs = favorited
            ? [...new Set([...stored.favoritedByActorIds, actor.actorId])]
            : stored.favoritedByActorIds.filter((id) => id !== actor.actorId);
          const updatedStored: StoredB11AssetRecord = {
            ...stored,
            favoritedByActorIds: Object.freeze(nextFavs),
            updatedAt: this.clock().toISOString(),
          };
          try {
            const updated = await this.runtime.updateRecord(sys, {
              collection: B11_ASSETS_COLLECTION,
              id: assetId,
              expectedVersion: env.version,
              data: updatedStored as unknown as JsonObject,
              idempotencyKey: `b11-fav:${assetId}:v${env.version}:${actor.actorId}`,
            });
            if (updated.replayed) continue;
            await this.runtime.appendAudit(sys, {
              action: "library.b11.asset_favorite_updated",
              resourceType: B11_ASSETS_COLLECTION,
              resourceId: assetId,
              details: { actorId: actor.actorId, favorited },
            });
            return projectAssetRecord(updatedStored);
          } catch (err) {
            if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
              continue;
            }
            throw err;
          }
        }
        throw new DomainError("VERSION_CONFLICT", "Concurrent favorite update conflict; retry", { retryable: true });
      },
    );
  }

  async bindPaidOrderToAsset(
    actor: ActorContext,
    assetIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11AssetRecordProjectionInput; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const now = this.clock();
    const canBindOrder =
      isServiceAccount(actor) ||
      actor.roles.includes("finance_operator") ||
      actor.roles.includes("platform_admin");
    if (!canBindOrder) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only service_account, finance_operator, or platform_admin may bind verified paid order statuses to library assets",
      );
    }
    if (!isServiceAccount(actor)) {
      assertFreshHumanStepUp(actor, now, "Paid order asset retention binding");
    }

    const assetId = requireB11Identifier(assetIdRaw, "assetId");
    const obj = asPlainObject(rawBody, "bindPaidOrderBody");
    assertB11ClosedObjectKeys(
      obj,
      ["orderId", "orderKind", "status", "caseTicketId", "reason"],
      "bindPaidOrderBody",
    );
    const orderId = requireB11Identifier(obj.orderId, "orderId");
    if (obj.orderKind !== "print" && obj.orderKind !== "digital") {
      throw new DomainError("VALIDATION_FAILED", "orderKind must be 'print' or 'digital'");
    }
    const orderKind: "print" | "digital" = obj.orderKind;
    if (typeof obj.status !== "string" || !(B11_PAID_ORDER_STATUSES as readonly string[]).includes(obj.status)) {
      throw new DomainError("VALIDATION_FAILED", `status must be one of ${B11_PAID_ORDER_STATUSES.join(", ")}`);
    }
    const status = obj.status as B11PaidOrderStatus;
    let caseTicketId: string | null = null;
    let reason: string | null = null;
    if (!isServiceAccount(actor)) {
      caseTicketId = requireB11Identifier(obj.caseTicketId, "caseTicketId");
      reason = requireB11SafeText(obj.reason, "reason", 200);
    }

    return this.runIdempotentAction(
      actor,
      `b11.bindPaidOrderToAsset:${assetId}`,
      idempotencyKey,
      { assetId, orderId, orderKind, status, caseTicketId, reason },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
          const env = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId);
          if (env === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
          }
          const stored = env.data as unknown as StoredB11AssetRecord;
          const nextOrders = [
            ...stored.boundOrders.filter((o) => o.orderId !== orderId),
            { orderId, orderKind, status },
          ];
          const nextPurposes =
            orderKind === "print" && !stored.purposes.includes("print_fulfillment")
              ? [...stored.purposes, "print_fulfillment"]
              : [...stored.purposes];

          const updatedStored: StoredB11AssetRecord = {
            ...stored,
            boundOrders: Object.freeze(nextOrders),
            purposes: Object.freeze(nextPurposes),
            updatedAt: this.clock().toISOString(),
          };
          try {
            const updated = await this.runtime.updateRecord(sys, {
              collection: B11_ASSETS_COLLECTION,
              id: assetId,
              expectedVersion: env.version,
              data: updatedStored as unknown as JsonObject,
              idempotencyKey: `b11-ord-bind:${assetId}:v${env.version}:${orderId}`,
            });
            if (updated.replayed) continue;
            await this.runtime.appendAudit(sys, {
              action: "library.b11.paid_order_bound",
              resourceType: B11_ASSETS_COLLECTION,
              resourceId: assetId,
              details: {
                actorId: actor.actorId,
                orderId,
                orderKind,
                status,
                caseTicketId,
                reason,
              },
            });
            return projectAssetRecord(updatedStored);
          } catch (err) {
            if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
              continue;
            }
            throw err;
          }
        }
        throw new DomainError("VERSION_CONFLICT", "Concurrent order binding conflict; retry", { retryable: true });
      },
    );
  }

  // =========================================================================
  // 4. B11-R04 & Negative Case 3: Archive, Restore & Quota Expiry Sweep
  // =========================================================================

  async archiveLibraryAsset(
    actor: ActorContext,
    assetIdRaw: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11AssetRecordProjectionInput; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const assetId = requireB11Identifier(assetIdRaw, "assetId");

    return this.runIdempotentAction(
      actor,
      `b11.archiveLibraryAsset:${assetId}`,
      idempotencyKey,
      { assetId },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const nowIso = this.clock().toISOString();
        const env = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId);
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
        }
        const stored = env.data as unknown as StoredB11AssetRecord;
        await this.resolveScopeMembership(sys, actor, stored.libraryScopeId, "curate");
        this.assertNotRevokedPriorGuardian(stored, actor);
        if (stored.lifecycleState === "archived") {
          return projectAssetRecord(stored);
        }
        if (stored.lifecycleState !== "active") {
          throw new DomainError("VERSION_CONFLICT", `Asset in state '${stored.lifecycleState}' cannot be archived`);
        }

        const scopeEnvs = await this.loadAssetsInScope(sys, stored.libraryScopeId);
        const quotaSummary = await this.computeScopeQuotaSummary(sys, stored.libraryScopeId, scopeEnvs, nowIso);
        const hasActivePrint = quotaSummary.paidPrintHoldAssetIds.includes(assetId);

        evaluateB11QuotaMutationAdmission({
          quotaSummary,
          operation: "archive_asset",
          incomingPhysicalBytesDelta: stored.byteLength,
          isDeduplicatedHit: false,
          targetAssetHasActivePaidPrintOrder: hasActivePrint,
        });

        const updatedStored: StoredB11AssetRecord = {
          ...stored,
          lifecycleState: "archived",
          updatedAt: nowIso,
        };
        await this.runtime.updateRecord(sys, {
          collection: B11_ASSETS_COLLECTION,
          id: assetId,
          expectedVersion: env.version,
          data: updatedStored as unknown as JsonObject,
          idempotencyKey: `b11-arch:${assetId}:v${env.version}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "library.b11.asset_archived",
          resourceType: B11_ASSETS_COLLECTION,
          resourceId: assetId,
          details: { actorId: actor.actorId, libraryScopeId: stored.libraryScopeId },
        });
        return projectAssetRecord(updatedStored);
      },
    );
  }

  async restoreLibraryAsset(
    actor: ActorContext,
    assetIdRaw: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11AssetRecordProjectionInput; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const assetId = requireB11Identifier(assetIdRaw, "assetId");

    return this.runIdempotentAction(
      actor,
      `b11.restoreLibraryAsset:${assetId}`,
      idempotencyKey,
      { assetId },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const nowIso = this.clock().toISOString();
        const env = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId);
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
        }
        const stored = env.data as unknown as StoredB11AssetRecord;
        await this.resolveScopeMembership(sys, actor, stored.libraryScopeId, "curate");
        this.assertNotRevokedPriorGuardian(stored, actor);
        if (stored.lifecycleState === "active") {
          return projectAssetRecord(stored);
        }
        if (stored.lifecycleState !== "archived") {
          throw new DomainError("VERSION_CONFLICT", `Asset in state '${stored.lifecycleState}' cannot be restored`);
        }

        const scopeEnvs = await this.loadAssetsInScope(sys, stored.libraryScopeId);
        const quotaSummary = await this.computeScopeQuotaSummary(sys, stored.libraryScopeId, scopeEnvs, nowIso);
        const activeDedupHit = scopeEnvs.some((e) => {
          const s = e.data as unknown as StoredB11AssetRecord;
          return s.assetId !== assetId && s.dedupKey === stored.dedupKey && s.lifecycleState === "active";
        });

        evaluateB11QuotaMutationAdmission({
          quotaSummary,
          operation: "restore_archived",
          incomingPhysicalBytesDelta: stored.byteLength,
          isDeduplicatedHit: activeDedupHit,
          targetAssetHasActivePaidPrintOrder: quotaSummary.paidPrintHoldAssetIds.includes(assetId),
        });

        const updatedStored: StoredB11AssetRecord = {
          ...stored,
          lifecycleState: "active",
          updatedAt: nowIso,
        };
        await this.runtime.updateRecord(sys, {
          collection: B11_ASSETS_COLLECTION,
          id: assetId,
          expectedVersion: env.version,
          data: updatedStored as unknown as JsonObject,
          idempotencyKey: `b11-rest:${assetId}:v${env.version}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "library.b11.asset_restored",
          resourceType: B11_ASSETS_COLLECTION,
          resourceId: assetId,
          details: { actorId: actor.actorId, libraryScopeId: stored.libraryScopeId },
        });
        return projectAssetRecord(updatedStored);
      },
    );
  }

  async evaluateQuotaExpiryGovernance(
    actor: ActorContext,
    libraryScopeIdRaw: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly quota: B11QuotaSummary;
      readonly silentDeletedAssetCount: 0;
      readonly protectedPaidPrintAssetIds: readonly string[];
      readonly frozenReadOnlyAssetIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB11Actor(actor);
    const libraryScopeId =
      libraryScopeIdRaw === undefined
        ? personalLibraryScopeId(actor.actorId)
        : requireB11Identifier(libraryScopeIdRaw, "libraryScopeId");

    return this.runIdempotentAction(
      actor,
      `b11.evaluateQuotaExpiryGovernance:${libraryScopeId}`,
      idempotencyKey,
      { libraryScopeId },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        await this.resolveScopeMembership(sys, actor, libraryScopeId, "read");
        const nowIso = this.clock().toISOString();
        const scopeEnvs = await this.loadAssetsInScope(sys, libraryScopeId);
        const quota = await this.computeScopeQuotaSummary(sys, libraryScopeId, scopeEnvs, nowIso);

        const protectedPaidPrintAssetIds: string[] = [];
        const frozenReadOnlyAssetIds: string[] = [];

        for (const env of scopeEnvs) {
          const s = env.data as unknown as StoredB11AssetRecord;
          if (s.lifecycleState === "deleted" || s.lifecycleState === "pending_erasure") continue;
          const hasPrintHold = quota.paidPrintHoldAssetIds.includes(s.assetId);
          const decision = evaluateB11QuotaMutationAdmission({
            quotaSummary: quota,
            operation: "quota_expiry_sweep",
            incomingPhysicalBytesDelta: 0,
            isDeduplicatedHit: false,
            targetAssetHasActivePaidPrintOrder: hasPrintHold,
          });
          if (decision.paidPrintOrderProtected) {
            protectedPaidPrintAssetIds.push(s.assetId);
          } else if (quota.overActiveQuotaFreeze) {
            frozenReadOnlyAssetIds.push(s.assetId);
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "library.b11.quota_expiry_evaluated",
          resourceType: B11_STORAGE_ENTITLEMENTS_COLLECTION,
          resourceId: libraryScopeId,
          details: {
            actorId: actor.actorId,
            overActiveQuotaFreeze: quota.overActiveQuotaFreeze,
            protectedPaidPrintCount: protectedPaidPrintAssetIds.length,
            silentDeletedAssetCount: 0,
          },
        });

        return Object.freeze({
          quota,
          silentDeletedAssetCount: 0 as const,
          protectedPaidPrintAssetIds: Object.freeze(protectedPaidPrintAssetIds),
          frozenReadOnlyAssetIds: Object.freeze(frozenReadOnlyAssetIds),
        });
      },
    );
  }

  // =========================================================================
  // 5. B11-R01 & B11-R03: Unified Layered Library View, Asset Governance Card & Signed Download
  // =========================================================================

  async getLayeredLibraryView(
    actor: ActorContext,
    libraryScopeIdRaw?: unknown,
  ): Promise<B11UnifiedLayeredLibraryView> {
    assertAuthenticatedB11Actor(actor);
    const libraryScopeId =
      libraryScopeIdRaw === undefined
        ? personalLibraryScopeId(actor.actorId)
        : requireB11Identifier(libraryScopeIdRaw, "libraryScopeId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const scopeInfo = await this.resolveScopeMembership(sys, actor, libraryScopeId, "read");
    const now = this.clock();
    const nowIso = now.toISOString();

    const assetEnvs = await this.loadAssetsInScope(sys, libraryScopeId);
    const quota = await this.computeScopeQuotaSummary(sys, libraryScopeId, assetEnvs, nowIso);
    const sharesMap = await this.loadActiveB10SharesMap(sys, now.getTime());

    const visibleAssetIds = new Set<string>();
    const projectedAssets: B11AssetRecordProjectionInput[] = [];
    for (const env of assetEnvs) {
      const s = env.data as unknown as StoredB11AssetRecord;
      if (s.lifecycleState === "deleted" || s.lifecycleState === "pending_erasure") continue;
      if (
        !scopeInfo.isCrossScopePrivilegedRead &&
        !isServiceAccount(actor) &&
        Array.isArray(s.revokedGuardianActorIds) &&
        s.revokedGuardianActorIds.includes(actor.actorId)
      ) {
        continue;
      }
      visibleAssetIds.add(s.assetId);
      const activeShares = this.resolveActiveSharesForStoredAsset(s, sharesMap);
      projectedAssets.push(
        projectAssetRecord({
          ...s,
          activeShareIds: Object.freeze(activeShares.map((sh) => sh.id)),
        }),
      );
    }

    const aliases: B11ValidatedPersonAlias[] = [];
    let aliasCursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B11_PERSON_ALIASES_COLLECTION,
        limit: 100,
        ...(aliasCursor === undefined ? {} : { cursor: aliasCursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        if (rec.data.libraryScopeId === libraryScopeId) {
          aliases.push(rec.data as unknown as B11ValidatedPersonAlias);
        }
      }
      if (page.nextCursor === undefined) break;
      aliasCursor = page.nextCursor;
    }

    const albums: { albumId: string; title: string; assetIds: readonly string[] }[] = [];
    let albCursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B11_ALBUMS_COLLECTION,
        limit: 100,
        ...(albCursor === undefined ? {} : { cursor: albCursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        if (rec.data.libraryScopeId === libraryScopeId) {
          const alb = rec.data as unknown as B11AlbumRecord;
          albums.push({
            albumId: alb.albumId,
            title: alb.title,
            assetIds: alb.assetIds.filter((id) => visibleAssetIds.has(id)),
          });
        }
      }
      if (page.nextCursor === undefined) break;
      albCursor = page.nextCursor;
    }

    return buildB11LayeredLibraryView({
      libraryScopeId,
      scopeKind: scopeInfo.scopeKind,
      viewerActorId: actor.actorId,
      assets: projectedAssets,
      personAliases: aliases,
      albums,
      quota,
    });
  }

  async getAssetGovernanceCard(
    actor: ActorContext,
    assetIdRaw: unknown,
  ): Promise<B11AssetGovernanceCard> {
    assertAuthenticatedB11Actor(actor);
    const assetId = requireB11Identifier(assetIdRaw, "assetId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
    }
    const stored = env.data as unknown as StoredB11AssetRecord;
    const scopeInfo = await this.resolveScopeMembership(sys, actor, stored.libraryScopeId, "read");

    const now = this.clock();
    const nowMs = now.getTime();
    const secrets = await this.ensureTenantSecrets(sys, now.toISOString());
    const revokedForViewer =
      !isServiceAccount(actor) &&
      Array.isArray(stored.revokedGuardianActorIds) &&
      stored.revokedGuardianActorIds.includes(actor.actorId);

    const assetConsentTarget = {
      sourceRawAssetId: stored.layer === "raw_media" ? stored.upstreamRefId : stored.sourceRawAssetId,
      upstreamWorkId:
        stored.upstreamWorkId ??
        (stored.layer === "derived_work" &&
        stored.derivedKind !== "export_package" &&
        stored.derivedKind !== "future_self_time_capsule"
          ? stored.upstreamRefId
          : null),
      layer: stored.layer,
      derivedKind: stored.derivedKind,
      upstreamRefId: stored.upstreamRefId,
    };

    const consentStatuses: {
      participantId: string;
      purpose: string;
      status: "active" | "withdrawn" | "missing";
    }[] = [];
    const revokedSet = new Set(Array.isArray(stored.revokedGuardianActorIds) ? stored.revokedGuardianActorIds : []);
    const coOwnerActorIds: string[] = [];
    for (const pid of stored.participantIds) {
      const consents = await this.runtime.listConsents(sys, pid);
      for (const c of consents) {
        if (
          (c.grantorCapacity === "self" || c.grantorCapacity === "guardian") &&
          c.grantorActorId.length > 0 &&
          !revokedSet.has(c.grantorActorId)
        ) {
          coOwnerActorIds.push(c.grantorActorId);
        }
      }
      const cardPurposes =
        stored.derivedKind === "future_self_time_capsule"
          ? (["future_self_narrative", "family_library"] as const)
          : (["age_transformation", "sharing"] as const);
      for (const reqPurpose of cardPurposes) {
        const matching = consents.filter(
          (c) => c.purpose === reqPurpose && this.consentScopeMatchesAsset(c, assetConsentTarget),
        );
        if (matching.length === 0) {
          consentStatuses.push({ participantId: pid, purpose: reqPurpose, status: "missing" });
        } else {
          const anyActive = matching.some(
            (c) =>
              c.status === "active" &&
              (c.expiresAt === null || Date.parse(c.expiresAt) > nowMs),
          );
          consentStatuses.push({
            participantId: pid,
            purpose: reqPurpose,
            status: anyActive ? "active" : "withdrawn",
          });
        }
      }
    }

    const upstreamRevokedReason = await this.checkLiveUpstreamLiveness(sys, stored);
    const sharesMap = await this.loadActiveB10SharesMap(sys, nowMs);
    const activeShares = this.resolveActiveSharesForStoredAsset(stored, sharesMap);
    const expSec = Math.floor(nowMs / 1_000) + SIGNED_DOWNLOAD_TTL_SECONDS;
    const sig = this.signDownloadToken({
      downloadSigningSecretHex: secrets.downloadSigningSecretHex,
      tenantId: actor.tenantId,
      assetId,
      actorId: actor.actorId,
      contentSha256: stored.contentSha256,
      expSec,
    });
    const signedDownloadPath =
      scopeInfo.isCrossScopePrivilegedRead || revokedForViewer
        ? null
        : `/v1/library/b11/assets/${encodeURIComponent(assetId)}/download?exp=${expSec}&sig=${sig}`;

    const builtCard = buildB11AssetGovernanceCard({
      asset: projectAssetRecord({
        ...stored,
        activeShareIds: Object.freeze(activeShares.map((s) => s.id)),
      }),
      householdMemberActorIds: scopeInfo.activeMemberActorIds,
      consentStatuses,
      signedDownloadPath,
      viewingActorId: actor.actorId,
      coParticipantOwnerActorIds: [...new Set(coOwnerActorIds)],
      upstreamRevokedOrDeletedReason: upstreamRevokedReason,
      revokedAccessForViewer: revokedForViewer,
    });
    if (scopeInfo.isCrossScopePrivilegedRead) {
      return Object.freeze({
        ...builtCard,
        downloadEntrypoint: Object.freeze({
          available: false,
          signedDownloadPath: null,
          blockedReason: "OPERATOR_METADATA_ONLY_NO_MEDIA_DOWNLOAD",
        }),
      });
    }
    return builtCard;
  }

  async downloadSignedLibraryAsset(
    actor: ActorContext,
    assetIdRaw: unknown,
    params: { readonly expParam: unknown; readonly sigParam: unknown },
  ): Promise<{
    readonly assetId: string;
    readonly layer: B11AssetLayer;
    readonly derivedKind: B11DerivedItemKind | null;
    readonly contentSha256: string;
    readonly byteLength: number;
    readonly paidPrintOrderHoldActive: boolean;
    readonly illustrativeAiDisclosure: string | null;
  }> {
    assertAuthenticatedB11Actor(actor);
    const assetId = requireB11Identifier(assetIdRaw, "assetId");
    const expSec = Number(params.expParam);
    const sig = typeof params.sigParam === "string" ? params.sigParam.trim().toLowerCase() : "";
    if (!Number.isSafeInteger(expSec) || expSec < 1 || !/^[a-f0-9]{64}$/u.test(sig)) {
      throw new DomainError("AUTH_FORBIDDEN", "Invalid signed download parameters");
    }
    const now = this.clock();
    if (expSec * 1_000 <= now.getTime()) {
      throw new DomainError("EVIDENCE_EXPIRED", "Signed download URL has expired", { httpStatus: 410 });
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
    }
    const stored = env.data as unknown as StoredB11AssetRecord;
    const scopeInfo = await this.resolveScopeMembership(sys, actor, stored.libraryScopeId, "read");
    if (scopeInfo.isCrossScopePrivilegedRead) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Privileged cross-scope operators may inspect governance metadata only and cannot download user family media",
      );
    }
    this.assertNotRevokedPriorGuardian(stored, actor);

    const secrets = await this.ensureTenantSecrets(sys, now.toISOString());
    const expectedSig = this.signDownloadToken({
      downloadSigningSecretHex: secrets.downloadSigningSecretHex,
      tenantId: actor.tenantId,
      assetId,
      actorId: actor.actorId,
      contentSha256: stored.contentSha256,
      expSec,
    });
    if (!timingSafeEqual(Buffer.from(sig, "hex"), Buffer.from(expectedSig, "hex"))) {
      throw new DomainError("AUTH_FORBIDDEN", "Signed download signature mismatch");
    }

    const card = await this.getAssetGovernanceCard(actor, assetId);
    if (!card.downloadEntrypoint.available) {
      if (
        card.downloadEntrypoint.blockedReason === "UPSTREAM_MEDIA_ERASED" ||
        card.downloadEntrypoint.blockedReason === "UPSTREAM_SAFETY_TAKEDOWN" ||
        card.downloadEntrypoint.blockedReason === "UPSTREAM_EXPORT_REVOKED" ||
        card.downloadEntrypoint.blockedReason === "UPSTREAM_NARRATIVE_PURGED" ||
        card.downloadEntrypoint.blockedReason === "UPSTREAM_SAFETY_CIRCUIT_OPEN"
      ) {
        throw new DomainError(
          "EVIDENCE_EXPIRED",
          `Download unavailable: ${card.downloadEntrypoint.blockedReason}`,
          { httpStatus: 410 },
        );
      }
      throw new DomainError(
        "VERSION_CONFLICT",
        `Download unavailable: ${card.downloadEntrypoint.blockedReason ?? "restricted"}`,
      );
    }

    return Object.freeze({
      assetId: stored.assetId,
      layer: stored.layer,
      derivedKind: stored.derivedKind,
      contentSha256: stored.contentSha256,
      byteLength: stored.byteLength,
      paidPrintOrderHoldActive: card.retention.paidPrintOrderHoldActive,
      illustrativeAiDisclosure:
        stored.layer === "derived_work" ? "AI 生成示意作品，非真实未来预测" : null,
    });
  }

  // =========================================================================
  // 6. Constraint 1: Adult Proxy-Consent Firewall for Marketing & Public Sharing
  // =========================================================================

  async authorizeSharedAssetPurpose(
    actor: ActorContext,
    assetIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly assetId: string;
      readonly requestedAction: "marketing_opt_in" | "public_share_publish" | "household_private_share";
      readonly approved: true;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB11Actor(actor);
    const assetId = requireB11Identifier(assetIdRaw, "assetId");
    const obj = asPlainObject(rawBody, "authorizePurposeBody");
    assertB11ClosedObjectKeys(obj, ["requestedAction"], "authorizePurposeBody");
    if (
      obj.requestedAction !== "marketing_opt_in" &&
      obj.requestedAction !== "public_share_publish" &&
      obj.requestedAction !== "household_private_share"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "requestedAction must be 'marketing_opt_in', 'public_share_publish', or 'household_private_share'",
      );
    }
    const requestedAction = obj.requestedAction;

    return this.runIdempotentAction(
      actor,
      `b11.authorizeSharedAssetPurpose:${assetId}`,
      idempotencyKey,
      { assetId, requestedAction },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const env = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId);
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
        }
        const stored = env.data as unknown as StoredB11AssetRecord;
        await this.resolveScopeMembership(sys, actor, stored.libraryScopeId, "curate");
        this.assertNotRevokedPriorGuardian(stored, actor);
        if (stored.lifecycleState !== "active") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Cannot authorize purpose on asset in state '${stored.lifecycleState}'`,
          );
        }
        if (stored.externalRedistributionRestricted === true && requestedAction !== "household_private_share") {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Asset is restricted from external redistribution following a household lifecycle transition",
          );
        }
        const upstreamDead = await this.checkLiveUpstreamLiveness(sys, stored);
        if (upstreamDead !== null) {
          throw new DomainError("EVIDENCE_EXPIRED", `Upstream asset is inactive (${upstreamDead})`, {
            httpStatus: 410,
          });
        }

        const assetConsentTarget = {
          sourceRawAssetId: stored.layer === "raw_media" ? stored.upstreamRefId : stored.sourceRawAssetId,
          upstreamWorkId:
            stored.upstreamWorkId ??
            (stored.layer === "derived_work" &&
            stored.derivedKind !== "export_package" &&
            stored.derivedKind !== "future_self_time_capsule"
              ? stored.upstreamRefId
              : null),
          layer: stored.layer,
          derivedKind: stored.derivedKind,
          upstreamRefId: stored.upstreamRefId,
        };
        const summaries = await this.resolveLiveParticipantConsentSummaries(
          sys,
          stored.participantIds,
          this.clock().getTime(),
          assetConsentTarget,
        );
        assertB11NoAdultProxyMarketingOrPublicShare({
          actingActorId: actor.actorId,
          requestedAction,
          depictedParticipants: summaries,
        });

        const addedPurpose =
          requestedAction === "marketing_opt_in"
            ? "marketing"
            : requestedAction === "public_share_publish"
              ? "public_sharing"
              : "household_sharing";
        const nextPurposes = stored.purposes.includes(addedPurpose)
          ? [...stored.purposes]
          : [...stored.purposes, addedPurpose];
        const updatedStored: StoredB11AssetRecord = {
          ...stored,
          purposes: Object.freeze(nextPurposes),
          marketingApprovedByAllAdults:
            requestedAction === "marketing_opt_in" ? true : stored.marketingApprovedByAllAdults,
          publicSharingApprovedByAllAdults:
            requestedAction === "public_share_publish" ? true : stored.publicSharingApprovedByAllAdults,
          updatedAt: this.clock().toISOString(),
        };
        await this.runtime.updateRecord(sys, {
          collection: B11_ASSETS_COLLECTION,
          id: assetId,
          expectedVersion: env.version,
          data: updatedStored as unknown as JsonObject,
          idempotencyKey: `b11-purp-auth:${assetId}:v${env.version}:${requestedAction}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "library.b11.shared_purpose_authorized",
          resourceType: B11_ASSETS_COLLECTION,
          resourceId: assetId,
          details: { actorId: actor.actorId, requestedAction },
        });

        return Object.freeze({
          assetId,
          requestedAction,
          approved: true as const,
        });
      },
    );
  }

  // =========================================================================
  // 7. Constraint 3: Shared Space Deletion Conflict Freeze, Audit & Appeal
  // =========================================================================

  async requestAssetDeletion(
    actor: ActorContext,
    assetIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly asset: B11AssetRecordProjectionInput;
      readonly conflict: B11DeletionConflictRecord | null;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB11Actor(actor);
    const assetId = requireB11Identifier(assetIdRaw, "assetId");
    const obj = asPlainObject(rawBody ?? {}, "deleteRequestBody");
    assertB11ClosedObjectKeys(obj, ["reason"], "deleteRequestBody");
    const reason =
      obj.reason === undefined ? "user_requested_deletion" : requireB11SafeText(obj.reason, "reason", 200);

    return this.runIdempotentAction(
      actor,
      `b11.requestAssetDeletion:${assetId}`,
      idempotencyKey,
      { assetId, reason },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const now = this.clock();
        const nowIso = now.toISOString();

        const env = await tryGetRecord<JsonObject>(this.runtime, sys, B11_ASSETS_COLLECTION, assetId);
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
        }
        const stored = env.data as unknown as StoredB11AssetRecord;
        const scopeInfo = await this.resolveScopeMembership(sys, actor, stored.libraryScopeId, "curate");
        this.assertNotRevokedPriorGuardian(stored, actor);
        if (stored.lifecycleState === "deleted" || stored.lifecycleState === "pending_erasure") {
          throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${assetId}' was not found`);
        }
        if (stored.lifecycleState === "deletion_conflict_frozen") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Asset '${assetId}' already has an active deletion conflict pending resolution`,
          );
        }

        const revokedSet = new Set(Array.isArray(stored.revokedGuardianActorIds) ? stored.revokedGuardianActorIds : []);
        const summaries = await this.resolveLiveParticipantConsentSummaries(
          sys,
          stored.participantIds,
          now.getTime(),
        );
        const coOwnerActorIds = summaries
          .flatMap((s) => [s.ownerActorId, s.verifiedGuardianActorId ?? ""])
          .filter((id) => id.length > 0 && !revokedSet.has(id));

        const evaluation = evaluateB11SharedDeletionConflict({
          requestingActorId: actor.actorId,
          asset: projectAssetRecord(stored),
          activeHouseholdMemberActorIds: scopeInfo.activeMemberActorIds,
          coParticipantOwnerActorIds: coOwnerActorIds,
        });

        // Immediately suspend/revoke any active B10 external shares on this work or export package!
        const suspendedShareIds = [
          ...(await this.revokeActiveB10SharesForAsset(sys, stored, now.getTime(), nowIso, `del:${assetId}`)),
        ];

        if (!evaluation.conflictDetected) {
          const deletedStored: StoredB11AssetRecord = {
            ...stored,
            lifecycleState: "deleted",
            albumIds: Object.freeze([]),
            activeShareIds: Object.freeze([]),
            updatedAt: nowIso,
          };
          await this.runtime.updateRecord(sys, {
            collection: B11_ASSETS_COLLECTION,
            id: assetId,
            expectedVersion: env.version,
            data: deletedStored as unknown as JsonObject,
            idempotencyKey: `b11-ast-del:${assetId}:v${env.version}`,
          });
          await this.stripAssetsFromScopeAlbums(sys, stored.libraryScopeId, [assetId], nowIso, `del:${assetId}`);
          await this.runtime.appendAudit(sys, {
            action: "library.b11.asset_deleted",
            resourceType: B11_ASSETS_COLLECTION,
            resourceId: assetId,
            details: {
              actorId: actor.actorId,
              libraryScopeId: stored.libraryScopeId,
              suspendedExternalShareIds: suspendedShareIds,
              reason,
            },
          });
          return {
            asset: projectAssetRecord(deletedStored),
            conflict: null,
          };
        }

        const conflictId = `b11cnf_${b11Sha256(`${assetId}:${actor.actorId}:${nowIso}`).slice(0, 26)}`;
        const frozenStored: StoredB11AssetRecord = {
          ...stored,
          lifecycleState: "deletion_conflict_frozen",
          activeShareIds: Object.freeze([]),
          updatedAt: nowIso,
        };
        await this.runtime.updateRecord(sys, {
          collection: B11_ASSETS_COLLECTION,
          id: assetId,
          expectedVersion: env.version,
          data: frozenStored as unknown as JsonObject,
          idempotencyKey: `b11-ast-freeze:${assetId}:v${env.version}`,
        });

        const conflictRecord: B11DeletionConflictRecord = Object.freeze({
          conflictId,
          tenantId: actor.tenantId,
          libraryScopeId: stored.libraryScopeId,
          assetId,
          requestedByActorId: actor.actorId,
          requestReason: reason,
          conflictingStakeholderActorIds: evaluation.conflictingStakeholderActorIds,
          suspendedExternalShareIds: Object.freeze(suspendedShareIds),
          status: "frozen_open_for_appeal",
          appeals: Object.freeze([]),
          resolution: null,
          explanation: evaluation.explanation,
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B11_DELETION_CONFLICTS_COLLECTION,
          id: conflictId,
          processingPurpose: "family_library",
          ownerActorId: stored.ownerActorId,
          participantIds: [],
          data: conflictRecord as unknown as JsonObject,
          idempotencyKey: `b11-cnf-create:${conflictId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "library.b11.shared_deletion_conflict_frozen",
          resourceType: B11_DELETION_CONFLICTS_COLLECTION,
          resourceId: conflictId,
          details: {
            actorId: actor.actorId,
            assetId,
            libraryScopeId: stored.libraryScopeId,
            conflictingStakeholderActorIds: [...evaluation.conflictingStakeholderActorIds],
            suspendedExternalShareIds: suspendedShareIds,
            reason,
          },
        });

        return {
          asset: projectAssetRecord(frozenStored),
          conflict: conflictRecord,
        };
      },
    );
  }

  async submitDeletionConflictAppeal(
    actor: ActorContext,
    conflictIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11DeletionConflictRecord; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const conflictId = requireB11Identifier(conflictIdRaw, "conflictId");
    const obj = asPlainObject(rawBody, "conflictAppealBody");
    assertB11ClosedObjectKeys(obj, ["statement"], "conflictAppealBody");
    const statement = requireB11SafeText(obj.statement, "statement", 500);

    return this.runIdempotentAction(
      actor,
      `b11.submitDeletionConflictAppeal:${conflictId}`,
      idempotencyKey,
      { conflictId, statement },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_DELETION_CONFLICTS_COLLECTION,
          conflictId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Deletion conflict '${conflictId}' was not found`);
        }
        const conflict = env.data as unknown as B11DeletionConflictRecord;
        await this.resolveScopeMembership(sys, actor, conflict.libraryScopeId, "read");

        if (
          conflict.status !== "frozen_open_for_appeal" &&
          conflict.status !== "appealed_pending_resolution"
        ) {
          throw new DomainError("VERSION_CONFLICT", `Conflict '${conflictId}' is already resolved`);
        }
        if (
          !conflict.conflictingStakeholderActorIds.includes(actor.actorId) &&
          conflict.requestedByActorId !== actor.actorId
        ) {
          throw new DomainError("AUTH_FORBIDDEN", "Only household stakeholders on this conflict may submit an appeal");
        }

        const nowIso = this.clock().toISOString();
        const appealEntry: B11DeletionConflictAppealEntry = Object.freeze({
          appealId: `b11apl_${randomUUID().replace(/-/g, "").slice(0, 20)}`,
          appellantActorId: actor.actorId,
          statement,
          submittedAt: nowIso,
        });

        const updatedConflict: B11DeletionConflictRecord = Object.freeze({
          ...conflict,
          status: "appealed_pending_resolution",
          appeals: Object.freeze([...conflict.appeals, appealEntry]),
          updatedAt: nowIso,
        });

        await this.runtime.updateRecord(sys, {
          collection: B11_DELETION_CONFLICTS_COLLECTION,
          id: conflictId,
          expectedVersion: env.version,
          data: updatedConflict as unknown as JsonObject,
          idempotencyKey: `b11-cnf-apl:${conflictId}:v${env.version}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "library.b11.shared_deletion_conflict_appealed",
          resourceType: B11_DELETION_CONFLICTS_COLLECTION,
          resourceId: conflictId,
          details: { actorId: actor.actorId, assetId: conflict.assetId, appealId: appealEntry.appealId },
        });
        return updatedConflict;
      },
    );
  }

  async resolveDeletionConflict(
    actor: ActorContext,
    conflictIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B11DeletionConflictRecord; readonly replayed: boolean }> {
    assertAuthenticatedB11Actor(actor);
    const now = this.clock();
    const canAdjudicate =
      actor.roles.includes("moderator") ||
      actor.roles.includes("privacy_officer") ||
      actor.roles.includes("platform_admin");
    if (!canAdjudicate) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Resolving a shared deletion conflict requires moderator, privacy_officer, or platform_admin authority",
      );
    }
    assertFreshHumanStepUp(actor, now, "Shared deletion conflict adjudication");

    const conflictId = requireB11Identifier(conflictIdRaw, "conflictId");
    const obj = asPlainObject(rawBody, "resolveConflictBody");
    assertB11ClosedObjectKeys(
      obj,
      ["outcome", "caseTicketId", "reason"],
      "resolveConflictBody",
    );
    if (obj.outcome !== "retain_in_library" && obj.outcome !== "approve_deletion") {
      throw new DomainError("VALIDATION_FAILED", "outcome must be 'retain_in_library' or 'approve_deletion'");
    }
    const outcome = obj.outcome;
    const caseTicketId = requireB11Identifier(obj.caseTicketId, "caseTicketId");
    const reason = requireB11SafeText(obj.reason, "reason", 300);

    return this.runIdempotentAction(
      actor,
      `b11.resolveDeletionConflict:${conflictId}`,
      idempotencyKey,
      { conflictId, outcome, caseTicketId, reason },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_DELETION_CONFLICTS_COLLECTION,
          conflictId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Deletion conflict '${conflictId}' was not found`);
        }
        const conflict = env.data as unknown as B11DeletionConflictRecord;
        if (conflict.requestedByActorId === actor.actorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Conflict requester cannot self-adjudicate their own deletion conflict");
        }
        if (conflict.resolution !== null) {
          throw new DomainError("VERSION_CONFLICT", `Conflict '${conflictId}' is already resolved`);
        }

        const assetEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_ASSETS_COLLECTION,
          conflict.assetId,
        );
        if (assetEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Asset '${conflict.assetId}' was not found`);
        }
        const assetStored = assetEnv.data as unknown as StoredB11AssetRecord;
        const nowIso = this.clock().toISOString();

        const nextAssetState: B11AssetLifecycleState =
          outcome === "retain_in_library" ? "active" : "deleted";
        await this.runtime.updateRecord(sys, {
          collection: B11_ASSETS_COLLECTION,
          id: conflict.assetId,
          expectedVersion: assetEnv.version,
          data: {
            ...assetStored,
            lifecycleState: nextAssetState,
            ...(nextAssetState === "deleted" ? { albumIds: Object.freeze([]) } : {}),
            updatedAt: nowIso,
          } as unknown as JsonObject,
          idempotencyKey: `b11-cnf-ast:${conflictId}:v${assetEnv.version}`,
        });
        if (nextAssetState === "deleted") {
          await this.stripAssetsFromScopeAlbums(
            sys,
            conflict.libraryScopeId,
            [conflict.assetId],
            nowIso,
            `cnfdel:${conflictId}`,
          );
        }

        const resolvedConflict: B11DeletionConflictRecord = Object.freeze({
          ...conflict,
          status: outcome === "retain_in_library" ? "resolved_retained" : "resolved_deleted",
          resolution: Object.freeze({
            outcome,
            decidedByActorId: actor.actorId,
            caseTicketId,
            reason,
            decidedAt: nowIso,
          }),
          updatedAt: nowIso,
        });

        await this.runtime.updateRecord(sys, {
          collection: B11_DELETION_CONFLICTS_COLLECTION,
          id: conflictId,
          expectedVersion: env.version,
          data: resolvedConflict as unknown as JsonObject,
          idempotencyKey: `b11-cnf-res:${conflictId}:v${env.version}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "library.b11.shared_deletion_conflict_resolved",
          resourceType: B11_DELETION_CONFLICTS_COLLECTION,
          resourceId: conflictId,
          details: {
            actorId: actor.actorId,
            actorRoles: [...actor.roles],
            assetId: conflict.assetId,
            outcome,
            caseTicketId,
            reason,
          },
        });
        return resolvedConflict;
      },
    );
  }

  // =========================================================================
  // 8. B11-R05 & Negative Case 2: Member Exit, Admin Deletion Succession & Guardianship Change
  // =========================================================================

  async executeHouseholdLifecycleEvent(
    actor: ActorContext,
    householdIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly household: B11HouseholdRecord;
      readonly decision: B11LifecycleTransitionDecision;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB11Actor(actor);
    const householdId = requireB11Identifier(householdIdRaw, "householdId");
    const obj = asPlainObject(rawBody, "lifecycleEventBody");
    assertB11ClosedObjectKeys(
      obj,
      [
        "eventKind",
        "targetActorId",
        "designatedSuccessorActorId",
        "minorParticipantId",
        "newGuardianActorId",
        "caseTicketId",
        "reason",
      ],
      "lifecycleEventBody",
    );

    if (
      typeof obj.eventKind !== "string" ||
      !(B11_LIFECYCLE_EVENT_KINDS as readonly string[]).includes(obj.eventKind)
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `eventKind must be one of ${B11_LIFECYCLE_EVENT_KINDS.join(", ")}`,
      );
    }
    const eventKind = obj.eventKind as B11LifecycleEventKind;
    const targetActorId =
      obj.targetActorId === undefined ? actor.actorId : requireB11Identifier(obj.targetActorId, "targetActorId");
    const designatedSuccessorActorId =
      obj.designatedSuccessorActorId === undefined || obj.designatedSuccessorActorId === null
        ? null
        : requireB11Identifier(obj.designatedSuccessorActorId, "designatedSuccessorActorId");
    const minorParticipantId =
      obj.minorParticipantId === undefined || obj.minorParticipantId === null
        ? null
        : requireB11Identifier(obj.minorParticipantId, "minorParticipantId");
    const newGuardianActorId =
      obj.newGuardianActorId === undefined || obj.newGuardianActorId === null
        ? null
        : requireB11Identifier(obj.newGuardianActorId, "newGuardianActorId");

    return this.runIdempotentAction(
      actor,
      `b11.executeHouseholdLifecycleEvent:${householdId}`,
      idempotencyKey,
      {
        householdId,
        eventKind,
        targetActorId,
        designatedSuccessorActorId,
        minorParticipantId,
        newGuardianActorId,
      },
      async () => {
        const now = this.clock();
        const nowIso = now.toISOString();
        const sys = systemActor(actor.tenantId, actor.requestId);

        const hhEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_HOUSEHOLDS_COLLECTION,
          householdId,
        );
        if (hhEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Household '${householdId}' was not found`);
        }
        const hh = hhEnv.data as unknown as B11HouseholdRecord;
        const activeMembers = hh.members.filter((m) => m.status === "active");
        const callerMember = activeMembers.find((m) => m.actorId === actor.actorId);
        const isPrivOperator =
          isServiceAccount(actor) ||
          actor.roles.includes("platform_admin") ||
          actor.roles.includes("privacy_officer");

        // Authorization rules per lifecycle event
        if (eventKind === "guardianship_change") {
          if (!isPrivOperator && callerMember?.role !== "household_admin") {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Guardianship transfer requires privacy_officer, platform_admin, service_account, or household_admin",
            );
          }
          if (!isServiceAccount(actor) && isPrivOperator) {
            assertFreshHumanStepUp(actor, now, "Guardianship change execution");
            requireB11Identifier(obj.caseTicketId, "caseTicketId");
            requireB11SafeText(obj.reason, "reason", 200);
          }
        } else {
          // member_exit or account_closure
          const selfActing = actor.actorId === targetActorId;
          const adminActing = callerMember?.role === "household_admin";
          if (!selfActing && !adminActing && !isPrivOperator) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "Caller is not authorized to execute lifecycle transition for another household member",
            );
          }
          if (!selfActing && !isServiceAccount(actor) && isPrivOperator && !adminActing) {
            assertFreshHumanStepUp(actor, now, "Cross-account closure/exit execution");
            requireB11Identifier(obj.caseTicketId, "caseTicketId");
            requireB11SafeText(obj.reason, "reason", 200);
          }
        }

        const assetEnvs = await this.loadAssetsInScope(sys, hh.libraryScopeId);
        const projectedAssets = assetEnvs.map((e) => projectAssetRecord(e.data as unknown as StoredB11AssetRecord));

        // Server-verify new guardian authority & membership rules on guardianship_change
        let serverVerifiedNewGuardian = false;
        let protectiveOrphanHouseholdRecovery = false;
        if (eventKind === "guardianship_change" && minorParticipantId !== null && newGuardianActorId !== null) {
          const existingNewGuardianMember = activeMembers.find((m) => m.actorId === newGuardianActorId);
          if (existingNewGuardianMember !== undefined) {
            if (!existingNewGuardianMember.isAdult) {
              throw new DomainError("AUTH_FORBIDDEN", "New guardian must be a verified adult household member");
            }
          } else if (hh.status === "admin_succession_pending_freeze") {
            if (!isPrivOperator) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                "Recovering an admin_succession_pending_freeze household with an external guardian requires privacy_officer, platform_admin, or service_account authority",
              );
            }
            const newGuardEmailEnv = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B11_VERIFIED_EMAILS_COLLECTION,
              newGuardianActorId,
            );
            if (
              newGuardEmailEnv !== undefined &&
              (newGuardEmailEnv.data as unknown as B11VerifiedEmailRecord).verifiedAgeStatus === "minor"
            ) {
              throw new DomainError("AUTH_FORBIDDEN", "New guardian cannot be a minor account");
            }
            protectiveOrphanHouseholdRecovery = true;
          } else {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "New guardian must join the household via accepted invitation before guardianship transfer",
            );
          }

          const minorAssets = assetEnvs
            .map((e) => e.data as unknown as StoredB11AssetRecord)
            .filter((s) => s.lifecycleState !== "deleted" && s.participantIds.includes(minorParticipantId));
          const consents = await this.runtime.listConsents(sys, minorParticipantId);
          if (minorAssets.length > 0) {
            serverVerifiedNewGuardian = minorAssets.some((s) => {
              const target = {
                sourceRawAssetId: s.layer === "raw_media" ? s.upstreamRefId : s.sourceRawAssetId,
                upstreamWorkId:
                  s.upstreamWorkId ??
                  (s.layer === "derived_work" &&
                  s.derivedKind !== "export_package" &&
                  s.derivedKind !== "future_self_time_capsule"
                    ? s.upstreamRefId
                    : null),
                layer: s.layer,
                derivedKind: s.derivedKind,
                upstreamRefId: s.upstreamRefId,
              };
              return consents.some(
                (c) =>
                  c.grantorCapacity === "guardian" &&
                  c.grantorActorId === newGuardianActorId &&
                  c.status === "active" &&
                  (c.expiresAt === null || Date.parse(c.expiresAt) > now.getTime()) &&
                  this.consentScopeMatchesAsset(c, target),
              );
            });
          } else {
            serverVerifiedNewGuardian = consents.some(
              (c) =>
                c.grantorCapacity === "guardian" &&
                c.grantorActorId === newGuardianActorId &&
                c.status === "active" &&
                (c.expiresAt === null || Date.parse(c.expiresAt) > now.getTime()),
            );
          }
        }

        const decision = evaluateB11LifecycleTransitionRules({
          eventKind,
          targetActorId,
          designatedSuccessorActorId,
          minorParticipantId,
          newGuardianActorId,
          newGuardianVerified: serverVerifiedNewGuardian,
          members: hh.members,
          householdAssets: projectedAssets,
          householdStatus: hh.status,
        });

        // Apply member role/status transitions
        let nextMembers: B11HouseholdMemberEntry[] = hh.members.map((m) => {
          if (eventKind === "member_exit" && m.actorId === targetActorId) {
            return { ...m, status: "exited" as const };
          }
          if (eventKind === "account_closure" && m.actorId === targetActorId) {
            return { ...m, status: "closed" as const };
          }
          if (
            decision.electedSuccessorAdminActorId !== null &&
            m.actorId === decision.electedSuccessorAdminActorId &&
            m.status === "active"
          ) {
            return { ...m, role: "household_admin" as const };
          }
          if (eventKind === "guardianship_change" && m.actorId === targetActorId && m.role === "guardian") {
            return { ...m, status: "exited" as const };
          }
          return m;
        });

        if (protectiveOrphanHouseholdRecovery && newGuardianActorId !== null) {
          nextMembers = [
            ...nextMembers.filter((m) => m.actorId !== newGuardianActorId),
            {
              actorId: newGuardianActorId,
              role: "household_admin",
              isAdult: true,
              joinedAtIso: nowIso,
              status: "active",
            },
          ];
        }

        const updatedHh: B11HouseholdRecord = Object.freeze({
          ...hh,
          status: protectiveOrphanHouseholdRecovery ? "active" : decision.householdStatusAfter,
          members: Object.freeze(nextMembers),
          updatedAt: nowIso,
        });

        await this.runtime.updateRecord(sys, {
          collection: B11_HOUSEHOLDS_COLLECTION,
          id: householdId,
          expectedVersion: hhEnv.version,
          data: updatedHh as unknown as JsonObject,
          idempotencyKey: `b11-hh-lc:${householdId}:v${hhEnv.version}:${eventKind}:${targetActorId}`,
        });

        // Apply asset ownership / repatriation / erasure / guardianship transfers & revoke live B10 external shares
        const albumStripIds: string[] = [];
        for (const aEnv of assetEnvs) {
          const s = aEnv.data as unknown as StoredB11AssetRecord;
          if (s.lifecycleState === "deleted") continue;
          let changed = false;
          let nextStored: StoredB11AssetRecord = s;

          if (decision.repatriatedPersonalAssetIds.includes(s.assetId)) {
            await this.revokeActiveB10SharesForAsset(sys, s, now.getTime(), nowIso, `lc-repat:${eventKind}`);
            albumStripIds.push(s.assetId);
            nextStored = {
              ...nextStored,
              libraryScopeId: personalLibraryScopeId(targetActorId),
              scopeKind: "personal",
              albumIds: Object.freeze([]),
              activeShareIds: Object.freeze([]),
              updatedAt: nowIso,
            };
            changed = true;
          } else if (decision.scheduledPersonalErasureAssetIds.includes(s.assetId)) {
            await this.revokeActiveB10SharesForAsset(sys, s, now.getTime(), nowIso, `lc-erase:${eventKind}`);
            albumStripIds.push(s.assetId);
            nextStored = {
              ...nextStored,
              lifecycleState: "pending_erasure",
              albumIds: Object.freeze([]),
              activeShareIds: Object.freeze([]),
              updatedAt: nowIso,
            };
            changed = true;
          } else if (
            decision.guardianshipTransferredAssetIds.includes(s.assetId) &&
            decision.newStewardActorId !== null
          ) {
            await this.revokeActiveB10SharesForAsset(
              sys,
              s,
              now.getTime(),
              nowIso,
              `lc-guard:${eventKind}`,
              targetActorId,
            );
            const prevRevoked = Array.isArray(s.revokedGuardianActorIds) ? s.revokedGuardianActorIds : [];
            const nextRevoked = prevRevoked.includes(targetActorId)
              ? prevRevoked
              : [...prevRevoked, targetActorId];
            nextStored = {
              ...nextStored,
              ownerActorId: s.ownerActorId === targetActorId ? decision.newStewardActorId : s.ownerActorId,
              revokedGuardianActorIds: Object.freeze(nextRevoked),
              updatedAt: nowIso,
            };
            changed = true;
          } else if (decision.restrictedMultiPersonAssetIds.includes(s.assetId)) {
            await this.revokeActiveB10SharesForAsset(
              sys,
              s,
              now.getTime(),
              nowIso,
              `lc-rest:${eventKind}`,
              targetActorId,
            );
            nextStored = {
              ...nextStored,
              externalRedistributionRestricted: true,
              ownerActorId:
                decision.electedSuccessorAdminActorId !== null && s.ownerActorId === targetActorId
                  ? decision.electedSuccessorAdminActorId
                  : s.ownerActorId,
              updatedAt: nowIso,
            };
            changed = true;
          }

          if (changed) {
            await this.runtime.updateRecord(sys, {
              collection: B11_ASSETS_COLLECTION,
              id: s.assetId,
              expectedVersion: aEnv.version,
              data: nextStored as unknown as JsonObject,
              idempotencyKey: `b11-ast-lc:${s.assetId}:v${aEnv.version}:${eventKind}`,
            });
          }
        }

        if (albumStripIds.length > 0) {
          await this.stripAssetsFromScopeAlbums(
            sys,
            hh.libraryScopeId,
            albumStripIds,
            nowIso,
            `lc:${eventKind}:${targetActorId}`,
          );
        }

        await this.runtime.appendAudit(sys, {
          action: `library.b11.lifecycle_${eventKind}`,
          resourceType: B11_HOUSEHOLDS_COLLECTION,
          resourceId: householdId,
          details: {
            actorId: actor.actorId,
            ruleId: decision.ruleId,
            targetActorId,
            householdStatusAfter: decision.householdStatusAfter,
            electedSuccessorAdminActorId: decision.electedSuccessorAdminActorId,
            newStewardActorId: decision.newStewardActorId,
          },
        });

        return {
          household: updatedHh,
          decision,
        };
      },
    );
  }
}
