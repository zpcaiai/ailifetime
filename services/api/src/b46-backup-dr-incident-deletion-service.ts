import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MAX_STEP_UP_TTL_MS,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import { B10_REVOCATION_SLO_SECONDS } from "./b10-export-share-engine.js";
import {
  B10_EXPORTS_COLLECTION,
  B10_INVALIDATION_RECEIPTS_COLLECTION,
  B10_SHARES_COLLECTION,
} from "./b10-export-share-service.js";
import { B21_SHARES_COLLECTION } from "./b21-child-safeguards-service.js";
import {
  B28_DELIVERY_ASSETS_COLLECTION,
  B28_ORDERS_COLLECTION,
} from "./b28-orders-digital-delivery-service.js";
import { B44_VENDORS_COLLECTION } from "./b44-privacy-security-compliance-service.js";
import {
  B46_BACKUP_DOMAINS,
  B46_EMERGENCY_SWITCH_KINDS,
  B46_ILLUSTRATIVE_AI_DISCLOSURE,
  B46_INCIDENT_CATEGORIES,
  B46_INCIDENT_SEVERITIES,
  B46_INCIDENT_STATES,
  B46_MAX_FORENSIC_HOLD_DAYS,
  B46_MAX_GENERAL_BACKUP_RETENTION_DAYS,
  B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS,
  B46_POLICY_VERSIONS,
  B46_SWITCH_PROPOSAL_TTL_MINUTES,
  approveAndApplyB46EmergencySwitchProposal,
  assertB46ClosedObjectKeys,
  assertB46NoSensitiveContent,
  b46Sha256,
  buildB46DeletionTombstone,
  buildB46DeletionVerificationReport,
  buildB46EmergencySwitchProposal,
  createB46IncidentRecord,
  defaultB46EmergencySwitchState,
  encryptB46BackupSnapshotPayload,
  evaluateB46CleanRoomRestoreAndConsistency,
  generateB46Aes256KeyHex,
  optionalB46Identifier,
  requireB46IdempotencyKey,
  requireB46Identifier,
  requireB46PositiveInt,
  requireB46SafeText,
  requireB46Sha256,
  requireB46StrictBoolean,
  requireB46UtcIso,
  transitionB46IncidentState,
  validateAndBuildB46BackupCatalog,
  validateAndBuildB46ForensicCopyRecord,
  verifyAndBuildB46VendorDeletionReceipt,
  type B46BackupCatalogRecord,
  type B46BackupKeyMetadataRecord,
  type B46CleanRoomRestoreDrillReport,
  type B46DeletionTombstoneRecord,
  type B46DeletionVerificationReport,
  type B46EmergencySwitchProposalRecord,
  type B46EmergencySwitchStateRecord,
  type B46EncryptedBackupSnapshotRecord,
  type B46ForensicCopyRecord,
  type B46IncidentRecord,
  type B46PlaintextBackupPayload,
  type B46SnapshotConsentItem,
  type B46SnapshotLedgerBalanceItem,
  type B46SnapshotObjectItem,
  type B46SnapshotShareItem,
  type B46SnapshotUserItem,
  type B46VendorDeletionReceiptRecord,
} from "./b46-backup-dr-incident-deletion-engine.js";

export const B46_KEYRING_COLLECTION = "recovery.b46-backup-keyring";
export const B46_CATALOGS_COLLECTION = "recovery.b46-backup-catalogs";
export const B46_SNAPSHOTS_COLLECTION = "recovery.b46-backup-snapshots";
export const B46_RESTORE_DRILLS_COLLECTION = "recovery.b46-restore-drills";
export const B46_INCIDENTS_COLLECTION = "recovery.b46-incidents";
export const B46_FORENSICS_COLLECTION = "recovery.b46-forensic-copies";
export const B46_TOMBSTONES_COLLECTION = "recovery.b46-deletion-tombstones";
export const B46_VENDOR_SECRETS_COLLECTION = "recovery.b46-vendor-secrets";
export const B46_VENDOR_RECEIPTS_COLLECTION = "recovery.b46-vendor-deletion-receipts";
export const B46_SWITCH_STATE_COLLECTION = "recovery.b46-emergency-switches";
export const B46_SWITCH_PROPOSALS_COLLECTION = "recovery.b46-switch-proposals";
export const B46_PURGE_RECEIPTS_COLLECTION = "recovery.b46-purge-receipts";
export const B46_ACTIONS_COLLECTION = "recovery.b46-actions";

const MEDIA_INTAKE_COLLECTION = "media.intake-results";
const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";

export const B46_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B46_KEYRING_COLLECTION,
  B46_CATALOGS_COLLECTION,
  B46_SNAPSHOTS_COLLECTION,
  B46_RESTORE_DRILLS_COLLECTION,
  B46_INCIDENTS_COLLECTION,
  B46_FORENSICS_COLLECTION,
  B46_TOMBSTONES_COLLECTION,
  B46_VENDOR_SECRETS_COLLECTION,
  B46_VENDOR_RECEIPTS_COLLECTION,
  B46_SWITCH_STATE_COLLECTION,
  B46_SWITCH_PROPOSALS_COLLECTION,
  B46_PURGE_RECEIPTS_COLLECTION,
  B46_ACTIONS_COLLECTION,
]);

export const ALLOWED_B46_PURPOSES: ReadonlySet<string> = new Set([
  "product_operation",
  "compliance_audit",
  "privacy_rights",
  "safety_moderation",
  "finance_operations",
]);

const B46_READ_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "privacy_officer",
  "auditor",
  "moderator",
  "finance_operator",
  "support_agent",
  "service_account",
]);

const B46_MUTATION_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "privacy_officer",
  "service_account",
]);

const B46_HUMAN_SWITCH_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "privacy_officer",
  "finance_operator",
]);

const FORBIDDEN_EXTERNAL_OR_SUBJECT_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "guardian",
  "household_admin",
  "studio_operator",
  "partner_admin",
  "partner_employee",
]);

const MAX_CAS_RETRIES = 6;
const STALE_CLAIM_TTL_MS = 15_000;
const HEX_SECRET_256_RE = /^[a-f0-9]{64}$/u;

interface StoredB46KeyringEntry {
  readonly metadata: B46BackupKeyMetadataRecord;
  readonly keyMaterialHex: string | null;
}

interface StoredB46VendorSecretEntry {
  readonly vendorId: string;
  readonly tenantId: string;
  readonly signingSecretHex: string;
  readonly secretFingerprintSha256: string;
  readonly updatedByActorId: string;
  readonly updatedAt: string;
}

export interface B46VendorSecretMetadataView {
  readonly vendorId: string;
  readonly tenantId: string;
  readonly secretFingerprintSha256: string;
  readonly updatedByActorId: string;
  readonly updatedAt: string;
}

export interface B46PublicBackupSnapshotView {
  readonly snapshotId: string;
  readonly tenantId: string;
  readonly catalogId: string;
  readonly catalogDigestSha256: string;
  readonly policyVersion: B46EncryptedBackupSnapshotRecord["policyVersion"];
  readonly encryptionKeyId: string;
  readonly encryptionAlgorithm: "AES-256-GCM";
  readonly plaintextManifestSha256: string;
  readonly ciphertextSha256: string;
  readonly containsSensitiveMedia: boolean;
  readonly capturedAt: string;
  readonly expiresAt: string;
  readonly status: B46EncryptedBackupSnapshotRecord["status"];
  readonly destroyedAt: string | null;
  readonly destructionReceiptSha256: string | null;
}

export interface B46PurgeExecutionReceipt {
  readonly purgeId: string;
  readonly tenantId: string;
  readonly executedAt: string;
  readonly destroyedSnapshotsCount: number;
  readonly destroyedSnapshotIds: readonly string[];
  readonly destroyedForensicCopiesCount: number;
  readonly destroyedForensicCopyIds: readonly string[];
  readonly skippedActiveLegalHoldForensicCount: number;
  readonly receiptDigestSha256: string;
}

export interface B46BatchRevocationSummary {
  readonly revokedB10SharesCount: number;
  readonly revokedB10ExportsCount: number;
  readonly revokedB21RestrictedSharesCount: number;
  readonly revokedB28DeliveryAssetsCount: number;
  readonly totalRevokedCount: number;
}

interface StoredB46ActionEnvelope {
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
    actorId: "system:b46-recovery-incident-deletion",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin", "privacy_officer"],
    guardianVerified: true,
    permissions: ["*", "consent:read:any"],
    purpose: "product_operation",
    requestId: requestId ?? `req-b46-${randomUUID()}`,
    stepUp: true,
  };
}

function isServiceAccountActor(actor: ActorContext): boolean {
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  return actor.identityKind === "service_account" || roles.includes("service_account");
}

function assertFreshHumanStepUp(actor: ActorContext, nowMs: number, label: string): void {
  if (actor.stepUp !== true) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Step-up authentication is required for ${label}`,
      { details: { reasonCode: "STEP_UP_REQUIRED" } },
    );
  }
  if (typeof actor.stepUpExpiresAt === "string") {
    const expMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs || expMs - nowMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `Step-up authentication has expired for ${label}`);
    }
  }
  if (typeof actor.stepUpIssuedAt === "string") {
    const issMs = Date.parse(actor.stepUpIssuedAt);
    if (!Number.isFinite(issMs) || issMs > nowMs + 5_000 || nowMs - issMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `Step-up session exceeded maximum TTL for ${label}`);
    }
  }
}

export function assertAuthenticatedB46Actor(
  actor: ActorContext,
  mode: "read" | "mutate" | "two_person_switch",
  nowMs: number,
): void {
  if (!actor.actorId || !actor.tenantId || actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B46 backup, DR, incident response, or deletion governance",
    );
  }
  if (!ALLOWED_B46_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted for B46 recovery, incident, and deletion operations`,
    );
  }

  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  const isSvc = isServiceAccountActor(actor);

  if (mode === "two_person_switch") {
    if (isSvc) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "B46-R05 two-person emergency switch control requires distinct human operators with step-up authentication, not a service_account",
        { details: { reasonCode: "HUMAN_TWO_PERSON_CONTROL_REQUIRED" } },
      );
    }
    if (!roles.some((r) => B46_HUMAN_SWITCH_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller role lacks authority to propose or approve B46 two-person emergency switches",
      );
    }
    assertFreshHumanStepUp(actor, nowMs, "B46 two-person emergency switch control");
    return;
  }

  if (mode === "mutate") {
    const hasMutateRole = isSvc || roles.some((r) => B46_MUTATION_ROLES.has(r));
    // An auditor-only principal must never mutate even if other reader checks pass
    if (!hasMutateRole || (roles.includes("auditor") && !roles.some((r) => B46_MUTATION_ROLES.has(r)))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only platform_admin, privacy_officer, or service_account principals may execute B46 recovery, incident, or deletion mutations",
      );
    }
    if (!isSvc) {
      assertFreshHumanStepUp(actor, nowMs, "B46 recovery, incident, and deletion mutation");
    }
    return;
  }

  // mode === "read"
  const hasReadRole = isSvc || roles.some((r) => B46_READ_ROLES.has(r));
  if (!hasReadRole) {
    if (roles.some((r) => FORBIDDEN_EXTERNAL_OR_SUBJECT_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Consumer, guardian, studio, or partner roles cannot access internal B46 backup, DR, incident, or forensic endpoints",
      );
    }
    throw new DomainError("AUTH_FORBIDDEN", "Caller role lacks B46 operations read authority");
  }
}

function requireGovernanceTicketAndReason(
  actor: ActorContext,
  obj: Record<string, unknown>,
  defaultLabel: string,
): { readonly caseTicketId: string; readonly reason: string } {
  if (isServiceAccountActor(actor)) {
    return {
      caseTicketId:
        obj.caseTicketId !== undefined
          ? requireB46Identifier(obj.caseTicketId, "caseTicketId")
          : "SVC-AUTO-B46",
      reason:
        typeof obj.reason === "string" && obj.reason.trim().length >= 4
          ? requireB46SafeText(obj.reason, "reason", { minLength: 4, maxLength: 240 })
          : `Automated ${defaultLabel}`,
    };
  }
  return {
    caseTicketId: requireB46Identifier(obj.caseTicketId, "caseTicketId"),
    reason: requireB46SafeText(obj.reason, "reason", { minLength: 4, maxLength: 240 }),
  };
}

function projectPublicSnapshot(
  rec: B46EncryptedBackupSnapshotRecord,
): B46PublicBackupSnapshotView {
  return Object.freeze({
    snapshotId: rec.snapshotId,
    tenantId: rec.tenantId,
    catalogId: rec.catalogId,
    catalogDigestSha256: rec.catalogDigestSha256,
    policyVersion: rec.policyVersion,
    encryptionKeyId: rec.encryptionKeyId,
    encryptionAlgorithm: rec.encryptionAlgorithm,
    plaintextManifestSha256: rec.plaintextManifestSha256,
    ciphertextSha256: rec.ciphertextSha256,
    containsSensitiveMedia: rec.containsSensitiveMedia,
    capturedAt: rec.capturedAt,
    expiresAt: rec.expiresAt,
    status: rec.status,
    destroyedAt: rec.destroyedAt,
    destructionReceiptSha256: rec.destructionReceiptSha256,
  });
}

async function tryGetRecord<T extends JsonObject = JsonObject>(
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

export class B46BackupDrIncidentDeletionService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly clock: () => Date;
  private readonly appEnvironment: string;

  constructor(
    runtime: LifeTimeMachineRuntimePort,
    options: { readonly now?: () => Date; readonly appEnvironment?: string } = {},
  ) {
    this.runtime = runtime;
    this.clock = options.now ?? (() => this.runtime.currentTime());
    this.appEnvironment = options.appEnvironment ?? "development";
  }

  getPolicyDescriptor(actor?: ActorContext): JsonObject {
    if (actor !== undefined) {
      assertAuthenticatedB46Actor(actor, "read", this.clock().getTime());
    }
    return Object.freeze({
      batchId: "B46",
      supportedPolicyVersions: [...B46_POLICY_VERSIONS],
      backupDomains: [...B46_BACKUP_DOMAINS],
      incidentCategories: [...B46_INCIDENT_CATEGORIES],
      incidentSeverities: [...B46_INCIDENT_SEVERITIES],
      incidentStates: [...B46_INCIDENT_STATES],
      emergencySwitchKinds: [...B46_EMERGENCY_SWITCH_KINDS],
      maxSensitiveMediaBackupRetentionDays: B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS,
      maxGeneralBackupRetentionDays: B46_MAX_GENERAL_BACKUP_RETENTION_DAYS,
      maxForensicHoldDays: B46_MAX_FORENSIC_HOLD_DAYS,
      switchProposalTtlMinutes: B46_SWITCH_PROPOSAL_TTL_MINUTES,
      illustrativeAiDisclosure: B46_ILLUSTRATIVE_AI_DISCLOSURE,
      invariants: Object.freeze({
        sixDomainRpoRtoEncryptedIsolatedCatalog: true,
        sensitiveMediaBackupsBoundedTo35DaysNeverIndefinite: true,
        cleanRoomFiveWayConsistencyAndZeroProductionSideEffects: true,
        autoTombstoneReplayPreventsDeletedUserOrMediaResurrection: true,
        forensicCopiesRequireBoundedLegalHoldLeastPrivilegeAndExpiryPurge: true,
        hmacVerifiedVendorDeletionReceiptsAndLifecyclePurgeProofs: true,
        fiveTwoPersonSodAuthenticatedEmergencyProtectionSwitches: true,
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
    ownerActorId: string | null,
    data: JsonObject,
    idemPrefix: string,
  ): Promise<RecordEnvelope<JsonObject>> {
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const existing = await tryGetRecord<JsonObject>(this.runtime, sys, collection, id);
      try {
        if (existing === undefined) {
          const created = await this.runtime.createRecord(sys, {
            collection,
            id,
            processingPurpose: sys.purpose,
            ownerActorId,
            participantIds: [],
            data,
            idempotencyKey: `${idemPrefix}:create:${id}:${randomUUID().slice(0, 8)}`,
          });
          return created.value;
        }
        const updateActor =
          existing.processingPurpose === sys.purpose
            ? sys
            : { ...sys, purpose: existing.processingPurpose };
        const updated = await this.runtime.updateRecord(updateActor, {
          collection,
          id,
          expectedVersion: existing.version,
          data,
          idempotencyKey: `${idemPrefix}:upd:${id}:v${existing.version}:${randomUUID().slice(0, 8)}`,
        });
        return updated.value;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
    throw new DomainError("VERSION_CONFLICT", `Concurrent update conflict on ${collection}/${id}`, {
      retryable: true,
    });
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: JsonObject;
    readonly onExecute: (actionId: string, nowIso: string) => Promise<T>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idem = requireB46IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = b46Sha256(
      `${params.actor.tenantId}\0${params.actor.actorId}\0${params.actionName}\0${idem}`,
    );
    const fingerprintSha256 = b46Sha256({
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
        B46_ACTIONS_COLLECTION,
        actionId,
      );

      if (existingEnv === undefined) {
        const claimData: StoredB46ActionEnvelope = Object.freeze({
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
            collection: B46_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "product_operation",
            ownerActorId: params.actor.actorId,
            participantIds: [],
            data: claimData as unknown as JsonObject,
            idempotencyKey: `b46-act-claim:${actionId}:${claimNonce}`,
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
        const stored = existingEnv.data as unknown as StoredB46ActionEnvelope;
        if (
          stored.fingerprintSha256 !== fingerprintSha256 ||
          stored.actionName !== params.actionName
        ) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idem}' was already used with a different B46 request payload or operation`,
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
          if (
            Number.isFinite(startedMs) &&
            this.clock().getTime() - startedMs < STALE_CLAIM_TTL_MS
          ) {
            await delay(25);
            continue;
          }
        }
        const reclaimData: StoredB46ActionEnvelope = Object.freeze({
          ...stored,
          status: "in_progress",
          claimNonce,
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const updated = await this.runtime.updateRecord(params.sys, {
            collection: B46_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existingEnv.version,
            data: reclaimData as unknown as JsonObject,
            idempotencyKey: `b46-act-reclaim:${actionId}:v${existingEnv.version}:${claimNonce}`,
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
        `Concurrent B46 idempotent action '${params.actionName}' contention; retry`,
        { retryable: true },
      );
    }

    const execNowIso = this.clock().toISOString();
    try {
      const result = await params.onExecute(actionId, execNowIso);
      const completedData: StoredB46ActionEnvelope = Object.freeze({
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
        collection: B46_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimedVersion,
        data: completedData as unknown as JsonObject,
        idempotencyKey: `b46-act-done:${actionId}:v${claimedVersion}:${claimNonce}`,
      });
      return Object.freeze({ value: result, replayed: false });
    } catch (err) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B46_ACTIONS_COLLECTION,
        actionId,
      );
      if (curEnv !== undefined && curEnv.data.claimNonce === claimNonce) {
        try {
          await this.runtime.updateRecord(params.sys, {
            collection: B46_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: curEnv.version,
            data: {
              ...(curEnv.data as unknown as StoredB46ActionEnvelope),
              status: "failed",
              updatedAt: this.clock().toISOString(),
            } as unknown as JsonObject,
            idempotencyKey: `b46-act-fail:${actionId}:v${curEnv.version}:${claimNonce}`,
          });
        } catch {
          // Preserve primary domain failure
        }
      }
      throw err;
    }
  }

  // =========================================================================
  // 1. Backup Encryption Keyring Management & Crypto-Shredding (Negative Case 1)
  // =========================================================================

  async registerBackupEncryptionKey(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46BackupKeyMetadataRecord; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload ?? {},
      ["keyId", "rotatePreviousKeyId", "reason", "caseTicketId"],
      "registerBackupEncryptionKey",
    );
    const gov = requireGovernanceTicketAndReason(actor, obj, "registerBackupEncryptionKey");
    const keyId =
      obj.keyId === undefined
        ? `b46key_${randomUUID().replace(/-/g, "").slice(0, 20)}`
        : requireB46Identifier(obj.keyId, "keyId");
    const rotatePreviousKeyId = optionalB46Identifier(
      obj.rotatePreviousKeyId,
      "rotatePreviousKeyId",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b46.registerBackupEncryptionKey",
      idempotencyKeyRaw,
      fingerprintPayload: {
        keyId: typeof obj.keyId === "string" ? obj.keyId : null,
        rotatePreviousKeyId,
        caseTicketId: gov.caseTicketId,
        reason: gov.reason,
      },
      onExecute: async (_actionId, nowIso) => {
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_KEYRING_COLLECTION,
          keyId,
        );
        if (existing !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Backup encryption key '${keyId}' already exists`,
          );
        }

        if (rotatePreviousKeyId !== null) {
          const prevEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B46_KEYRING_COLLECTION,
            rotatePreviousKeyId,
          );
          if (prevEnv === undefined) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Previous backup key '${rotatePreviousKeyId}' was not found`,
            );
          }
          const prevStored = prevEnv.data as unknown as StoredB46KeyringEntry;
          if (prevStored.metadata.keyState === "active") {
            const rotatedEntry: StoredB46KeyringEntry = Object.freeze({
              metadata: Object.freeze({
                ...prevStored.metadata,
                keyState: "rotated",
                rotatedAt: nowIso,
              }),
              // Keep keyMaterialHex available for historical snapshot decryption until key destruction!
              keyMaterialHex: prevStored.keyMaterialHex,
            });
            await this.upsertDurableRecord(
              sys,
              B46_KEYRING_COLLECTION,
              rotatePreviousKeyId,
              actor.actorId,
              rotatedEntry as unknown as JsonObject,
              "b46-key-rot",
            );
          }
        }

        const keyMaterialHex = generateB46Aes256KeyHex();
        const metadata: B46BackupKeyMetadataRecord = Object.freeze({
          keyId,
          tenantId: actor.tenantId,
          algorithm: "AES-256-GCM",
          keyState: "active",
          keyFingerprintSha256: b46Sha256(`ltm.b46.key-fp.v1:${actor.tenantId}:${keyId}:${keyMaterialHex}`),
          createdAt: nowIso,
          rotatedAt: null,
          destroyedAt: null,
          destructionReason: null,
        });

        const entry: StoredB46KeyringEntry = Object.freeze({
          metadata,
          keyMaterialHex,
        });

        await this.runtime.createRecord(sys, {
          collection: B46_KEYRING_COLLECTION,
          id: keyId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: entry as unknown as JsonObject,
          idempotencyKey: `b46-key-create:${keyId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b46.backup_key.registered",
          resourceType: B46_KEYRING_COLLECTION,
          resourceId: keyId,
          details: {
            keyId,
            keyFingerprintSha256: metadata.keyFingerprintSha256,
            rotatePreviousKeyId,
            caseTicketId: gov.caseTicketId,
          },
        });

        return metadata;
      },
    });
  }

  async listBackupEncryptionKeys(
    actor: ActorContext,
  ): Promise<readonly B46BackupKeyMetadataRecord[]> {
    assertAuthenticatedB46Actor(actor, "read", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const envs = await this.scanAllInCollection<StoredB46KeyringEntry>(
      sys,
      B46_KEYRING_COLLECTION,
      () => true,
    );
    return Object.freeze(
      envs
        .map((e) => (e.data as unknown as StoredB46KeyringEntry).metadata)
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
    );
  }

  async shredOrMarkBackupKeyLost(
    actor: ActorContext,
    keyIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46BackupKeyMetadataRecord; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const keyId = requireB46Identifier(keyIdRaw, "keyId");
    const obj = assertB46ClosedObjectKeys(
      rawPayload ?? {},
      ["markAssociatedSnapshotsCryptoShredded", "reason", "caseTicketId"],
      "shredOrMarkBackupKeyLost",
    );
    const gov = requireGovernanceTicketAndReason(actor, obj, "shredOrMarkBackupKeyLost");
    const markSnapshotsShredded =
      obj.markAssociatedSnapshotsCryptoShredded === undefined
        ? false
        : requireB46StrictBoolean(
            obj.markAssociatedSnapshotsCryptoShredded,
            "markAssociatedSnapshotsCryptoShredded",
          );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b46.shredOrMarkBackupKeyLost:${keyId}`,
      idempotencyKeyRaw,
      fingerprintPayload: {
        keyId,
        markSnapshotsShredded,
        caseTicketId: gov.caseTicketId,
        reason: gov.reason,
      },
      onExecute: async (_actionId, nowIso) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_KEYRING_COLLECTION,
          keyId,
        );
        if (env === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Backup encryption key '${keyId}' was not found`,
          );
        }
        const stored = env.data as unknown as StoredB46KeyringEntry;
        const destroyedMeta: B46BackupKeyMetadataRecord = Object.freeze({
          ...stored.metadata,
          keyState: "lost_or_destroyed",
          destroyedAt: stored.metadata.destroyedAt ?? nowIso,
          destructionReason: gov.reason,
        });
        const shreddedEntry: StoredB46KeyringEntry = Object.freeze({
          metadata: destroyedMeta,
          keyMaterialHex: null,
        });

        await this.upsertDurableRecord(
          sys,
          B46_KEYRING_COLLECTION,
          keyId,
          actor.actorId,
          shreddedEntry as unknown as JsonObject,
          "b46-key-shred",
        );

        let shreddedSnapshotsCount = 0;
        if (markSnapshotsShredded) {
          const snaps = await this.scanAllInCollection<B46EncryptedBackupSnapshotRecord>(
            sys,
            B46_SNAPSHOTS_COLLECTION,
            (s) => s.encryptionKeyId === keyId && s.status === "retained_encrypted",
          );
          for (const sEnv of snaps) {
            const s = sEnv.data as unknown as B46EncryptedBackupSnapshotRecord;
            const receiptSha = b46Sha256({
              snapshotId: s.snapshotId,
              keyId,
              destroyedAt: nowIso,
              mode: "crypto_shredded",
            });
            const updatedSnap: B46EncryptedBackupSnapshotRecord = Object.freeze({
              ...s,
              ciphertextBase64: "",
              status: "crypto_shredded",
              destroyedAt: nowIso,
              destructionReceiptSha256: receiptSha,
            });
            await this.upsertDurableRecord(
              sys,
              B46_SNAPSHOTS_COLLECTION,
              s.snapshotId,
              actor.actorId,
              updatedSnap as unknown as JsonObject,
              "b46-snap-shred",
            );
            shreddedSnapshotsCount += 1;
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "b46.backup_key.destroyed_or_lost",
          resourceType: B46_KEYRING_COLLECTION,
          resourceId: keyId,
          details: {
            keyId,
            markSnapshotsShredded,
            shreddedSnapshotsCount,
            caseTicketId: gov.caseTicketId,
            reason: gov.reason,
          },
        });

        return destroyedMeta;
      },
    });
  }

  // =========================================================================
  // 2. B46-R01 + Constraint 1: Six-Domain Backup Catalog
  // =========================================================================

  async upsertBackupCatalog(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46BackupCatalogRecord; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      ["catalogId", "policyVersion", "domains", "reason", "caseTicketId"],
      "upsertBackupCatalog",
    );
    const gov = requireGovernanceTicketAndReason(actor, obj, "upsertBackupCatalog");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b46.upsertBackupCatalog",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const keyEnvs = await this.scanAllInCollection<StoredB46KeyringEntry>(
          sys,
          B46_KEYRING_COLLECTION,
          (k) => k.metadata.keyState === "active" && k.keyMaterialHex !== null,
        );
        const activeKeyIds = new Set(
          keyEnvs.map((e) => (e.data as unknown as StoredB46KeyringEntry).metadata.keyId),
        );

        const catalog = validateAndBuildB46BackupCatalog({
          tenantId: actor.tenantId,
          ...(obj.catalogId === undefined
            ? {}
            : { catalogId: requireB46Identifier(obj.catalogId, "catalogId") }),
          policyVersion: obj.policyVersion,
          rawDomains: obj.domains,
          activeKeyIds,
          updatedByActorId: actor.actorId,
          caseTicketId: gov.caseTicketId,
          reason: gov.reason,
          nowIso,
        });

        await this.upsertDurableRecord(
          sys,
          B46_CATALOGS_COLLECTION,
          catalog.catalogId,
          actor.actorId,
          catalog as unknown as JsonObject,
          "b46-catalog",
        );

        await this.runtime.appendAudit(sys, {
          action: "b46.backup_catalog.upserted",
          resourceType: B46_CATALOGS_COLLECTION,
          resourceId: catalog.catalogId,
          details: {
            catalogId: catalog.catalogId,
            catalogDigestSha256: catalog.catalogDigestSha256,
            sensitiveRetentionDays:
              catalog.domains.object_manifest.sensitiveMediaMaxRetentionDays,
            caseTicketId: gov.caseTicketId,
          },
        });

        return catalog;
      },
    });
  }

  async getBackupCatalog(
    actor: ActorContext,
    catalogIdRaw?: unknown,
  ): Promise<B46BackupCatalogRecord> {
    assertAuthenticatedB46Actor(actor, "read", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const catalogId =
      catalogIdRaw === undefined
        ? "b46_catalog_default_v1"
        : requireB46Identifier(catalogIdRaw, "catalogId");
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B46_CATALOGS_COLLECTION,
      catalogId,
    );
    if (env === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `B46 backup catalog '${catalogId}' was not found`,
      );
    }
    return env.data as unknown as B46BackupCatalogRecord;
  }

  // =========================================================================
  // 3. B46-R02 + B46-R04 + Constraint 3 + Negative Cases 1 & 2:
  //    Live Encrypted Snapshot Capture & Clean-Room Restore Drills
  // =========================================================================

  private async collectLivePlaintextSnapshotPayload(input: {
    readonly sys: ActorContext;
    readonly snapshotId: string;
    readonly catalog: B46BackupCatalogRecord;
    readonly nowIso: string;
    readonly supplementalUsers: readonly B46SnapshotUserItem[];
    readonly supplementalObjects: readonly B46SnapshotObjectItem[];
    readonly supplementalShares: readonly B46SnapshotShareItem[];
    readonly supplementalConsents: readonly B46SnapshotConsentItem[];
    readonly overrideLedgerBalances: readonly B46SnapshotLedgerBalanceItem[] | null;
    readonly overrideWorkflowStats: B46PlaintextBackupPayload["workflowStats"] | null;
  }): Promise<B46PlaintextBackupPayload> {
    const userMap = new Map<string, B46SnapshotUserItem>();
    for (const u of input.supplementalUsers) {
      userMap.set(u.userId, u);
    }

    const objectMap = new Map<string, B46SnapshotObjectItem>();
    for (const o of input.supplementalObjects) {
      objectMap.set(o.assetId, o);
    }

    // Pull live B07/B05 media intake records (never raw image bytes—only asset manifest metadata!)
    const liveIntakes = await this.scanAllInCollection<Record<string, unknown>>(
      input.sys,
      MEDIA_INTAKE_COLLECTION,
      () => true,
    );
    for (const env of liveIntakes) {
      if (objectMap.has(env.id)) continue;
      const ownerId = env.ownerActorId ?? "system_owner";
      const dataPIds = Array.isArray(env.data.participantIds)
        ? env.data.participantIds.filter((x): x is string => typeof x === "string")
        : [];
      const pIds = dataPIds.length > 0 ? dataPIds : (Array.isArray(env.participantIds) ? env.participantIds : []);
      const rawSha = typeof env.data.sha256 === "string" && /^[a-f0-9]{64}$/u.test(env.data.sha256)
        ? env.data.sha256
        : b46Sha256(`intake:${env.id}:${env.version}`);
      objectMap.set(env.id, {
        assetId: env.id,
        ownerActorId: ownerId,
        participantIds: pIds,
        classification: "sensitive_facial_media",
        sha256: rawSha,
        createdAt: env.createdAt,
      });
      if (env.ownerActorId && !userMap.has(env.ownerActorId)) {
        userMap.set(env.ownerActorId, {
          userId: env.ownerActorId,
          participantIds: pIds.length > 0 ? pIds : [env.ownerActorId],
          status: "active",
        });
      }
    }

    const shareMap = new Map<string, B46SnapshotShareItem>();
    for (const s of input.supplementalShares) {
      shareMap.set(s.shareId, s);
    }

    // Live B10 shares
    const liveB10Shares = await this.scanAllInCollection<Record<string, unknown>>(
      input.sys,
      B10_SHARES_COLLECTION,
      () => true,
    );
    for (const sEnv of liveB10Shares) {
      if (shareMap.has(sEnv.id)) continue;
      const d = sEnv.data;
      const ownerActorId =
        typeof d.ownerActorId === "string" ? d.ownerActorId : (sEnv.ownerActorId ?? "owner");
      const pIds = Array.isArray(d.participantIds)
        ? (d.participantIds.filter((x): x is string => typeof x === "string"))
        : [];
      const assetIds =
        typeof d.sourceAssetId === "string" ? [d.sourceAssetId] : [];
      const st = d.status === "active" ? "active" : "revoked";
      shareMap.set(sEnv.id, {
        shareId: sEnv.id,
        sourceBatch: "B10",
        ownerActorId,
        participantIds: pIds,
        assetIds,
        providerId: typeof d.providerId === "string" ? d.providerId : null,
        status: st,
      });
    }

    // Live B21 restricted shares
    const liveB21Shares = await this.scanAllInCollection<Record<string, unknown>>(
      input.sys,
      B21_SHARES_COLLECTION,
      () => true,
    );
    for (const sEnv of liveB21Shares) {
      if (shareMap.has(sEnv.id)) continue;
      const d = sEnv.data;
      const ownerActorId =
        typeof d.guardianActorId === "string"
          ? d.guardianActorId
          : (sEnv.ownerActorId ?? "guardian");
      const pIds =
        typeof d.minorParticipantId === "string" ? [d.minorParticipantId] : [];
      const st = d.status === "active" ? "active" : "revoked";
      shareMap.set(sEnv.id, {
        shareId: sEnv.id,
        sourceBatch: "B21",
        ownerActorId,
        participantIds: pIds,
        assetIds: [],
        providerId: typeof d.providerId === "string" ? d.providerId : null,
        status: st,
      });
    }

    // Live B28 delivery assets
    const liveB28Assets = await this.scanAllInCollection<Record<string, unknown>>(
      input.sys,
      B28_DELIVERY_ASSETS_COLLECTION,
      () => true,
    );
    for (const aEnv of liveB28Assets) {
      if (shareMap.has(aEnv.id)) continue;
      const d = aEnv.data;
      const ownerActorId = aEnv.ownerActorId ?? "buyer";
      const st = d.status === "active" ? "active" : "revoked";
      shareMap.set(aEnv.id, {
        shareId: aEnv.id,
        sourceBatch: "B28",
        ownerActorId,
        participantIds: Array.isArray(aEnv.participantIds) ? aEnv.participantIds : [],
        assetIds: [aEnv.id],
        providerId: typeof d.providerId === "string" ? d.providerId : null,
        status: st,
      });
    }

    // Live B04 consents
    const consentMap = new Map<string, B46SnapshotConsentItem>();
    for (const c of input.supplementalConsents) {
      consentMap.set(c.consentId, c);
    }
    const liveConsents = await this.runtime.listConsents(input.sys);
    const nowMs = Date.parse(input.nowIso);
    for (const c of liveConsents) {
      if (consentMap.has(c.id)) continue;
      const isExpired = c.expiresAt !== null && Date.parse(c.expiresAt) <= nowMs;
      const st: B46SnapshotConsentItem["status"] =
        c.status === "withdrawn" || c.withdrawnAt !== null
          ? "withdrawn"
          : isExpired
            ? "expired"
            : "active";
      consentMap.set(c.id, {
        consentId: c.id,
        participantId: c.participantId,
        purpose: c.purpose,
        status: st,
      });
    }

    // Live workflows & audit chain
    let workflowStats: B46PlaintextBackupPayload["workflowStats"];
    if (input.overrideWorkflowStats !== null) {
      workflowStats = input.overrideWorkflowStats;
    } else {
      const pendingOutbox = await this.runtime.listOutbox(input.sys, {
        status: "pending",
        limit: 200,
      });
      const deadOutbox = await this.runtime.listOutbox(input.sys, {
        status: "dead",
        limit: 200,
      });
      const auditVerify = await this.runtime.verifyAuditChain(input.sys);
      const latestAudit = await this.runtime.listAudit(input.sys, 1);
      workflowStats = Object.freeze({
        outboxPendingCount: pendingOutbox.length,
        outboxDeadCount: deadOutbox.length,
        auditEntriesCount: auditVerify.entriesChecked,
        auditChainValid: auditVerify.valid,
        auditHeadHash: latestAudit.length > 0 ? latestAudit[0]!.hash : "0".repeat(64),
      });
    }

    // Live ledger trial balance aggregated by currency
    let ledgerBalances: readonly B46SnapshotLedgerBalanceItem[];
    if (input.overrideLedgerBalances !== null) {
      ledgerBalances = input.overrideLedgerBalances;
    } else {
      const trial = await this.runtime.getTrialBalance(input.sys);
      const byCurrency = new Map<
        string,
        { debit: number; credit: number; net: number }
      >();
      for (const row of trial) {
        const cur = byCurrency.get(row.currency) ?? { debit: 0, credit: 0, net: 0 };
        cur.debit += row.debitMinor;
        cur.credit += row.creditMinor;
        cur.net += row.netMinor;
        byCurrency.set(row.currency, cur);
      }
      ledgerBalances = [...byCurrency.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([currency, v]) =>
          Object.freeze({
            currency,
            totalDebitMinor: v.debit,
            totalCreditMinor: v.credit,
            netMinor: v.net,
          }),
        );
    }

    // Live keyring metadata digests (fingerprints only, never raw key bytes!)
    const keyEnvs = await this.scanAllInCollection<StoredB46KeyringEntry>(
      input.sys,
      B46_KEYRING_COLLECTION,
      () => true,
    );
    const keyMetadataDigests = keyEnvs
      .map((e) => (e.data as unknown as StoredB46KeyringEntry).metadata)
      .sort((a, b) => a.keyId.localeCompare(b.keyId))
      .map((m) =>
        Object.freeze({
          keyId: m.keyId,
          keyFingerprintSha256: m.keyFingerprintSha256,
          keyState: m.keyState,
        }),
      );

    const switchState = await this.loadSwitchStateInternal(input.sys, input.nowIso);
    const configDigestSha256 = b46Sha256({
      catalogDigestSha256: input.catalog.catalogDigestSha256,
      policyVersion: input.catalog.policyVersion,
      switchState,
    });

    // Data-minimization guard: actively exclude already-tombstoned users/assets/shares from brand-new snapshots
    const activeTombstones = await this.collectAllActiveTombstones(input.sys);
    const tsUsers = new Set<string>();
    const tsParticipants = new Set<string>();
    const tsAssets = new Set<string>();
    for (const ts of activeTombstones) {
      if (Date.parse(ts.requestedAt) > Date.parse(input.nowIso)) continue;
      for (const u of ts.targetUserIds) tsUsers.add(u);
      for (const p of ts.targetParticipantIds) tsParticipants.add(p);
      for (const a of ts.targetAssetIds) tsAssets.add(a);
    }
    const filteredUsers = [...userMap.values()].filter(
      (u) => !tsUsers.has(u.userId) && !u.participantIds.some((p) => tsParticipants.has(p)),
    );
    const filteredObjects = [...objectMap.values()].filter(
      (o) =>
        !tsAssets.has(o.assetId) &&
        !tsUsers.has(o.ownerActorId) &&
        !o.participantIds.some((p) => tsParticipants.has(p)),
    );
    const filteredShares = [...shareMap.values()].map((s) =>
      tsUsers.has(s.ownerActorId) ||
      s.participantIds.some((p) => tsParticipants.has(p)) ||
      s.assetIds.some((a) => tsAssets.has(a))
        ? { ...s, status: "revoked" as const }
        : s,
    );

    return Object.freeze({
      snapshotId: input.snapshotId,
      tenantId: input.sys.tenantId,
      catalogId: input.catalog.catalogId,
      catalogDigestSha256: input.catalog.catalogDigestSha256,
      capturedAtIso: input.nowIso,
      users: Object.freeze(filteredUsers),
      objects: Object.freeze(filteredObjects),
      shares: Object.freeze(filteredShares),
      consents: Object.freeze([...consentMap.values()]),
      workflowStats,
      ledgerBalances: Object.freeze(ledgerBalances),
      keyMetadataDigests: Object.freeze(keyMetadataDigests),
      configDigestSha256,
    });
  }

  async captureEncryptedBackupSnapshot(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46PublicBackupSnapshotView; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload ?? {},
      [
        "snapshotId",
        "catalogId",
        "encryptionKeyId",
        "retentionDays",
        "capturedAtIso",
        "users",
        "objects",
        "shares",
        "consents",
        "ledgerBalances",
        "workflowStats",
        "reason",
        "caseTicketId",
      ],
      "captureEncryptedBackupSnapshot",
    );
    assertB46NoSensitiveContent(obj, "captureEncryptedBackupSnapshot");
    const gov = requireGovernanceTicketAndReason(actor, obj, "captureEncryptedBackupSnapshot");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b46.captureEncryptedBackupSnapshot",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const snapshotId =
          obj.snapshotId === undefined
            ? `b46snap_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB46Identifier(obj.snapshotId, "snapshotId");
        const existingSnap = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_SNAPSHOTS_COLLECTION,
          snapshotId,
        );
        if (existingSnap !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Backup snapshot '${snapshotId}' already exists`,
          );
        }

        const catalogId =
          obj.catalogId === undefined
            ? "b46_catalog_default_v1"
            : requireB46Identifier(obj.catalogId, "catalogId");
        const catEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_CATALOGS_COLLECTION,
          catalogId,
        );
        if (catEnv === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Backup catalog '${catalogId}' must be configured before capturing snapshots`,
          );
        }
        const catalog = catEnv.data as unknown as B46BackupCatalogRecord;

        const encryptionKeyId =
          obj.encryptionKeyId === undefined
            ? catalog.domains.primary_database.encryptionKeyId
            : requireB46Identifier(obj.encryptionKeyId, "encryptionKeyId");
        const keyEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_KEYRING_COLLECTION,
          encryptionKeyId,
        );
        const keyEntry =
          keyEnv === undefined ? null : (keyEnv.data as unknown as StoredB46KeyringEntry);
        if (
          keyEntry === null ||
          keyEntry.metadata.keyState !== "active" ||
          keyEntry.keyMaterialHex === null
        ) {
          throw new DomainError(
            "DEPENDENCY_UNAVAILABLE",
            `Backup encryption key '${encryptionKeyId}' is unavailable or not active`,
            {
              httpStatus: 503,
              details: { reasonCode: "BACKUP_ENCRYPTION_KEY_UNAVAILABLE", encryptionKeyId },
            },
          );
        }

        const capturedAtIso =
          obj.capturedAtIso === undefined
            ? nowIso
            : requireB46UtcIso(obj.capturedAtIso, "capturedAtIso");

        const parseUsers = (): readonly B46SnapshotUserItem[] => {
          if (obj.users === undefined) return [];
          if (!Array.isArray(obj.users) || obj.users.length > 200) {
            throw new DomainError("VALIDATION_FAILED", "users must be an array of 0..200 items");
          }
          return obj.users.map((u, idx) => {
            const uo = assertB46ClosedObjectKeys(
              u,
              ["userId", "participantIds", "status"],
              `users[${idx}]`,
            );
            return Object.freeze({
              userId: requireB46Identifier(uo.userId, `users[${idx}].userId`),
              participantIds: Array.isArray(uo.participantIds)
                ? uo.participantIds.map((p, j) =>
                    requireB46Identifier(p, `users[${idx}].participantIds[${j}]`),
                  )
                : [],
              status: uo.status === "revoked" ? "revoked" : "active",
            });
          });
        };

        const parseObjects = (): readonly B46SnapshotObjectItem[] => {
          if (obj.objects === undefined) return [];
          if (!Array.isArray(obj.objects) || obj.objects.length > 200) {
            throw new DomainError("VALIDATION_FAILED", "objects must be an array of 0..200 items");
          }
          return obj.objects.map((o, idx) => {
            const oo = assertB46ClosedObjectKeys(
              o,
              ["assetId", "ownerActorId", "participantIds", "classification", "sha256", "createdAt"],
              `objects[${idx}]`,
            );
            const cls = oo.classification ?? "sensitive_facial_media";
            if (
              cls !== "sensitive_facial_media" &&
              cls !== "derived_media" &&
              cls !== "export_bundle" &&
              cls !== "business_document"
            ) {
              throw new DomainError("VALIDATION_FAILED", `Invalid objects[${idx}].classification`);
            }
            return Object.freeze({
              assetId: requireB46Identifier(oo.assetId, `objects[${idx}].assetId`),
              ownerActorId: requireB46Identifier(oo.ownerActorId, `objects[${idx}].ownerActorId`),
              participantIds: Array.isArray(oo.participantIds)
                ? oo.participantIds.map((p, j) =>
                    requireB46Identifier(p, `objects[${idx}].participantIds[${j}]`),
                  )
                : [],
              classification: cls,
              sha256:
                oo.sha256 === undefined
                  ? b46Sha256(`asset:${String(oo.assetId)}`)
                  : requireB46Sha256(oo.sha256, `objects[${idx}].sha256`),
              createdAt:
                oo.createdAt === undefined
                  ? capturedAtIso
                  : requireB46UtcIso(oo.createdAt, `objects[${idx}].createdAt`),
            });
          });
        };

        const parseShares = (): readonly B46SnapshotShareItem[] => {
          if (obj.shares === undefined) return [];
          if (!Array.isArray(obj.shares) || obj.shares.length > 200) {
            throw new DomainError("VALIDATION_FAILED", "shares must be an array of 0..200 items");
          }
          return obj.shares.map((s, idx) => {
            const so = assertB46ClosedObjectKeys(
              s,
              ["shareId", "sourceBatch", "ownerActorId", "participantIds", "assetIds", "providerId", "status"],
              `shares[${idx}]`,
            );
            const sb = so.sourceBatch ?? "B10";
            if (sb !== "B10" && sb !== "B21" && sb !== "B28") {
              throw new DomainError("VALIDATION_FAILED", `shares[${idx}].sourceBatch must be B10, B21, or B28`);
            }
            return Object.freeze({
              shareId: requireB46Identifier(so.shareId, `shares[${idx}].shareId`),
              sourceBatch: sb,
              ownerActorId: requireB46Identifier(so.ownerActorId, `shares[${idx}].ownerActorId`),
              participantIds: Array.isArray(so.participantIds)
                ? so.participantIds.map((p, j) =>
                    requireB46Identifier(p, `shares[${idx}].participantIds[${j}]`),
                  )
                : [],
              assetIds: Array.isArray(so.assetIds)
                ? so.assetIds.map((a, j) =>
                    requireB46Identifier(a, `shares[${idx}].assetIds[${j}]`),
                  )
                : [],
              providerId: optionalB46Identifier(so.providerId, `shares[${idx}].providerId`),
              status: so.status === "revoked" ? "revoked" : "active",
            });
          });
        };

        const parseConsents = (): readonly B46SnapshotConsentItem[] => {
          if (obj.consents === undefined) return [];
          if (!Array.isArray(obj.consents) || obj.consents.length > 200) {
            throw new DomainError("VALIDATION_FAILED", "consents must be an array of 0..200 items");
          }
          return obj.consents.map((c, idx) => {
            const co = assertB46ClosedObjectKeys(
              c,
              ["consentId", "participantId", "purpose", "status"],
              `consents[${idx}]`,
            );
            const st = co.status ?? "active";
            if (st !== "active" && st !== "withdrawn" && st !== "expired") {
              throw new DomainError("VALIDATION_FAILED", `Invalid consents[${idx}].status`);
            }
            return Object.freeze({
              consentId: requireB46Identifier(co.consentId, `consents[${idx}].consentId`),
              participantId: requireB46Identifier(co.participantId, `consents[${idx}].participantId`),
              purpose: requireB46Identifier(co.purpose, `consents[${idx}].purpose`),
              status: st,
            });
          });
        };

        let overrideLedgerBalances: readonly B46SnapshotLedgerBalanceItem[] | null = null;
        if (obj.ledgerBalances !== undefined) {
          if (!Array.isArray(obj.ledgerBalances)) {
            throw new DomainError("VALIDATION_FAILED", "ledgerBalances must be an array");
          }
          overrideLedgerBalances = obj.ledgerBalances.map((lb, idx) => {
            const lo = assertB46ClosedObjectKeys(
              lb,
              ["currency", "totalDebitMinor", "totalCreditMinor", "netMinor"],
              `ledgerBalances[${idx}]`,
            );
            return Object.freeze({
              currency: requireB46Identifier(lo.currency, `ledgerBalances[${idx}].currency`),
              totalDebitMinor: Number(lo.totalDebitMinor ?? 0),
              totalCreditMinor: Number(lo.totalCreditMinor ?? 0),
              netMinor: Number(lo.netMinor ?? 0),
            });
          });
        }

        let overrideWorkflowStats: B46PlaintextBackupPayload["workflowStats"] | null = null;
        if (obj.workflowStats !== undefined) {
          const wo = assertB46ClosedObjectKeys(
            obj.workflowStats,
            [
              "outboxPendingCount",
              "outboxDeadCount",
              "auditEntriesCount",
              "auditChainValid",
              "auditHeadHash",
            ],
            "workflowStats",
          );
          overrideWorkflowStats = Object.freeze({
            outboxPendingCount: requireB46PositiveInt(wo.outboxPendingCount ?? 0, "outboxPendingCount", 0, 1_000_000),
            outboxDeadCount: requireB46PositiveInt(wo.outboxDeadCount ?? 0, "outboxDeadCount", 0, 1_000_000),
            auditEntriesCount: requireB46PositiveInt(wo.auditEntriesCount ?? 0, "auditEntriesCount", 0, 10_000_000),
            auditChainValid: requireB46StrictBoolean(wo.auditChainValid ?? true, "auditChainValid"),
            auditHeadHash:
              wo.auditHeadHash === undefined
                ? "0".repeat(64)
                : requireB46Sha256(wo.auditHeadHash, "auditHeadHash"),
          });
        }

        const plaintextPayload = await this.collectLivePlaintextSnapshotPayload({
          sys,
          snapshotId,
          catalog,
          nowIso: capturedAtIso,
          supplementalUsers: parseUsers(),
          supplementalObjects: parseObjects(),
          supplementalShares: parseShares(),
          supplementalConsents: parseConsents(),
          overrideLedgerBalances,
          overrideWorkflowStats,
        });

        if (
          obj.retentionDays !== undefined &&
          (obj.retentionDays === null ||
            obj.retentionDays === "indefinite" ||
            !Number.isSafeInteger(obj.retentionDays))
        ) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "Constraint 1 violation: backup snapshot retentionDays must be a bounded positive integer",
            {
              httpStatus: 422,
              details: { reasonCode: "SENSITIVE_MEDIA_INDEFINITE_BACKUP_FORBIDDEN" },
            },
          );
        }

        const encryptedSnapshot = encryptB46BackupSnapshotPayload({
          payload: plaintextPayload,
          catalog,
          encryptionKeyId,
          keyMaterialHex: keyEntry.keyMaterialHex,
          ...(obj.retentionDays === undefined ? {} : { retentionDays: obj.retentionDays as number }),
        });

        await this.runtime.createRecord(sys, {
          collection: B46_SNAPSHOTS_COLLECTION,
          id: snapshotId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: encryptedSnapshot as unknown as JsonObject,
          idempotencyKey: `b46-snap-create:${snapshotId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b46.backup_snapshot.captured_encrypted",
          resourceType: B46_SNAPSHOTS_COLLECTION,
          resourceId: snapshotId,
          details: {
            snapshotId,
            catalogId,
            encryptionKeyId,
            containsSensitiveMedia: encryptedSnapshot.containsSensitiveMedia,
            expiresAt: encryptedSnapshot.expiresAt,
            plaintextManifestSha256: encryptedSnapshot.plaintextManifestSha256,
            ciphertextSha256: encryptedSnapshot.ciphertextSha256,
            caseTicketId: gov.caseTicketId,
          },
        });

        return projectPublicSnapshot(encryptedSnapshot);
      },
    });
  }

  async listBackupSnapshots(
    actor: ActorContext,
  ): Promise<readonly B46PublicBackupSnapshotView[]> {
    assertAuthenticatedB46Actor(actor, "read", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const envs = await this.scanAllInCollection<B46EncryptedBackupSnapshotRecord>(
      sys,
      B46_SNAPSHOTS_COLLECTION,
      () => true,
    );
    return Object.freeze(
      envs
        .map((e) => projectPublicSnapshot(e.data as unknown as B46EncryptedBackupSnapshotRecord))
        .sort((a, b) => a.capturedAt.localeCompare(b.capturedAt)),
    );
  }

  private async collectAllActiveTombstones(
    sys: ActorContext,
  ): Promise<readonly B46DeletionTombstoneRecord[]> {
    const b46Envs = await this.scanAllInCollection<B46DeletionTombstoneRecord>(
      sys,
      B46_TOMBSTONES_COLLECTION,
      () => true,
    );
    const out: B46DeletionTombstoneRecord[] = b46Envs.map(
      (e) => e.data as unknown as B46DeletionTombstoneRecord,
    );

    // Also bridge upstream B05 media.deletion-receipts automatically into active tombstones!
    const seenAssetIds = new Set<string>();
    for (const ts of out) {
      for (const a of ts.targetAssetIds) seenAssetIds.add(a);
    }

    const b05Receipts = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      MEDIA_DELETION_RECEIPTS_COLLECTION,
      () => true,
    );
    for (const rEnv of b05Receipts) {
      const assetId = typeof rEnv.data.assetId === "string" ? rEnv.data.assetId : rEnv.id;
      if (!seenAssetIds.has(assetId)) {
        seenAssetIds.add(assetId);
        out.push(
          buildB46DeletionTombstone({
            tombstoneId: `b05_bridge_${assetId}`,
            tenantId: sys.tenantId,
            subjectKind: "media_asset",
            targetAssetIds: [assetId],
            reason: "Upstream B05 media deletion receipt auto-bridge",
            sourceAuthority: "b05_media_deletion",
            requestedByActorId: rEnv.ownerActorId ?? "b05_media_authority",
            nowIso: rEnv.createdAt,
          }),
        );
      }
    }
    return out;
  }

  async runCleanRoomRestoreDrill(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46CleanRoomRestoreDrillReport; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      [
        "drillId",
        "snapshotId",
        "drillEnvironment",
        "useProductionIdentity",
        "liveCustomerMessagingEnabled",
        "livePaymentCaptureEnabled",
        "outboundNotificationSink",
        "outboundPaymentSink",
        "skipTombstoneReplayForFaultTest",
        "injectedResurrectedUserIds",
        "injectedResurrectedAssetIds",
        "observedRestoreDurationSeconds",
        "reason",
        "caseTicketId",
      ],
      "runCleanRoomRestoreDrill",
    );
    const gov = requireGovernanceTicketAndReason(actor, obj, "runCleanRoomRestoreDrill");
    const snapshotId = requireB46Identifier(obj.snapshotId, "snapshotId");

    // Block fault-injection bypass flags in production appEnvironment
    if (
      this.appEnvironment === "production" &&
      (obj.skipTombstoneReplayForFaultTest === true ||
        (Array.isArray(obj.injectedResurrectedUserIds) && obj.injectedResurrectedUserIds.length > 0) ||
        (Array.isArray(obj.injectedResurrectedAssetIds) && obj.injectedResurrectedAssetIds.length > 0))
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Resurrection fault-injection flags are prohibited in production appEnvironment",
      );
    }

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b46.runCleanRoomRestoreDrill",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const drillId =
          obj.drillId === undefined
            ? `b46drill_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB46Identifier(obj.drillId, "drillId");

        const existingDrill = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_RESTORE_DRILLS_COLLECTION,
          drillId,
        );
        if (existingDrill !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Restore drill '${drillId}' already exists`,
          );
        }

        const snapEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_SNAPSHOTS_COLLECTION,
          snapshotId,
        );
        if (snapEnv === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Backup snapshot '${snapshotId}' was not found`,
          );
        }
        const snapshot = snapEnv.data as unknown as B46EncryptedBackupSnapshotRecord;

        const catEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_CATALOGS_COLLECTION,
          snapshot.catalogId,
        );
        if (catEnv === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Backup catalog '${snapshot.catalogId}' referenced by snapshot was not found`,
          );
        }
        const catalog = catEnv.data as unknown as B46BackupCatalogRecord;

        const keyEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_KEYRING_COLLECTION,
          snapshot.encryptionKeyId,
        );
        const keyEntry =
          keyEnv === undefined ? null : (keyEnv.data as unknown as StoredB46KeyringEntry);

        const activeTombstones = await this.collectAllActiveTombstones(sys);

        const drillEnvironment =
          obj.drillEnvironment === undefined
            ? "clean_room_sandbox"
            : String(obj.drillEnvironment);
        if (
          drillEnvironment !== "clean_room_sandbox" &&
          drillEnvironment !== "staging_isolated" &&
          drillEnvironment !== "production_live"
        ) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "drillEnvironment must be 'clean_room_sandbox', 'staging_isolated', or 'production_live'",
          );
        }

        const injectedUsers = Array.isArray(obj.injectedResurrectedUserIds)
          ? obj.injectedResurrectedUserIds.map((u, i) =>
              requireB46Identifier(u, `injectedResurrectedUserIds[${i}]`),
            )
          : [];
        const injectedAssets = Array.isArray(obj.injectedResurrectedAssetIds)
          ? obj.injectedResurrectedAssetIds.map((a, i) =>
              requireB46Identifier(a, `injectedResurrectedAssetIds[${i}]`),
            )
          : [];

        const report = evaluateB46CleanRoomRestoreAndConsistency({
          drillId,
          tenantId: actor.tenantId,
          snapshot,
          catalog,
          keyMaterialHex: keyEntry?.keyMaterialHex ?? null,
          keyMetadata: keyEntry?.metadata ?? null,
          activeTombstones,
          drillEnvironment,
          useProductionIdentity:
            obj.useProductionIdentity === undefined
              ? false
              : requireB46StrictBoolean(obj.useProductionIdentity, "useProductionIdentity"),
          liveCustomerMessagingEnabled:
            obj.liveCustomerMessagingEnabled === undefined
              ? false
              : requireB46StrictBoolean(
                  obj.liveCustomerMessagingEnabled,
                  "liveCustomerMessagingEnabled",
                ),
          livePaymentCaptureEnabled:
            obj.livePaymentCaptureEnabled === undefined
              ? false
              : requireB46StrictBoolean(
                  obj.livePaymentCaptureEnabled,
                  "livePaymentCaptureEnabled",
                ),
          outboundNotificationSink:
            obj.outboundNotificationSink === undefined
              ? "null_drill_sink"
              : requireB46Identifier(obj.outboundNotificationSink, "outboundNotificationSink"),
          outboundPaymentSink:
            obj.outboundPaymentSink === undefined
              ? "null_drill_sink"
              : requireB46Identifier(obj.outboundPaymentSink, "outboundPaymentSink"),
          skipTombstoneReplayForFaultTest:
            obj.skipTombstoneReplayForFaultTest === undefined
              ? false
              : requireB46StrictBoolean(
                  obj.skipTombstoneReplayForFaultTest,
                  "skipTombstoneReplayForFaultTest",
                ),
          injectedResurrectedUserIds: injectedUsers,
          injectedResurrectedAssetIds: injectedAssets,
          observedRestoreDurationSeconds:
            obj.observedRestoreDurationSeconds === undefined
              ? 45
              : requireB46PositiveInt(
                  obj.observedRestoreDurationSeconds,
                  "observedRestoreDurationSeconds",
                  1,
                  86_400,
                ),
          nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B46_RESTORE_DRILLS_COLLECTION,
          id: drillId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: report as unknown as JsonObject,
          idempotencyKey: `b46-drill-create:${drillId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b46.restore_drill.executed",
          resourceType: B46_RESTORE_DRILLS_COLLECTION,
          resourceId: drillId,
          details: {
            drillId,
            snapshotId,
            status: report.status,
            failureReasonCode: report.failureReasonCode,
            scrubbedUsersCount: report.tombstoneReplay.scrubbedUsersCount,
            scrubbedObjectsCount: report.tombstoneReplay.scrubbedObjectsCount,
            reportDigestSha256: report.reportDigestSha256,
            caseTicketId: gov.caseTicketId,
          },
        });

        return report;
      },
    });
  }

  async listRestoreDrills(
    actor: ActorContext,
  ): Promise<readonly B46CleanRoomRestoreDrillReport[]> {
    assertAuthenticatedB46Actor(actor, "read", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const envs = await this.scanAllInCollection<B46CleanRoomRestoreDrillReport>(
      sys,
      B46_RESTORE_DRILLS_COLLECTION,
      () => true,
    );
    return Object.freeze(
      envs
        .map((e) => e.data as unknown as B46CleanRoomRestoreDrillReport)
        .sort((a, b) => a.executedAt.localeCompare(b.executedAt)),
    );
  }

  // =========================================================================
  // 4. Cross-Batch Share & Delivery Revocation Engine (B10 + B21 + B28 + B44)
  // =========================================================================

  private async revokeMatchingLiveSharesAndDeliveries(input: {
    readonly sys: ActorContext;
    readonly nowIso: string;
    readonly matchAllInTenant: boolean;
    readonly targetProviderId?: string | null;
    readonly targetUserIds?: ReadonlySet<string>;
    readonly targetParticipantIds?: ReadonlySet<string>;
    readonly targetAssetIds?: ReadonlySet<string>;
    readonly reasonTag: string;
  }): Promise<B46BatchRevocationSummary> {
    const userSet = input.targetUserIds ?? new Set<string>();
    const partSet = input.targetParticipantIds ?? new Set<string>();
    const assetSet = input.targetAssetIds ?? new Set<string>();
    const providerId = input.targetProviderId ?? null;

    const matchesFilter = (params: {
      readonly ownerId: string | null;
      readonly participantIds: readonly string[];
      readonly assetIds: readonly string[];
      readonly recordProviderId: string | null;
    }): boolean => {
      if (input.matchAllInTenant) return true;
      if (providerId !== null) {
        // When providerId is targeted without narrower subject sets, revoke all shares routed via that provider
        // or, if providerId is unset on legacy share records during a vendor leak containment, match explicit providerId
        if (params.recordProviderId === providerId) return true;
      }
      if (params.ownerId !== null && userSet.has(params.ownerId)) return true;
      if (params.participantIds.some((p) => partSet.has(p) || userSet.has(p))) return true;
      if (params.assetIds.some((a) => assetSet.has(a))) return true;
      return false;
    };

    let revokedB10SharesCount = 0;
    let revokedB10ExportsCount = 0;
    let revokedB21RestrictedSharesCount = 0;
    let revokedB28DeliveryAssetsCount = 0;

    // 1. B10 Shares + Invalidation Receipts
    const b10Shares = await this.scanAllInCollection<Record<string, unknown>>(
      input.sys,
      B10_SHARES_COLLECTION,
      (d) => d.status === "active",
    );
    for (const sEnv of b10Shares) {
      const d = sEnv.data;
      const ownerId =
        typeof d.ownerActorId === "string" ? d.ownerActorId : sEnv.ownerActorId;
      const pIds = Array.isArray(d.participantIds)
        ? d.participantIds.filter((x): x is string => typeof x === "string")
        : [];
      const aIds = typeof d.sourceAssetId === "string" ? [d.sourceAssetId] : [];
      const recProv = typeof d.providerId === "string" ? d.providerId : null;

      if (!matchesFilter({ ownerId, participantIds: pIds, assetIds: aIds, recordProviderId: recProv })) {
        continue;
      }

      const receiptId = `b10inv_b46_${b46Sha256(`${sEnv.id}:${input.reasonTag}:${sEnv.version + 1}`).slice(0, 24)}`;
      const updatedShare = {
        ...d,
        status: "revoked",
        latestInvalidationReceiptId: receiptId,
        revokedAt: d.revokedAt ?? input.nowIso,
        updatedAt: input.nowIso,
      };
      await this.upsertDurableRecord(
        input.sys,
        B10_SHARES_COLLECTION,
        sEnv.id,
        ownerId,
        updatedShare as unknown as JsonObject,
        "b46-rev-b10shr",
      );

      const invReceipt = Object.freeze({
        receiptId,
        tenantId: input.sys.tenantId,
        shareId: sEnv.id,
        exportId: typeof d.exportId === "string" ? d.exportId : "exp_unknown",
        workId: typeof d.workId === "string" ? d.workId : "work_unknown",
        trigger: "admin_revoked",
        cdnCacheTagsPurged: [
          `cdn:b10:share:${sEnv.id}`,
          `cdn:b10:card:${sEnv.id}`,
          `cdn:b10:embed:${sEnv.id}`,
        ],
        shortLinkInvalidated: typeof d.shortCode === "string" ? d.shortCode : sEnv.id,
        embedFrameDisabled: true,
        signedMediaTokensRevokedFromVersion: sEnv.version + 1,
        targetSloSeconds: B10_REVOCATION_SLO_SECONDS,
        invalidationLatencyMs: 5,
        invalidatedWithinSlo: true,
        issuedAt: input.nowIso,
      });
      await this.upsertDurableRecord(
        input.sys,
        B10_INVALIDATION_RECEIPTS_COLLECTION,
        receiptId,
        ownerId,
        invReceipt as unknown as JsonObject,
        "b46-rev-b10rcpt",
      );
      revokedB10SharesCount += 1;
    }

    // 2. B10 Export Packages
    const b10Exports = await this.scanAllInCollection<Record<string, unknown>>(
      input.sys,
      B10_EXPORTS_COLLECTION,
      (d) => d.status === "active",
    );
    for (const eEnv of b10Exports) {
      const d = eEnv.data;
      const ownerId =
        typeof d.ownerActorId === "string" ? d.ownerActorId : eEnv.ownerActorId;
      const pIds = Array.isArray(d.participantIds)
        ? d.participantIds.filter((x): x is string => typeof x === "string")
        : [];
      const aIds = typeof d.sourceAssetId === "string" ? [d.sourceAssetId] : [];
      const recProv = typeof d.providerId === "string" ? d.providerId : null;
      if (!matchesFilter({ ownerId, participantIds: pIds, assetIds: aIds, recordProviderId: recProv })) {
        continue;
      }
      await this.upsertDurableRecord(
        input.sys,
        B10_EXPORTS_COLLECTION,
        eEnv.id,
        ownerId,
        { ...d, status: "revoked", updatedAt: input.nowIso } as unknown as JsonObject,
        "b46-rev-b10exp",
      );
      revokedB10ExportsCount += 1;
    }

    // 3. B21 Restricted Minor Shares
    const b21Shares = await this.scanAllInCollection<Record<string, unknown>>(
      input.sys,
      B21_SHARES_COLLECTION,
      (d) => d.status === "active",
    );
    for (const sEnv of b21Shares) {
      const d = sEnv.data;
      const ownerId =
        typeof d.guardianActorId === "string" ? d.guardianActorId : sEnv.ownerActorId;
      const pIds =
        typeof d.minorParticipantId === "string" ? [d.minorParticipantId] : [];
      const recProv = typeof d.providerId === "string" ? d.providerId : null;
      if (!matchesFilter({ ownerId, participantIds: pIds, assetIds: [], recordProviderId: recProv })) {
        continue;
      }
      await this.upsertDurableRecord(
        input.sys,
        B21_SHARES_COLLECTION,
        sEnv.id,
        ownerId,
        {
          ...d,
          status: "revoked",
          revokedAt: input.nowIso,
          revocationReason: input.reasonTag,
          updatedAt: input.nowIso,
        } as unknown as JsonObject,
        "b46-rev-b21shr",
      );
      revokedB21RestrictedSharesCount += 1;
    }

    // 4. B28 Digital Delivery Assets (plus linked B28 Order buyer/participant check)
    const b28OrderOwners = new Map<string, { buyerId: string | null; participantIds: string[] }>();
    if (!input.matchAllInTenant && (userSet.size > 0 || partSet.size > 0)) {
      const orders = await this.scanAllInCollection<Record<string, unknown>>(
        input.sys,
        B28_ORDERS_COLLECTION,
        () => true,
      );
      for (const oEnv of orders) {
        const buyerId =
          typeof oEnv.data.buyerActorId === "string" ? oEnv.data.buyerActorId : oEnv.ownerActorId;
        const pIds = Array.isArray(oEnv.participantIds) ? [...oEnv.participantIds] : [];
        b28OrderOwners.set(oEnv.id, { buyerId, participantIds: pIds });
      }
    }

    const b28Assets = await this.scanAllInCollection<Record<string, unknown>>(
      input.sys,
      B28_DELIVERY_ASSETS_COLLECTION,
      (d) => d.status === "active",
    );
    for (const aEnv of b28Assets) {
      const d = aEnv.data;
      const ordInfo =
        typeof d.orderId === "string" ? b28OrderOwners.get(d.orderId) : undefined;
      const ownerId = ordInfo?.buyerId ?? aEnv.ownerActorId;
      const pIds = [
        ...(Array.isArray(aEnv.participantIds) ? aEnv.participantIds : []),
        ...(ordInfo?.participantIds ?? []),
      ];
      const recProv = typeof d.providerId === "string" ? d.providerId : null;
      if (
        !matchesFilter({
          ownerId,
          participantIds: pIds,
          assetIds: [aEnv.id],
          recordProviderId: recProv,
        })
      ) {
        continue;
      }
      await this.upsertDurableRecord(
        input.sys,
        B28_DELIVERY_ASSETS_COLLECTION,
        aEnv.id,
        ownerId,
        {
          ...d,
          status: "revoked_consent",
          updatedAt: input.nowIso,
        } as unknown as JsonObject,
        "b46-rev-b28ast",
      );
      revokedB28DeliveryAssetsCount += 1;
    }

    return Object.freeze({
      revokedB10SharesCount,
      revokedB10ExportsCount,
      revokedB21RestrictedSharesCount,
      revokedB28DeliveryAssetsCount,
      totalRevokedCount:
        revokedB10SharesCount +
        revokedB10ExportsCount +
        revokedB21RestrictedSharesCount +
        revokedB28DeliveryAssetsCount,
    });
  }

  // =========================================================================
  // 5. B46-R03 + Constraint 2 + Negative Case 3:
  //    Six-Category Incident Workflow, Vendor Leak Batch Revocation & Forensics
  // =========================================================================

  async openIncident(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46IncidentRecord; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      [
        "incidentId",
        "category",
        "severity",
        "title",
        "summary",
        "affectedProviderId",
        "affectedPartnerId",
        "customerNotificationRequired",
        "regulatorNotificationRequired",
        "caseTicketId",
      ],
      "openIncident",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b46.openIncident",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const incidentId =
          obj.incidentId === undefined
            ? `b46inc_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB46Identifier(obj.incidentId, "incidentId");

        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_INCIDENTS_COLLECTION,
          incidentId,
        );
        if (existing !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Incident '${incidentId}' already exists`,
          );
        }

        const record = createB46IncidentRecord({
          incidentId,
          tenantId: actor.tenantId,
          category: obj.category,
          severity: obj.severity,
          title: obj.title,
          summary: obj.summary,
          affectedProviderId: obj.affectedProviderId,
          affectedPartnerId: obj.affectedPartnerId,
          customerNotificationRequired: obj.customerNotificationRequired,
          regulatorNotificationRequired: obj.regulatorNotificationRequired,
          caseTicketId:
            obj.caseTicketId ??
            (isServiceAccountActor(actor) ? "SVC-AUTO-B46" : undefined),
          openedByActorId: actor.actorId,
          nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B46_INCIDENTS_COLLECTION,
          id: incidentId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b46-inc-create:${incidentId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b46.incident.opened",
          resourceType: B46_INCIDENTS_COLLECTION,
          resourceId: incidentId,
          details: {
            incidentId,
            category: record.category,
            severity: record.severity,
            affectedProviderId: record.affectedProviderId,
            caseTicketId: record.caseTicketId,
          },
        });

        return record;
      },
    });
  }

  async getIncident(actor: ActorContext, incidentIdRaw: unknown): Promise<B46IncidentRecord> {
    assertAuthenticatedB46Actor(actor, "read", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const incidentId = requireB46Identifier(incidentIdRaw, "incidentId");
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B46_INCIDENTS_COLLECTION,
      incidentId,
    );
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Incident '${incidentId}' was not found`);
    }
    return env.data as unknown as B46IncidentRecord;
  }

  async transitionIncident(
    actor: ActorContext,
    incidentIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly incident: B46IncidentRecord;
      readonly batchRevocationSummary: B46BatchRevocationSummary | null;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const incidentId = requireB46Identifier(incidentIdRaw, "incidentId");
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      [
        "targetState",
        "containmentActions",
        "revokeAffectedShares",
        "revokeTenantWideShares",
        "notificationChannels",
        "postmortemSummary",
        "rootCauseCode",
        "preventativeActionItems",
        "reason",
        "caseTicketId",
      ],
      "transitionIncident",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b46.transitionIncident:${incidentId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { incidentId, ...(obj as JsonObject) },
      onExecute: async (_actionId, nowIso) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_INCIDENTS_COLLECTION,
          incidentId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Incident '${incidentId}' was not found`);
        }
        const current = env.data as unknown as B46IncidentRecord;

        const containmentActions = Array.isArray(obj.containmentActions)
          ? obj.containmentActions.map((c, i) =>
              requireB46SafeText(c, `containmentActions[${i}]`, {
                minLength: 3,
                maxLength: 200,
              }),
            )
          : undefined;

        const notificationChannels = Array.isArray(obj.notificationChannels)
          ? obj.notificationChannels.map((c, i) =>
              requireB46Identifier(c, `notificationChannels[${i}]`),
            )
          : undefined;

        const preventativeActionItems = Array.isArray(obj.preventativeActionItems)
          ? obj.preventativeActionItems.map((p, i) =>
              requireB46SafeText(p, `preventativeActionItems[${i}]`, {
                minLength: 4,
                maxLength: 240,
              }),
            )
          : undefined;

        // Negative Case 3: Vendor leak / privacy / security containment batch share revocation!
        let batchRevocationSummary: B46BatchRevocationSummary | null = null;
        const revokeAffectedShares =
          obj.revokeAffectedShares === undefined
            ? false
            : requireB46StrictBoolean(obj.revokeAffectedShares, "revokeAffectedShares");
        const revokeTenantWideShares =
          obj.revokeTenantWideShares === undefined
            ? false
            : requireB46StrictBoolean(obj.revokeTenantWideShares, "revokeTenantWideShares");

        if (revokeAffectedShares || revokeTenantWideShares) {
          if (
            !revokeTenantWideShares &&
            current.affectedProviderId === null
          ) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "revokeAffectedShares requires either incident.affectedProviderId or explicit revokeTenantWideShares: true",
            );
          }
          batchRevocationSummary = await this.revokeMatchingLiveSharesAndDeliveries({
            sys,
            nowIso,
            matchAllInTenant: revokeTenantWideShares,
            targetProviderId: current.affectedProviderId,
            reasonTag: `b46_incident_${incidentId}`,
          });

          // If an upstream B44 vendor record exists for affectedProviderId, quarantine it as well
          if (current.affectedProviderId !== null) {
            const vendorEnv = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B44_VENDORS_COLLECTION,
              current.affectedProviderId,
            );
            if (vendorEnv !== undefined) {
              await this.upsertDurableRecord(
                sys,
                B44_VENDORS_COLLECTION,
                current.affectedProviderId,
                actor.actorId,
                {
                  ...vendorEnv.data,
                  onboardingStatus: "suspended_incident",
                  suspendedByIncidentId: incidentId,
                  updatedAt: nowIso,
                },
                "b46-b44-vendor-suspend",
              );
            }
          }
        }

        const updated = transitionB46IncidentState(current, {
          targetState: obj.targetState,
          ...(containmentActions === undefined ? {} : { containmentActions }),
          ...(notificationChannels === undefined ? {} : { notificationChannels }),
          batchRevokedSharesCount: batchRevocationSummary?.totalRevokedCount ?? 0,
          postmortemSummary: obj.postmortemSummary,
          rootCauseCode: obj.rootCauseCode,
          ...(preventativeActionItems === undefined ? {} : { preventativeActionItems }),
          nowIso,
        });

        await this.upsertDurableRecord(
          sys,
          B46_INCIDENTS_COLLECTION,
          incidentId,
          actor.actorId,
          updated as unknown as JsonObject,
          "b46-inc-upd",
        );

        await this.runtime.appendAudit(sys, {
          action: "b46.incident.transitioned",
          resourceType: B46_INCIDENTS_COLLECTION,
          resourceId: incidentId,
          details: {
            incidentId,
            fromState: current.state,
            toState: updated.state,
            batchRevokedSharesCount: batchRevocationSummary?.totalRevokedCount ?? 0,
          },
        });

        return Object.freeze({
          incident: updated,
          batchRevocationSummary,
        });
      },
    });
  }

  async captureForensicCopy(
    actor: ActorContext,
    incidentIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46ForensicCopyRecord; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const incidentId = requireB46Identifier(incidentIdRaw, "incidentId");
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      [
        "forensicCopyId",
        "legalHoldId",
        "legalHoldAuthority",
        "legalHoldExpiresAtIso",
        "destroyAtIso",
        "allowedActorIds",
        "allowedRoles",
        "evidenceSummary",
        "reason",
        "caseTicketId",
      ],
      "captureForensicCopy",
    );
    const gov = requireGovernanceTicketAndReason(actor, obj, "captureForensicCopy");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b46.captureForensicCopy:${incidentId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { incidentId, ...(obj as JsonObject) },
      onExecute: async (_actionId, nowIso) => {
        const incEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_INCIDENTS_COLLECTION,
          incidentId,
        );
        if (incEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Incident '${incidentId}' was not found`);
        }
        const incident = incEnv.data as unknown as B46IncidentRecord;
        if (incident.state === "closed") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Incident '${incidentId}' is already closed; new forensic copies cannot be attached`,
            { details: { reasonCode: "INCIDENT_ALREADY_CLOSED" } },
          );
        }

        const forensicCopyId =
          obj.forensicCopyId === undefined
            ? `b46for_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB46Identifier(obj.forensicCopyId, "forensicCopyId");

        const existingFor = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_FORENSICS_COLLECTION,
          forensicCopyId,
        );
        if (existingFor !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Forensic copy '${forensicCopyId}' already exists`,
          );
        }

        const record = validateAndBuildB46ForensicCopyRecord({
          forensicCopyId,
          tenantId: actor.tenantId,
          incident,
          legalHoldId: obj.legalHoldId,
          legalHoldAuthority: obj.legalHoldAuthority,
          legalHoldExpiresAtIso: obj.legalHoldExpiresAtIso,
          destroyAtIso: obj.destroyAtIso,
          allowedActorIds: obj.allowedActorIds,
          allowedRoles: obj.allowedRoles,
          evidenceSummary: obj.evidenceSummary,
          createdByActorId: actor.actorId,
          nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B46_FORENSICS_COLLECTION,
          id: forensicCopyId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b46-for-create:${forensicCopyId}`,
        });

        // Link forensicCopyId onto incident record
        const nextLinked = incident.linkedForensicCopyIds.includes(forensicCopyId)
          ? incident.linkedForensicCopyIds
          : [...incident.linkedForensicCopyIds, forensicCopyId];
        const nextInc: B46IncidentRecord = Object.freeze({
          ...incident,
          linkedForensicCopyIds: Object.freeze(nextLinked),
          updatedAt: nowIso,
        });
        await this.upsertDurableRecord(
          sys,
          B46_INCIDENTS_COLLECTION,
          incidentId,
          actor.actorId,
          nextInc as unknown as JsonObject,
          "b46-inc-link-for",
        );

        await this.runtime.appendAudit(sys, {
          action: "b46.forensic_copy.captured",
          resourceType: B46_FORENSICS_COLLECTION,
          resourceId: forensicCopyId,
          details: {
            forensicCopyId,
            incidentId,
            legalHoldId: record.legalHoldId,
            legalHoldExpiresAt: record.legalHoldExpiresAt,
            destroyAt: record.destroyAt,
            allowedActorCount: record.allowedActorIds.length,
            evidenceDigestSha256: record.evidenceDigestSha256,
            caseTicketId: gov.caseTicketId,
          },
        });

        return record;
      },
    });
  }

  async getForensicCopy(
    actor: ActorContext,
    forensicCopyIdRaw: unknown,
  ): Promise<B46ForensicCopyRecord> {
    assertAuthenticatedB46Actor(actor, "read", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const forensicCopyId = requireB46Identifier(forensicCopyIdRaw, "forensicCopyId");
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B46_FORENSICS_COLLECTION,
      forensicCopyId,
    );
    if (env === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Forensic copy '${forensicCopyId}' was not found`,
      );
    }
    const record = env.data as unknown as B46ForensicCopyRecord;

    // Constraint 2: Strict Least-Privilege Access Check FIRST (anti-oracle before destroyed state!)
    const actorRoles = Array.isArray(actor.roles) ? actor.roles : [];
    const hasAllowedRole = actorRoles.some(
      (r) =>
        (r === "platform_admin" || r === "privacy_officer") &&
        record.allowedRoles.includes(r),
    );
    if (!hasAllowedRole || !record.allowedActorIds.includes(actor.actorId)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Constraint 2 least-privilege enforcement: caller is not on the forensic copy responder allowlist",
        { details: { reasonCode: "FORENSIC_LEAST_PRIVILEGE_DENIED" } },
      );
    }

    if (record.status === "destroyed_expired") {
      throw new DomainError(
        "EVIDENCE_EXPIRED",
        `Forensic copy '${forensicCopyId}' has been destroyed after expiry`,
        { httpStatus: 410, details: { reasonCode: "FORENSIC_COPY_DESTROYED_EXPIRED" } },
      );
    }

    return record;
  }

  async releaseForensicLegalHold(
    actor: ActorContext,
    forensicCopyIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46ForensicCopyRecord; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const forensicCopyId = requireB46Identifier(forensicCopyIdRaw, "forensicCopyId");
    const obj = assertB46ClosedObjectKeys(
      rawPayload ?? {},
      ["destroyImmediately", "reason", "caseTicketId"],
      "releaseForensicLegalHold",
    );
    const gov = requireGovernanceTicketAndReason(actor, obj, "releaseForensicLegalHold");
    const destroyImmediately =
      obj.destroyImmediately === undefined
        ? false
        : requireB46StrictBoolean(obj.destroyImmediately, "destroyImmediately");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b46.releaseForensicLegalHold:${forensicCopyId}`,
      idempotencyKeyRaw,
      fingerprintPayload: {
        forensicCopyId,
        destroyImmediately,
        caseTicketId: gov.caseTicketId,
        reason: gov.reason,
      },
      onExecute: async (_actionId, nowIso) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_FORENSICS_COLLECTION,
          forensicCopyId,
        );
        if (env === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Forensic copy '${forensicCopyId}' was not found`,
          );
        }
        const record = env.data as unknown as B46ForensicCopyRecord;
        if (!record.allowedActorIds.includes(actor.actorId) && !isServiceAccountActor(actor)) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Only an allowlisted forensic responder may release a forensic legal hold",
            { details: { reasonCode: "FORENSIC_LEAST_PRIVILEGE_DENIED" } },
          );
        }

        const shouldDestroyNow =
          destroyImmediately || Date.parse(record.destroyAt) <= Date.parse(nowIso);
        const receiptSha = shouldDestroyNow
          ? b46Sha256({
              forensicCopyId,
              destroyedAt: nowIso,
              releasedByActorId: actor.actorId,
            })
          : null;

        const updated: B46ForensicCopyRecord = Object.freeze({
          ...record,
          legalHoldActive: false,
          ...(shouldDestroyNow
            ? {
                evidenceSummary: { purged: true },
                status: "destroyed_expired" as const,
                destroyedAt: nowIso,
                destructionReceiptSha256: receiptSha,
              }
            : {}),
        });

        await this.upsertDurableRecord(
          sys,
          B46_FORENSICS_COLLECTION,
          forensicCopyId,
          actor.actorId,
          updated as unknown as JsonObject,
          "b46-for-rel",
        );

        await this.runtime.appendAudit(sys, {
          action: "b46.forensic_copy.legal_hold_released",
          resourceType: B46_FORENSICS_COLLECTION,
          resourceId: forensicCopyId,
          details: {
            forensicCopyId,
            status: updated.status,
            destroyedAt: updated.destroyedAt,
            caseTicketId: gov.caseTicketId,
          },
        });

        return updated;
      },
    });
  }

  // =========================================================================
  // 6. B46-R04: Tombstones, Vendor Deletion Receipts, Lifecycle Purge & Report
  // =========================================================================

  async registerDeletionTombstone(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly tombstone: B46DeletionTombstoneRecord;
      readonly liveRevocationSummary: B46BatchRevocationSummary;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      [
        "tombstoneId",
        "subjectKind",
        "targetUserIds",
        "targetParticipantIds",
        "targetAssetIds",
        "requiredVendorIds",
        "sourceAuthority",
        "reason",
        "caseTicketId",
      ],
      "registerDeletionTombstone",
    );
    const gov = requireGovernanceTicketAndReason(actor, obj, "registerDeletionTombstone");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b46.registerDeletionTombstone",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const tombstoneId =
          obj.tombstoneId === undefined
            ? `b46ts_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB46Identifier(obj.tombstoneId, "tombstoneId");

        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_TOMBSTONES_COLLECTION,
          tombstoneId,
        );
        if (existing !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Deletion tombstone '${tombstoneId}' already exists`,
          );
        }

        const sourceAuthority =
          obj.sourceAuthority === undefined ? "b46_direct" : obj.sourceAuthority;
        if (
          sourceAuthority !== "b46_direct" &&
          sourceAuthority !== "b05_media_deletion" &&
          sourceAuthority !== "b04_rights_erasure"
        ) {
          throw new DomainError("VALIDATION_FAILED", "Invalid tombstone sourceAuthority");
        }

        const tombstone = buildB46DeletionTombstone({
          tombstoneId,
          tenantId: actor.tenantId,
          subjectKind: obj.subjectKind,
          targetUserIds: obj.targetUserIds,
          targetParticipantIds: obj.targetParticipantIds,
          targetAssetIds: obj.targetAssetIds,
          requiredVendorIds: obj.requiredVendorIds,
          reason: gov.reason,
          sourceAuthority,
          requestedByActorId: actor.actorId,
          nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B46_TOMBSTONES_COLLECTION,
          id: tombstoneId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: tombstone as unknown as JsonObject,
          idempotencyKey: `b46-ts-create:${tombstoneId}`,
        });

        // Immediately revoke all matching live shares, exports, and digital delivery handles!
        const liveRevocationSummary = await this.revokeMatchingLiveSharesAndDeliveries({
          sys,
          nowIso,
          matchAllInTenant: false,
          targetUserIds: new Set(tombstone.targetUserIds),
          targetParticipantIds: new Set(tombstone.targetParticipantIds),
          targetAssetIds: new Set(tombstone.targetAssetIds),
          reasonTag: `b46_tombstone_${tombstoneId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b46.deletion_tombstone.registered",
          resourceType: B46_TOMBSTONES_COLLECTION,
          resourceId: tombstoneId,
          details: {
            tombstoneId,
            subjectKind: tombstone.subjectKind,
            tombstoneDigestSha256: tombstone.tombstoneDigestSha256,
            liveRevokedTotal: liveRevocationSummary.totalRevokedCount,
            caseTicketId: gov.caseTicketId,
          },
        });

        return Object.freeze({
          tombstone,
          liveRevocationSummary,
        });
      },
    });
  }

  async provisionVendorDeletionSigningSecret(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46VendorSecretMetadataView; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      ["vendorId", "signingSecretHex", "reason", "caseTicketId"],
      "provisionVendorDeletionSigningSecret",
    );
    const gov = requireGovernanceTicketAndReason(
      actor,
      obj,
      "provisionVendorDeletionSigningSecret",
    );
    const vendorId = requireB46Identifier(obj.vendorId, "vendorId");

    if (
      obj.signingSecretHex !== undefined &&
      (typeof obj.signingSecretHex !== "string" || !HEX_SECRET_256_RE.test(obj.signingSecretHex))
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "signingSecretHex must be a 64-character lowercase hex string (256-bit HMAC key)",
      );
    }

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b46.provisionVendorDeletionSigningSecret:${vendorId}`,
      idempotencyKeyRaw,
      fingerprintPayload: {
        vendorId,
        secretFp:
          typeof obj.signingSecretHex === "string" ? b46Sha256(obj.signingSecretHex) : "auto",
        caseTicketId: gov.caseTicketId,
      },
      onExecute: async (_actionId, nowIso) => {
        const signingSecretHex =
          typeof obj.signingSecretHex === "string"
            ? obj.signingSecretHex
            : randomBytes(32).toString("hex");
        const secretFingerprintSha256 = b46Sha256(
          `ltm.b46.vendor-sec-fp.v1:${actor.tenantId}:${vendorId}:${signingSecretHex}`,
        );
        const stored: StoredB46VendorSecretEntry = Object.freeze({
          vendorId,
          tenantId: actor.tenantId,
          signingSecretHex,
          secretFingerprintSha256,
          updatedByActorId: actor.actorId,
          updatedAt: nowIso,
        });

        await this.upsertDurableRecord(
          sys,
          B46_VENDOR_SECRETS_COLLECTION,
          vendorId,
          actor.actorId,
          stored as unknown as JsonObject,
          "b46-vsec",
        );

        await this.runtime.appendAudit(sys, {
          action: "b46.vendor_secret.provisioned",
          resourceType: B46_VENDOR_SECRETS_COLLECTION,
          resourceId: vendorId,
          details: {
            vendorId,
            secretFingerprintSha256,
            caseTicketId: gov.caseTicketId,
          },
        });

        return Object.freeze({
          vendorId,
          tenantId: actor.tenantId,
          secretFingerprintSha256,
          updatedByActorId: actor.actorId,
          updatedAt: nowIso,
        });
      },
    });
  }

  async recordVendorDeletionReceipt(
    actor: ActorContext,
    tombstoneIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46VendorDeletionReceiptRecord; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const tombstoneId = requireB46Identifier(tombstoneIdRaw, "tombstoneId");
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      [
        "receiptId",
        "vendorId",
        "deletedAssetIds",
        "deletedParticipantIds",
        "purgedObjectCount",
        "vendorOccurredAt",
        "signatureHmacSha256",
      ],
      "recordVendorDeletionReceipt",
    );
    const vendorId = requireB46Identifier(obj.vendorId, "vendorId");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b46.recordVendorDeletionReceipt:${tombstoneId}:${vendorId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { tombstoneId, ...(obj as JsonObject) },
      onExecute: async (_actionId, nowIso) => {
        const tsEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_TOMBSTONES_COLLECTION,
          tombstoneId,
        );
        if (tsEnv === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Deletion tombstone '${tombstoneId}' was not found`,
          );
        }
        const tombstone = tsEnv.data as unknown as B46DeletionTombstoneRecord;

        const secEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_VENDOR_SECRETS_COLLECTION,
          vendorId,
        );
        if (secEnv === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Vendor deletion signing key for '${vendorId}' is not provisioned`,
          );
        }
        const secEntry = secEnv.data as unknown as StoredB46VendorSecretEntry;

        const receiptId =
          obj.receiptId === undefined
            ? `b46vrcpt_${b46Sha256(`${tombstoneId}:${vendorId}`).slice(0, 20)}`
            : requireB46Identifier(obj.receiptId, "receiptId");

        const receipt = verifyAndBuildB46VendorDeletionReceipt({
          receiptId,
          tombstone,
          vendorId,
          vendorSigningSecretHex: secEntry.signingSecretHex,
          deletedAssetIds: obj.deletedAssetIds,
          deletedParticipantIds: obj.deletedParticipantIds,
          purgedObjectCount: obj.purgedObjectCount,
          vendorOccurredAt: obj.vendorOccurredAt,
          signatureHmacSha256: obj.signatureHmacSha256,
          nowIso,
        });

        await this.upsertDurableRecord(
          sys,
          B46_VENDOR_RECEIPTS_COLLECTION,
          receiptId,
          actor.actorId,
          receipt as unknown as JsonObject,
          "b46-vrcpt",
        );

        await this.runtime.appendAudit(sys, {
          action: "b46.vendor_deletion_receipt.verified",
          resourceType: B46_VENDOR_RECEIPTS_COLLECTION,
          resourceId: receiptId,
          details: {
            receiptId,
            tombstoneId,
            vendorId,
            purgedObjectCount: receipt.purgedObjectCount,
            receiptDigestSha256: receipt.receiptDigestSha256,
          },
        });

        return receipt;
      },
    });
  }

  async purgeExpiredBackupsAndForensics(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46PurgeExecutionReceipt; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload ?? {},
      ["reason", "caseTicketId"],
      "purgeExpiredBackupsAndForensics",
    );
    const gov = requireGovernanceTicketAndReason(
      actor,
      obj,
      "purgeExpiredBackupsAndForensics",
    );

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b46.purgeExpiredBackupsAndForensics",
      idempotencyKeyRaw,
      fingerprintPayload: { caseTicketId: gov.caseTicketId, reason: gov.reason },
      onExecute: async (_actionId, nowIso) => {
        const nowMs = Date.parse(nowIso);
        const destroyedSnapshotIds: string[] = [];
        const destroyedForensicCopyIds: string[] = [];
        let skippedActiveLegalHoldForensicCount = 0;

        // 1. Purge expired backup snapshots (Constraint 1 + B46-R04)
        const expiredSnaps = await this.scanAllInCollection<B46EncryptedBackupSnapshotRecord>(
          sys,
          B46_SNAPSHOTS_COLLECTION,
          (s) => s.status === "retained_encrypted" && Date.parse(s.expiresAt) <= nowMs,
        );
        for (const sEnv of expiredSnaps) {
          const s = sEnv.data as unknown as B46EncryptedBackupSnapshotRecord;
          const destructionReceiptSha256 = b46Sha256({
            snapshotId: s.snapshotId,
            ciphertextSha256: s.ciphertextSha256,
            destroyedAt: nowIso,
            mode: "destroyed_expired",
          });
          const destroyedSnap: B46EncryptedBackupSnapshotRecord = Object.freeze({
            ...s,
            ivHex: "0".repeat(24),
            authTagHex: "0".repeat(32),
            ciphertextBase64: "",
            status: "destroyed_expired",
            destroyedAt: nowIso,
            destructionReceiptSha256,
          });
          await this.upsertDurableRecord(
            sys,
            B46_SNAPSHOTS_COLLECTION,
            s.snapshotId,
            actor.actorId,
            destroyedSnap as unknown as JsonObject,
            "b46-snap-exp-purge",
          );
          destroyedSnapshotIds.push(s.snapshotId);
        }

        // 2. Purge expired forensic copies unless protected by an active, un-expired legal hold (Constraint 2)
        const candidateForensics = await this.scanAllInCollection<B46ForensicCopyRecord>(
          sys,
          B46_FORENSICS_COLLECTION,
          (f) => f.status === "held_active" && Date.parse(f.destroyAt) <= nowMs,
        );
        for (const fEnv of candidateForensics) {
          const f = fEnv.data as unknown as B46ForensicCopyRecord;
          if (f.legalHoldActive && Date.parse(f.legalHoldExpiresAt) > nowMs) {
            skippedActiveLegalHoldForensicCount += 1;
            continue;
          }
          const destructionReceiptSha256 = b46Sha256({
            forensicCopyId: f.forensicCopyId,
            evidenceDigestSha256: f.evidenceDigestSha256,
            destroyedAt: nowIso,
          });
          const destroyedFor: B46ForensicCopyRecord = Object.freeze({
            ...f,
            legalHoldActive: false,
            evidenceSummary: { purged: true },
            status: "destroyed_expired",
            destroyedAt: nowIso,
            destructionReceiptSha256,
          });
          await this.upsertDurableRecord(
            sys,
            B46_FORENSICS_COLLECTION,
            f.forensicCopyId,
            actor.actorId,
            destroyedFor as unknown as JsonObject,
            "b46-for-exp-purge",
          );
          destroyedForensicCopyIds.push(f.forensicCopyId);
        }

        const purgeId = `b46purge_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
        const baseReceipt = {
          purgeId,
          tenantId: actor.tenantId,
          executedAt: nowIso,
          destroyedSnapshotsCount: destroyedSnapshotIds.length,
          destroyedSnapshotIds: Object.freeze(destroyedSnapshotIds.sort()),
          destroyedForensicCopiesCount: destroyedForensicCopyIds.length,
          destroyedForensicCopyIds: Object.freeze(destroyedForensicCopyIds.sort()),
          skippedActiveLegalHoldForensicCount,
        };
        const receipt: B46PurgeExecutionReceipt = Object.freeze({
          ...baseReceipt,
          receiptDigestSha256: b46Sha256(baseReceipt),
        });

        await this.runtime.createRecord(sys, {
          collection: B46_PURGE_RECEIPTS_COLLECTION,
          id: purgeId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: receipt as unknown as JsonObject,
          idempotencyKey: `b46-purge-create:${purgeId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b46.lifecycle.expired_purged",
          resourceType: B46_PURGE_RECEIPTS_COLLECTION,
          resourceId: purgeId,
          details: {
            purgeId,
            destroyedSnapshotsCount: receipt.destroyedSnapshotsCount,
            destroyedForensicCopiesCount: receipt.destroyedForensicCopiesCount,
            skippedActiveLegalHoldForensicCount,
            receiptDigestSha256: receipt.receiptDigestSha256,
            caseTicketId: gov.caseTicketId,
          },
        });

        return receipt;
      },
    });
  }

  async getDeletionVerificationReport(
    actor: ActorContext,
    tombstoneIdRaw: unknown,
  ): Promise<B46DeletionVerificationReport> {
    const nowIso = this.clock().toISOString();
    assertAuthenticatedB46Actor(actor, "read", Date.parse(nowIso));
    const sys = systemActor(actor.tenantId, actor.requestId);
    const tombstoneId = requireB46Identifier(tombstoneIdRaw, "tombstoneId");

    const tsEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B46_TOMBSTONES_COLLECTION,
      tombstoneId,
    );
    if (tsEnv === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Deletion tombstone '${tombstoneId}' was not found`,
      );
    }
    const tombstone = tsEnv.data as unknown as B46DeletionTombstoneRecord;

    const snapEnvs = await this.scanAllInCollection<B46EncryptedBackupSnapshotRecord>(
      sys,
      B46_SNAPSHOTS_COLLECTION,
      () => true,
    );
    const snapshots = snapEnvs.map(
      (e) => e.data as unknown as B46EncryptedBackupSnapshotRecord,
    );

    const rcptEnvs = await this.scanAllInCollection<B46VendorDeletionReceiptRecord>(
      sys,
      B46_VENDOR_RECEIPTS_COLLECTION,
      (r) => r.tombstoneId === tombstoneId,
    );
    const vendorReceipts = rcptEnvs.map(
      (e) => e.data as unknown as B46VendorDeletionReceiptRecord,
    );

    // Check live B10 shares, B21 shares, and B28 delivery assets to prove zero unrevoked live leaks!
    const userSet = new Set(tombstone.targetUserIds);
    const partSet = new Set(tombstone.targetParticipantIds);
    const assetSet = new Set(tombstone.targetAssetIds);

    const leakedB10 = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B10_SHARES_COLLECTION,
      (d, env) => {
        if (d.status !== "active") return false;
        const owner = typeof d.ownerActorId === "string" ? d.ownerActorId : env.ownerActorId;
        const pIds = Array.isArray(d.participantIds) ? d.participantIds : [];
        const srcAsset = typeof d.sourceAssetId === "string" ? d.sourceAssetId : null;
        return (
          (owner !== null && userSet.has(owner)) ||
          pIds.some((p) => typeof p === "string" && (partSet.has(p) || userSet.has(p))) ||
          (srcAsset !== null && assetSet.has(srcAsset))
        );
      },
    );
    const leakedB21 = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B21_SHARES_COLLECTION,
      (d, env) => {
        if (d.status !== "active") return false;
        const owner =
          typeof d.guardianActorId === "string" ? d.guardianActorId : env.ownerActorId;
        const minorId =
          typeof d.minorParticipantId === "string" ? d.minorParticipantId : null;
        return (
          (owner !== null && userSet.has(owner)) ||
          (minorId !== null && (partSet.has(minorId) || userSet.has(minorId)))
        );
      },
    );
    const leakedB28 = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B28_DELIVERY_ASSETS_COLLECTION,
      (d, env) =>
        d.status === "active" &&
        (assetSet.has(env.id) || (env.ownerActorId !== null && userSet.has(env.ownerActorId))),
    );

    const liveSharesAndDeliveriesRevoked =
      leakedB10.length === 0 && leakedB21.length === 0 && leakedB28.length === 0;

    return buildB46DeletionVerificationReport({
      tombstone,
      snapshots,
      vendorReceipts,
      liveSharesAndDeliveriesRevoked,
      nowIso,
    });
  }

  // =========================================================================
  // 7. B46-R05: Five Two-Person SoD Emergency Protection Switches
  // =========================================================================

  private async loadSwitchStateInternal(
    sys: ActorContext,
    nowIso: string,
  ): Promise<B46EmergencySwitchStateRecord> {
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B46_SWITCH_STATE_COLLECTION,
      "tenant_emergency_switches_v1",
    );
    if (env === undefined) {
      return defaultB46EmergencySwitchState(sys.tenantId, nowIso);
    }
    return env.data as unknown as B46EmergencySwitchStateRecord;
  }

  async getEmergencySwitchState(
    actor: ActorContext,
  ): Promise<B46EmergencySwitchStateRecord> {
    const nowIso = this.clock().toISOString();
    assertAuthenticatedB46Actor(actor, "read", Date.parse(nowIso));
    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.loadSwitchStateInternal(sys, nowIso);
  }

  async proposeEmergencySwitchChange(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B46EmergencySwitchProposalRecord; readonly replayed: boolean }> {
    assertAuthenticatedB46Actor(actor, "two_person_switch", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const obj = assertB46ClosedObjectKeys(
      rawPayload,
      [
        "proposalId",
        "switchKind",
        "targetActive",
        "executionMode",
        "targetRegionOrCluster",
        "targetProviderId",
        "reason",
        "caseTicketId",
      ],
      "proposeEmergencySwitchChange",
    );

    // Role granularity: finance_operator without platform_admin/privacy_officer may only govern payment_protection
    const roles = Array.isArray(actor.roles) ? actor.roles : [];
    const isFullSecAdmin =
      roles.includes("platform_admin") || roles.includes("privacy_officer");
    if (!isFullSecAdmin && obj.switchKind !== "payment_protection") {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "finance_operator may only propose or approve the 'payment_protection' emergency switch",
      );
    }

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b46.proposeEmergencySwitchChange",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, nowIso) => {
        const proposalId =
          obj.proposalId === undefined
            ? `b46swp_${randomUUID().replace(/-/g, "").slice(0, 20)}`
            : requireB46Identifier(obj.proposalId, "proposalId");

        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_SWITCH_PROPOSALS_COLLECTION,
          proposalId,
        );
        if (existing !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Emergency switch proposal '${proposalId}' already exists`,
          );
        }

        const proposal = buildB46EmergencySwitchProposal({
          proposalId,
          tenantId: actor.tenantId,
          switchKind: obj.switchKind,
          targetActive: obj.targetActive,
          executionMode: obj.executionMode,
          targetRegionOrCluster: obj.targetRegionOrCluster,
          targetProviderId: obj.targetProviderId,
          reason: obj.reason,
          caseTicketId: obj.caseTicketId,
          proposerActorId: actor.actorId,
          nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B46_SWITCH_PROPOSALS_COLLECTION,
          id: proposalId,
          processingPurpose: "product_operation",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: proposal as unknown as JsonObject,
          idempotencyKey: `b46-swp-create:${proposalId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "b46.emergency_switch.proposed",
          resourceType: B46_SWITCH_PROPOSALS_COLLECTION,
          resourceId: proposalId,
          details: {
            proposalId,
            switchKind: proposal.switchKind,
            targetActive: proposal.targetActive,
            executionMode: proposal.executionMode,
            proposerActorId: actor.actorId,
            caseTicketId: proposal.caseTicketId,
          },
        });

        return proposal;
      },
    });
  }

  async approveAndExecuteEmergencySwitchChange(
    actor: ActorContext,
    proposalIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly proposal: B46EmergencySwitchProposalRecord;
      readonly switchState: B46EmergencySwitchStateRecord;
      readonly batchRevocationSummary: B46BatchRevocationSummary | null;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB46Actor(actor, "two_person_switch", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const proposalId = requireB46Identifier(proposalIdRaw, "proposalId");
    const obj = assertB46ClosedObjectKeys(
      rawPayload ?? {},
      ["approvalNote"],
      "approveAndExecuteEmergencySwitchChange",
    );
    const approvalNote =
      obj.approvalNote === undefined
        ? "Approved under B46 two-person emergency control"
        : requireB46SafeText(obj.approvalNote, "approvalNote", {
            minLength: 4,
            maxLength: 240,
          });

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b46.approveAndExecuteEmergencySwitchChange:${proposalId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { proposalId, approvalNote },
      onExecute: async (_actionId, nowIso) => {
        const propEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B46_SWITCH_PROPOSALS_COLLECTION,
          proposalId,
        );
        if (propEnv === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Emergency switch proposal '${proposalId}' was not found`,
          );
        }
        const proposal = propEnv.data as unknown as B46EmergencySwitchProposalRecord;

        const roles = Array.isArray(actor.roles) ? actor.roles : [];
        const isFullSecAdmin =
          roles.includes("platform_admin") || roles.includes("privacy_officer");
        if (!isFullSecAdmin && proposal.switchKind !== "payment_protection") {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "finance_operator may only approve 'payment_protection' switch proposals",
          );
        }

        // First validate two-person SoD & expiry BEFORE executing any live share revocation side effects!
        const currentState = await this.loadSwitchStateInternal(sys, nowIso);
        approveAndApplyB46EmergencySwitchProposal({
          currentState,
          proposal,
          approverActorId: actor.actorId,
          revokedSharesDeltaCount: 0,
          nowIso,
        });

        let batchRevocationSummary: B46BatchRevocationSummary | null = null;
        if (
          proposal.switchKind === "global_share_revocation" &&
          proposal.targetActive &&
          proposal.executionMode === "live_emergency"
        ) {
          batchRevocationSummary = await this.revokeMatchingLiveSharesAndDeliveries({
            sys,
            nowIso,
            matchAllInTenant: true,
            reasonTag: `b46_global_share_revocation_${proposalId}`,
          });
        } else if (
          proposal.switchKind === "provider_disable" &&
          proposal.targetActive &&
          proposal.executionMode === "live_emergency" &&
          proposal.targetProviderId !== null
        ) {
          batchRevocationSummary = await this.revokeMatchingLiveSharesAndDeliveries({
            sys,
            nowIso,
            matchAllInTenant: false,
            targetProviderId: proposal.targetProviderId,
            reasonTag: `b46_provider_disable_${proposalId}`,
          });
        }

        const applied = approveAndApplyB46EmergencySwitchProposal({
          currentState,
          proposal,
          approverActorId: actor.actorId,
          revokedSharesDeltaCount: batchRevocationSummary?.totalRevokedCount ?? 0,
          nowIso,
        });

        await this.upsertDurableRecord(
          sys,
          B46_SWITCH_PROPOSALS_COLLECTION,
          proposalId,
          proposal.proposerActorId,
          applied.updatedProposal as unknown as JsonObject,
          "b46-swp-exec",
        );
        await this.upsertDurableRecord(
          sys,
          B46_SWITCH_STATE_COLLECTION,
          "tenant_emergency_switches_v1",
          actor.actorId,
          applied.nextState as unknown as JsonObject,
          "b46-swstate",
        );

        await this.runtime.appendAudit(sys, {
          action: "b46.emergency_switch.approved_and_executed",
          resourceType: B46_SWITCH_STATE_COLLECTION,
          resourceId: proposal.switchKind,
          details: {
            proposalId,
            switchKind: proposal.switchKind,
            targetActive: proposal.targetActive,
            executionMode: proposal.executionMode,
            proposerActorId: proposal.proposerActorId,
            approverActorId: actor.actorId,
            executionReceiptSha256: applied.updatedProposal.executionReceiptSha256,
            revokedSharesCount: batchRevocationSummary?.totalRevokedCount ?? 0,
            approvalNote,
          },
        });

        return Object.freeze({
          proposal: applied.updatedProposal,
          switchState: applied.nextState,
          batchRevocationSummary,
        });
      },
    });
  }
}

export function createB46BackupDrIncidentDeletionService(
  runtime: LifeTimeMachineRuntimePort,
  options: { readonly now?: () => Date; readonly appEnvironment?: string } = {},
): B46BackupDrIncidentDeletionService {
  return new B46BackupDrIncidentDeletionService(runtime, options);
}
