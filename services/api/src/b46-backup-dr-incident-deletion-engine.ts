import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { DomainError, canonicalJson, type JsonObject } from "@ltm/core";

export const B46_POLICY_VERSIONS = ["b46-dr-deletion-v1"] as const;
export type B46PolicyVersion = (typeof B46_POLICY_VERSIONS)[number];

export const B46_BACKUP_DOMAINS = [
  "primary_database",
  "object_manifest",
  "configuration",
  "key_metadata",
  "workflows",
  "ledger",
] as const;
export type B46BackupDomain = (typeof B46_BACKUP_DOMAINS)[number];

export const B46_INCIDENT_CATEGORIES = [
  "privacy",
  "security",
  "payment",
  "provider",
  "content_abuse",
  "mass_quality",
] as const;
export type B46IncidentCategory = (typeof B46_INCIDENT_CATEGORIES)[number];

export const B46_INCIDENT_SEVERITIES = [
  "sev0_critical",
  "sev1_high",
  "sev2_medium",
  "sev3_low",
] as const;
export type B46IncidentSeverity = (typeof B46_INCIDENT_SEVERITIES)[number];

export const B46_INCIDENT_STATES = [
  "detected",
  "triaged",
  "contained",
  "notified",
  "forensic_captured",
  "postmortem_completed",
  "closed",
] as const;
export type B46IncidentState = (typeof B46_INCIDENT_STATES)[number];

export const B46_EMERGENCY_SWITCH_KINDS = [
  "dr_failover",
  "read_only_mode",
  "provider_disable",
  "global_share_revocation",
  "payment_protection",
] as const;
export type B46EmergencySwitchKind = (typeof B46_EMERGENCY_SWITCH_KINDS)[number];

export const B46_ILLUSTRATIVE_AI_DISCLOSURE =
  "Age transformations are illustrative AI artistic simulations, never predictions of real future appearance, health, longevity, wealth, or life outcome.";

/**
 * Constraint 1 ceiling: backups must NEVER become an excuse for retaining sensitive photos indefinitely.
 * Raw/derived sensitive facial media manifests in backups are capped at 35 days maximum.
 */
export const B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS = 35;
export const B46_MAX_GENERAL_BACKUP_RETENTION_DAYS = 365;
export const B46_MAX_FORENSIC_HOLD_DAYS = 365;
export const B46_SWITCH_PROPOSAL_TTL_MINUTES = 30;

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/u;
const SHA256_RE = /^[a-f0-9]{64}$/u;
const HEX_KEY_256_RE = /^[a-f0-9]{64}$/u;

const FORBIDDEN_SENSITIVE_KEY_SUBSTRINGS = [
  "rawimage",
  "rawphoto",
  "originalphoto",
  "originalimage",
  "faceembedding",
  "biometricvector",
  "fullprompt",
  "userprompt",
  "llmprompt",
  "prompttext",
  "transcript",
  "dialogueturn",
  "privatechat",
  "cardnumber",
  "privatekey",
  "masterkey",
  "secretkey",
] as const;

const FORBIDDEN_EXACT_KEY_TOKENS: ReadonlySet<string> = new Set([
  "pan",
  "cvv",
  "cvc",
  "prompt",
]);

const FORBIDDEN_MEDIA_DATA_URI_RE =
  /data:(?:image|video|audio)\/[A-Za-z0-9.+-]+(?:;[A-Za-z0-9.=+-]+)*;base64,[A-Za-z0-9+/=]{16,}/iu;
const FORBIDDEN_MAGIC_BASE64_RE =
  /(?:iVBORw0KGgo|\/9j\/4AAQSkZJRg|UklGR[A-Za-z0-9+/]{12,}|AAAAIGZ0eXB[A-Za-z0-9+/]{8,})/u;
const FORBIDDEN_PEM_OR_SECRET_RE =
  /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/u;
const CANDIDATE_CARD_DIGITS_RE = /(?:\d[ -]*?){13,19}/gu;

// ============================================================================
// Domain Interfaces
// ============================================================================

export interface B46BackupDomainPolicySpec {
  readonly domain: B46BackupDomain;
  readonly rpoMinutes: number;
  readonly rtoMinutes: number;
  readonly encryptedAtRest: true;
  readonly encryptedInTransit: true;
  readonly encryptionAlgorithm: "AES-256-GCM";
  readonly encryptionKeyId: string;
  readonly primaryStorageZone: string;
  readonly backupIsolationZone: string;
  readonly immutableObjectLock: boolean;
  readonly retentionDays: number;
  readonly containsSensitiveMediaReferences: boolean;
  readonly sensitiveMediaMaxRetentionDays: number | null;
  readonly recoveryOwnerRole: string;
  readonly onCallTeam: string;
}

export interface B46BackupCatalogRecord {
  readonly catalogId: string;
  readonly tenantId: string;
  readonly policyVersion: B46PolicyVersion;
  readonly domains: Readonly<Record<B46BackupDomain, B46BackupDomainPolicySpec>>;
  readonly catalogDigestSha256: string;
  readonly updatedByActorId: string;
  readonly caseTicketId: string;
  readonly reason: string;
  readonly updatedAt: string;
}

export interface B46BackupKeyMetadataRecord {
  readonly keyId: string;
  readonly tenantId: string;
  readonly algorithm: "AES-256-GCM";
  readonly keyState: "active" | "rotated" | "lost_or_destroyed";
  readonly keyFingerprintSha256: string;
  readonly createdAt: string;
  readonly rotatedAt: string | null;
  readonly destroyedAt: string | null;
  readonly destructionReason: string | null;
}

export interface B46SnapshotUserItem {
  readonly userId: string;
  readonly participantIds: readonly string[];
  readonly status: "active" | "revoked";
}

export interface B46SnapshotObjectItem {
  readonly assetId: string;
  readonly ownerActorId: string;
  readonly participantIds: readonly string[];
  readonly classification: "sensitive_facial_media" | "derived_media" | "export_bundle" | "business_document";
  readonly sha256: string;
  readonly createdAt: string;
}

export interface B46SnapshotShareItem {
  readonly shareId: string;
  readonly sourceBatch: "B10" | "B21" | "B28";
  readonly ownerActorId: string;
  readonly participantIds: readonly string[];
  readonly assetIds: readonly string[];
  readonly providerId: string | null;
  readonly status: "active" | "revoked";
}

export interface B46SnapshotConsentItem {
  readonly consentId: string;
  readonly participantId: string;
  readonly purpose: string;
  readonly status: "active" | "withdrawn" | "expired";
}

export interface B46SnapshotLedgerBalanceItem {
  readonly currency: string;
  readonly totalDebitMinor: number;
  readonly totalCreditMinor: number;
  readonly netMinor: number;
}

export interface B46PlaintextBackupPayload {
  readonly snapshotId: string;
  readonly tenantId: string;
  readonly catalogId: string;
  readonly catalogDigestSha256: string;
  readonly capturedAtIso: string;
  readonly users: readonly B46SnapshotUserItem[];
  readonly objects: readonly B46SnapshotObjectItem[];
  readonly shares: readonly B46SnapshotShareItem[];
  readonly consents: readonly B46SnapshotConsentItem[];
  readonly workflowStats: {
    readonly outboxPendingCount: number;
    readonly outboxDeadCount: number;
    readonly auditEntriesCount: number;
    readonly auditChainValid: boolean;
    readonly auditHeadHash: string;
  };
  readonly ledgerBalances: readonly B46SnapshotLedgerBalanceItem[];
  readonly keyMetadataDigests: readonly {
    readonly keyId: string;
    readonly keyFingerprintSha256: string;
    readonly keyState: string;
  }[];
  readonly configDigestSha256: string;
}

export interface B46EncryptedBackupSnapshotRecord {
  readonly snapshotId: string;
  readonly tenantId: string;
  readonly catalogId: string;
  readonly catalogDigestSha256: string;
  readonly policyVersion: B46PolicyVersion;
  readonly encryptionKeyId: string;
  readonly encryptionAlgorithm: "AES-256-GCM";
  readonly ivHex: string;
  readonly authTagHex: string;
  readonly ciphertextBase64: string;
  readonly plaintextManifestSha256: string;
  readonly ciphertextSha256: string;
  readonly containsSensitiveMedia: boolean;
  readonly capturedAt: string;
  readonly expiresAt: string;
  readonly status: "retained_encrypted" | "destroyed_expired" | "crypto_shredded";
  readonly destroyedAt: string | null;
  readonly destructionReceiptSha256: string | null;
}

export interface B46DeletionTombstoneRecord {
  readonly tombstoneId: string;
  readonly tenantId: string;
  readonly subjectKind: "user" | "participant" | "media_asset";
  readonly targetUserIds: readonly string[];
  readonly targetParticipantIds: readonly string[];
  readonly targetAssetIds: readonly string[];
  readonly requiredVendorIds: readonly string[];
  readonly reason: string;
  readonly sourceAuthority: "b46_direct" | "b05_media_deletion" | "b04_rights_erasure";
  readonly requestedByActorId: string;
  readonly requestedAt: string;
  readonly tombstoneDigestSha256: string;
}

export interface B46VendorDeletionReceiptRecord {
  readonly receiptId: string;
  readonly tenantId: string;
  readonly tombstoneId: string;
  readonly vendorId: string;
  readonly deletedAssetIds: readonly string[];
  readonly deletedParticipantIds: readonly string[];
  readonly purgedObjectCount: number;
  readonly vendorOccurredAt: string;
  readonly verifiedAt: string;
  readonly signatureHmacSha256: string;
  readonly receiptDigestSha256: string;
  readonly verificationStatus: "verified";
}

export interface B46CleanRoomRestoreDrillInput {
  readonly drillId: string;
  readonly tenantId: string;
  readonly snapshot: B46EncryptedBackupSnapshotRecord;
  readonly catalog: B46BackupCatalogRecord;
  readonly keyMaterialHex: string | null;
  readonly keyMetadata: B46BackupKeyMetadataRecord | null;
  readonly activeTombstones: readonly B46DeletionTombstoneRecord[];
  readonly drillEnvironment: "clean_room_sandbox" | "staging_isolated" | "production_live";
  readonly useProductionIdentity: boolean;
  readonly liveCustomerMessagingEnabled: boolean;
  readonly livePaymentCaptureEnabled: boolean;
  readonly outboundNotificationSink: string;
  readonly outboundPaymentSink: string;
  readonly skipTombstoneReplayForFaultTest: boolean;
  readonly injectedResurrectedUserIds: readonly string[];
  readonly injectedResurrectedAssetIds: readonly string[];
  readonly observedRestoreDurationSeconds: number;
  readonly nowIso: string;
}

export interface B46CleanRoomRestoreDrillReport {
  readonly drillId: string;
  readonly tenantId: string;
  readonly snapshotId: string;
  readonly catalogId: string;
  readonly status: "passed" | "failed";
  readonly failureReasonCode: string | null;
  readonly drillEnvironment: "clean_room_sandbox" | "staging_isolated";
  readonly productionIsolationVerified: true;
  readonly tombstoneReplay: {
    readonly totalTombstonesEvaluated: number;
    readonly scrubbedUsersCount: number;
    readonly scrubbedObjectsCount: number;
    readonly scrubbedSharesCount: number;
    readonly resurrectionDetected: boolean;
    readonly resurrectedUserIds: readonly string[];
    readonly resurrectedAssetIds: readonly string[];
  };
  readonly fiveWayConsistency: {
    readonly databaseConsistent: boolean;
    readonly objectManifestConsistent: boolean;
    readonly eventsAndWorkflowsConsistent: boolean;
    readonly ledgerBalanced: boolean;
    readonly permissionsAndConsentsConsistent: boolean;
  };
  readonly rpoRtoVerification: {
    readonly targetMaxRpoMinutes: number;
    readonly observedSnapshotAgeMinutes: number;
    readonly targetMinRtoMinutes: number;
    readonly observedRtoMinutes: number;
    readonly rtoMet: boolean;
  };
  readonly restoredCounts: {
    readonly activeUsersCount: number;
    readonly activeObjectsCount: number;
    readonly activeSharesCount: number;
    readonly activeConsentsCount: number;
  };
  readonly reportDigestSha256: string;
  readonly executedAt: string;
}

export interface B46IncidentRecord {
  readonly incidentId: string;
  readonly tenantId: string;
  readonly category: B46IncidentCategory;
  readonly severity: B46IncidentSeverity;
  readonly state: B46IncidentState;
  readonly title: string;
  readonly summary: string;
  readonly affectedProviderId: string | null;
  readonly affectedPartnerId: string | null;
  readonly customerNotificationRequired: boolean;
  readonly regulatorNotificationRequired: boolean;
  readonly containmentActions: readonly string[];
  readonly notificationChannels: readonly string[];
  readonly linkedForensicCopyIds: readonly string[];
  readonly batchRevokedSharesCount: number;
  readonly postmortemSummary: string | null;
  readonly rootCauseCode: string | null;
  readonly preventativeActionItems: readonly string[];
  readonly slaDeadlines: {
    readonly containmentDueAt: string;
    readonly notificationDueAt: string;
    readonly postmortemDueAt: string;
  };
  readonly caseTicketId: string;
  readonly openedByActorId: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B46ForensicCopyRecord {
  readonly forensicCopyId: string;
  readonly tenantId: string;
  readonly incidentId: string;
  readonly legalHoldId: string;
  readonly legalHoldAuthority: string;
  readonly legalHoldActive: boolean;
  readonly legalHoldExpiresAt: string;
  readonly destroyAt: string;
  readonly allowedActorIds: readonly string[];
  readonly allowedRoles: readonly ("platform_admin" | "privacy_officer")[];
  readonly evidenceSummary: JsonObject;
  readonly evidenceDigestSha256: string;
  readonly status: "held_active" | "destroyed_expired";
  readonly destroyedAt: string | null;
  readonly destructionReceiptSha256: string | null;
  readonly createdByActorId: string;
  readonly createdAt: string;
}

export interface B46EmergencySwitchProposalRecord {
  readonly proposalId: string;
  readonly tenantId: string;
  readonly switchKind: B46EmergencySwitchKind;
  readonly targetActive: boolean;
  readonly executionMode: "drill" | "live_emergency";
  readonly targetRegionOrCluster: string | null;
  readonly targetProviderId: string | null;
  readonly reason: string;
  readonly caseTicketId: string;
  readonly proposerActorId: string;
  readonly proposedAt: string;
  readonly expiresAt: string;
  readonly status: "pending_second_approver" | "executed" | "expired";
  readonly approverActorId: string | null;
  readonly approvedAt: string | null;
  readonly executionReceiptSha256: string | null;
}

export interface B46EmergencySwitchStateRecord {
  readonly tenantId: string;
  readonly drFailover: {
    readonly active: boolean;
    readonly activeCluster: string;
    readonly lastDrillAt: string | null;
    readonly lastProposalId: string | null;
  };
  readonly readOnlyMode: {
    readonly active: boolean;
    readonly lastDrillAt: string | null;
    readonly lastProposalId: string | null;
  };
  readonly disabledProviders: readonly string[];
  readonly globalShareRevocation: {
    readonly active: boolean;
    readonly totalRevokedShares: number;
    readonly lastDrillAt: string | null;
    readonly lastProposalId: string | null;
  };
  readonly paymentProtection: {
    readonly active: boolean;
    readonly lastDrillAt: string | null;
    readonly lastProposalId: string | null;
  };
  readonly updatedAt: string;
}

export interface B46DeletionVerificationReport {
  readonly reportVersion: "ltm.b46.deletion-verification-report.v1";
  readonly tenantId: string;
  readonly tombstoneId: string;
  readonly tombstoneDigestSha256: string;
  readonly subjectKind: B46DeletionTombstoneRecord["subjectKind"];
  readonly primaryTombstoneActive: true;
  readonly liveSharesAndDeliveriesRevoked: boolean;
  readonly retainedSnapshotsCount: number;
  readonly destroyedSnapshotsCount: number;
  readonly allRetainedSnapshotsCoveredByAutoReplay: boolean;
  readonly expiredSensitiveBackupsPurged: boolean;
  readonly vendorReceipts: {
    readonly requiredVendorIds: readonly string[];
    readonly verifiedVendorIds: readonly string[];
    readonly missingVendorIds: readonly string[];
    readonly allVendorsVerified: boolean;
  };
  readonly overallStatus:
    | "fully_verified"
    | "pending_vendor_receipts"
    | "pending_backup_expiry"
    | "blocked_resurrection_or_live_leak";
  readonly reportDigestSha256: string;
  readonly generatedAt: string;
}

// ============================================================================
// Deterministic Helpers & Sensitive Scrubber
// ============================================================================

export function b46CanonicalJson(value: unknown): string {
  return canonicalJson(value);
}

export function b46Sha256(value: unknown): string {
  const raw = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

function passesLuhnCardCheck(rawCandidate: string): boolean {
  const digits = rawCandidate.replace(/[ -]/gu, "");
  if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/u.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function assertB46NoSensitiveContent(value: unknown, label: string, depth = 0): void {
  if (depth > 16) {
    throw new DomainError("VALIDATION_FAILED", `${label} exceeds maximum nesting depth`);
  }
  if (value === null || value === undefined || typeof value === "boolean" || typeof value === "number") {
    return;
  }
  if (typeof value === "string") {
    if (FORBIDDEN_MEDIA_DATA_URI_RE.test(value) || FORBIDDEN_MAGIC_BASE64_RE.test(value)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `${label} must not embed raw or base64 customer media bytes`,
        { httpStatus: 422, details: { reasonCode: "SENSITIVE_MEDIA_PAYLOAD_FORBIDDEN" } },
      );
    }
    if (FORBIDDEN_PEM_OR_SECRET_RE.test(value)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `${label} must not embed raw private keys or secret credentials`,
        { httpStatus: 422, details: { reasonCode: "SENSITIVE_KEY_MATERIAL_FORBIDDEN" } },
      );
    }
    const cardMatches = value.match(CANDIDATE_CARD_DIGITS_RE);
    if (cardMatches !== null && cardMatches.some(passesLuhnCardCheck)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `${label} must not embed payment card numbers (PAN)`,
        { httpStatus: 422, details: { reasonCode: "SENSITIVE_PAYMENT_CREDENTIAL_FORBIDDEN" } },
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertB46NoSensitiveContent(value[i], `${label}[${i}]`, depth + 1);
    }
    return;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const normalizedKey = k.replace(/[^A-Za-z0-9]/gu, "").toLowerCase();
      const keyTokens = k
        .replace(/([a-z0-9])([A-Z])/gu, "$1_$2")
        .split(/[^A-Za-z0-9]+/u)
        .filter(Boolean)
        .map((t) => t.toLowerCase());
      if (
        FORBIDDEN_SENSITIVE_KEY_SUBSTRINGS.some((sub) => normalizedKey.includes(sub)) ||
        keyTokens.some((tok) => FORBIDDEN_EXACT_KEY_TOKENS.has(tok))
      ) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `${label}.${k} is a forbidden sensitive photo, prompt, payment, key, or private dialogue field`,
          { httpStatus: 422, details: { reasonCode: "SENSITIVE_FIELD_FORBIDDEN", field: k } },
        );
      }
      assertB46NoSensitiveContent(v, `${label}.${k}`, depth + 1);
    }
  }
}

export function assertB46ClosedObjectKeys(
  raw: unknown,
  allowedKeys: readonly string[],
  label: string,
): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const allowed = new Set(allowedKeys);
  const unexpected = Object.keys(obj)
    .filter((k) => !allowed.has(k))
    .sort();
  if (unexpected.length > 0) {
    throw new DomainError("VALIDATION_FAILED", `${label} contains unsupported fields`, {
      details: { unexpectedFields: unexpected },
    });
  }
  return obj;
}

export function requireB46Identifier(raw: unknown, field: string): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a string identifier`);
  }
  const trimmed = raw.trim();
  if (!IDENTIFIER_RE.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${field} is not a valid identifier`);
  }
  return trimmed;
}

export function optionalB46Identifier(raw: unknown, field: string): string | null {
  if (raw === undefined || raw === null) return null;
  return requireB46Identifier(raw, field);
}

export function requireB46IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..128 chars) is required for B46 mutations",
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length < 8 || trimmed.length > 128 || /[\u0000-\u001f\u007f]/u.test(trimmed)) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header must be 8..128 printable characters",
    );
  }
  return trimmed;
}

export function requireB46Sha256(raw: unknown, field: string): string {
  if (typeof raw !== "string" || !SHA256_RE.test(raw.trim())) {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a lowercase 64-hex SHA-256 digest`);
  }
  return raw.trim();
}

export function requireB46UtcIso(raw: unknown, field: string): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be an ISO-8601 timestamp`);
  }
  const ms = Date.parse(raw.trim());
  if (!Number.isFinite(ms)) {
    throw new DomainError("VALIDATION_FAILED", `${field} is not a valid ISO-8601 timestamp`);
  }
  return new Date(ms).toISOString();
}

export function requireB46StrictBoolean(raw: unknown, field: string): boolean {
  if (typeof raw !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a boolean`);
  }
  return raw;
}

export function requireB46PositiveInt(
  raw: unknown,
  field: string,
  min: number,
  max: number,
): number {
  if (!Number.isSafeInteger(raw) || (raw as number) < min || (raw as number) > max) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${field} must be an integer between ${min} and ${max}`,
    );
  }
  return raw as number;
}

export function requireB46SafeText(
  raw: unknown,
  field: string,
  bounds: { readonly minLength: number; readonly maxLength: number },
): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a string`);
  }
  const trimmed = raw.trim();
  if (
    trimmed.length < bounds.minLength ||
    trimmed.length > bounds.maxLength ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(trimmed)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${field} must be ${bounds.minLength}..${bounds.maxLength} safe characters`,
    );
  }
  assertB46NoSensitiveContent(trimmed, field);
  return trimmed;
}

export function parseB46PolicyVersion(raw: unknown): B46PolicyVersion {
  if (raw === undefined) return "b46-dr-deletion-v1";
  if (typeof raw === "string" && (B46_POLICY_VERSIONS as readonly string[]).includes(raw)) {
    return raw as B46PolicyVersion;
  }
  throw new DomainError(
    "PROCESSING_RESTRICTED",
    `Unknown B46 policyVersion '${String(raw)}'; unknown policy versions fail closed`,
    { httpStatus: 422, details: { reasonCode: "UNKNOWN_B46_POLICY_VERSION" } },
  );
}

// ============================================================================
// 1. B46-R01 + Constraint 1: Six-Domain Backup Catalog & Retention Governance
// ============================================================================

export function validateAndBuildB46BackupCatalog(input: {
  readonly tenantId: string;
  readonly catalogId?: string;
  readonly policyVersion?: unknown;
  readonly rawDomains: unknown;
  readonly activeKeyIds: ReadonlySet<string>;
  readonly updatedByActorId: string;
  readonly caseTicketId: string;
  readonly reason: string;
  readonly nowIso: string;
}): B46BackupCatalogRecord {
  const tenantId = requireB46Identifier(input.tenantId, "tenantId");
  const catalogId =
    input.catalogId === undefined
      ? "b46_catalog_default_v1"
      : requireB46Identifier(input.catalogId, "catalogId");
  const policyVersion = parseB46PolicyVersion(input.policyVersion);
  const updatedByActorId = requireB46Identifier(input.updatedByActorId, "updatedByActorId");
  const caseTicketId = requireB46Identifier(input.caseTicketId, "caseTicketId");
  const reason = requireB46SafeText(input.reason, "reason", { minLength: 4, maxLength: 240 });
  const nowIso = requireB46UtcIso(input.nowIso, "nowIso");

  if (!Array.isArray(input.rawDomains) || input.rawDomains.length !== B46_BACKUP_DOMAINS.length) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `B46-R01 backup catalog must define all ${B46_BACKUP_DOMAINS.length} mandatory domains: ${B46_BACKUP_DOMAINS.join(", ")}`,
      { details: { reasonCode: "INCOMPLETE_BACKUP_DOMAIN_CATALOG" } },
    );
  }

  const domainMap = new Map<B46BackupDomain, B46BackupDomainPolicySpec>();

  for (let i = 0; i < input.rawDomains.length; i += 1) {
    const dObj = assertB46ClosedObjectKeys(
      input.rawDomains[i],
      [
        "domain",
        "rpoMinutes",
        "rtoMinutes",
        "encryptedAtRest",
        "encryptedInTransit",
        "encryptionAlgorithm",
        "encryptionKeyId",
        "primaryStorageZone",
        "backupIsolationZone",
        "immutableObjectLock",
        "retentionDays",
        "containsSensitiveMediaReferences",
        "sensitiveMediaMaxRetentionDays",
        "recoveryOwnerRole",
        "onCallTeam",
      ],
      `domains[${i}]`,
    );
    assertB46NoSensitiveContent(dObj, `domains[${i}]`);

    const domainRaw = dObj.domain;
    if (
      typeof domainRaw !== "string" ||
      !(B46_BACKUP_DOMAINS as readonly string[]).includes(domainRaw)
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `domains[${i}].domain must be one of: ${B46_BACKUP_DOMAINS.join(", ")}`,
      );
    }
    const domain = domainRaw as B46BackupDomain;
    if (domainMap.has(domain)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate backup domain '${domain}' in catalog`);
    }

    const rpoMinutes = requireB46PositiveInt(dObj.rpoMinutes, `domains[${i}].rpoMinutes`, 1, 1_440);
    const rtoMinutes = requireB46PositiveInt(dObj.rtoMinutes, `domains[${i}].rtoMinutes`, 1, 2_880);
    if (rtoMinutes < rpoMinutes) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `domains[${i}] (${domain}): rtoMinutes (${rtoMinutes}) must be >= rpoMinutes (${rpoMinutes})`,
      );
    }

    if (dObj.encryptedAtRest !== true || dObj.encryptedInTransit !== true) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `domains[${i}] (${domain}): encryptedAtRest and encryptedInTransit are mandatory`,
        { httpStatus: 422, details: { reasonCode: "UNENCRYPTED_BACKUP_FORBIDDEN" } },
      );
    }
    const alg = dObj.encryptionAlgorithm ?? "AES-256-GCM";
    if (alg !== "AES-256-GCM") {
      throw new DomainError("VALIDATION_FAILED", `domains[${i}].encryptionAlgorithm must be 'AES-256-GCM'`);
    }
    const encryptionKeyId = requireB46Identifier(
      dObj.encryptionKeyId,
      `domains[${i}].encryptionKeyId`,
    );
    if (!input.activeKeyIds.has(encryptionKeyId)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `domains[${i}] encryptionKeyId '${encryptionKeyId}' is not an active registered backup key`,
        { httpStatus: 422, details: { reasonCode: "BACKUP_KEY_NOT_ACTIVE", encryptionKeyId } },
      );
    }

    const primaryStorageZone = requireB46Identifier(
      dObj.primaryStorageZone,
      `domains[${i}].primaryStorageZone`,
    );
    const backupIsolationZone = requireB46Identifier(
      dObj.backupIsolationZone,
      `domains[${i}].backupIsolationZone`,
    );
    if (primaryStorageZone === backupIsolationZone) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `domains[${i}] (${domain}): backupIsolationZone must be isolated from primaryStorageZone`,
        { httpStatus: 422, details: { reasonCode: "BACKUP_ISOLATION_ZONE_COLLISION" } },
      );
    }

    const immutableObjectLock = requireB46StrictBoolean(
      dObj.immutableObjectLock ?? true,
      `domains[${i}].immutableObjectLock`,
    );
    if (!immutableObjectLock) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `domains[${i}] (${domain}): immutableObjectLock must be enabled against ransomware tampering`,
        { httpStatus: 422, details: { reasonCode: "IMMUTABLE_BACKUP_LOCK_REQUIRED" } },
      );
    }

    if (
      dObj.retentionDays === null ||
      dObj.retentionDays === "indefinite" ||
      !Number.isSafeInteger(dObj.retentionDays) ||
      (dObj.retentionDays as number) < 1
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `domains[${i}] (${domain}): indefinite or non-positive backup retention is forbidden`,
        { httpStatus: 422, details: { reasonCode: "SENSITIVE_MEDIA_INDEFINITE_BACKUP_FORBIDDEN" } },
      );
    }
    const retentionDays = dObj.retentionDays as number;
    if (retentionDays > B46_MAX_GENERAL_BACKUP_RETENTION_DAYS) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `domains[${i}] (${domain}): retentionDays (${retentionDays}) exceeds ${B46_MAX_GENERAL_BACKUP_RETENTION_DAYS} days`,
        { httpStatus: 422, details: { reasonCode: "BACKUP_RETENTION_CEILING_EXCEEDED" } },
      );
    }

    const containsSensitiveMedia =
      domain === "object_manifest"
        ? true
        : requireB46StrictBoolean(
            dObj.containsSensitiveMediaReferences ?? false,
            `domains[${i}].containsSensitiveMediaReferences`,
          );

    let sensitiveMediaMaxRetentionDays: number | null = null;
    if (containsSensitiveMedia) {
      const rawSensDays = dObj.sensitiveMediaMaxRetentionDays ?? retentionDays;
      if (
        rawSensDays === null ||
        rawSensDays === "indefinite" ||
        !Number.isSafeInteger(rawSensDays) ||
        (rawSensDays as number) < 1 ||
        (rawSensDays as number) > B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS ||
        retentionDays > B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS
      ) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Constraint 1 violation on '${domain}': backups containing sensitive photos must bound retention to 1..${B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS} days (never indefinite)`,
          {
            httpStatus: 422,
            details: {
              reasonCode: "SENSITIVE_MEDIA_INDEFINITE_BACKUP_FORBIDDEN",
              maxAllowedDays: B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS,
            },
          },
        );
      }
      sensitiveMediaMaxRetentionDays = rawSensDays as number;
    }

    const recoveryOwnerRole = requireB46Identifier(
      dObj.recoveryOwnerRole,
      `domains[${i}].recoveryOwnerRole`,
    );
    const onCallTeam = requireB46Identifier(dObj.onCallTeam, `domains[${i}].onCallTeam`);

    domainMap.set(
      domain,
      Object.freeze({
        domain,
        rpoMinutes,
        rtoMinutes,
        encryptedAtRest: true,
        encryptedInTransit: true,
        encryptionAlgorithm: "AES-256-GCM",
        encryptionKeyId,
        primaryStorageZone,
        backupIsolationZone,
        immutableObjectLock: true,
        retentionDays,
        containsSensitiveMediaReferences: containsSensitiveMedia,
        sensitiveMediaMaxRetentionDays,
        recoveryOwnerRole,
        onCallTeam,
      }),
    );
  }

  for (const requiredDomain of B46_BACKUP_DOMAINS) {
    if (!domainMap.has(requiredDomain)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Missing mandatory B46-R01 backup domain '${requiredDomain}'`,
        { details: { reasonCode: "INCOMPLETE_BACKUP_DOMAIN_CATALOG", missingDomain: requiredDomain } },
      );
    }
  }

  const orderedDomains = Object.freeze({
    primary_database: domainMap.get("primary_database")!,
    object_manifest: domainMap.get("object_manifest")!,
    configuration: domainMap.get("configuration")!,
    key_metadata: domainMap.get("key_metadata")!,
    workflows: domainMap.get("workflows")!,
    ledger: domainMap.get("ledger")!,
  });

  const catalogDigestSha256 = b46Sha256({
    tenantId,
    catalogId,
    policyVersion,
    domains: orderedDomains,
  });

  return Object.freeze({
    catalogId,
    tenantId,
    policyVersion,
    domains: orderedDomains,
    catalogDigestSha256,
    updatedByActorId,
    caseTicketId,
    reason,
    updatedAt: nowIso,
  });
}

// ============================================================================
// 2. B46-R02 + B46-R04 + Constraint 3 + Negative Cases 1 & 2:
//    AES-256-GCM Encrypted Snapshots, Key Loss Fail-Closed, Clean-Room Restore & Tombstone Auto-Replay
// ============================================================================

export function generateB46Aes256KeyHex(): string {
  return randomBytes(32).toString("hex");
}

function buildBackupAad(input: {
  readonly tenantId: string;
  readonly snapshotId: string;
  readonly encryptionKeyId: string;
  readonly policyVersion: B46PolicyVersion;
}): Buffer {
  return Buffer.from(
    `${input.tenantId}\0${input.snapshotId}\0${input.encryptionKeyId}\0${input.policyVersion}`,
    "utf8",
  );
}

export function encryptB46BackupSnapshotPayload(input: {
  readonly payload: B46PlaintextBackupPayload;
  readonly catalog: B46BackupCatalogRecord;
  readonly encryptionKeyId: string;
  readonly keyMaterialHex: string;
  readonly retentionDays?: number;
}): B46EncryptedBackupSnapshotRecord {
  if (!HEX_KEY_256_RE.test(input.keyMaterialHex)) {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      "Valid 256-bit backup encryption key material is required to seal a B46 backup snapshot",
      { httpStatus: 503, details: { reasonCode: "BACKUP_ENCRYPTION_KEY_UNAVAILABLE" } },
    );
  }
  assertB46NoSensitiveContent(input.payload, "backupSnapshotPayload");

  const containsSensitiveMedia = input.payload.objects.some(
    (o) => o.classification === "sensitive_facial_media" || o.classification === "derived_media",
  );
  const maxRetention = containsSensitiveMedia
    ? (input.catalog.domains.object_manifest.sensitiveMediaMaxRetentionDays ??
      B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS)
    : input.catalog.domains.primary_database.retentionDays;
  const effectiveRetentionDays =
    input.retentionDays === undefined ? maxRetention : input.retentionDays;

  if (
    !Number.isSafeInteger(effectiveRetentionDays) ||
    effectiveRetentionDays < 1 ||
    (containsSensitiveMedia &&
      effectiveRetentionDays > B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS)
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `Sensitive photo backup snapshot retentionDays (${String(effectiveRetentionDays)}) cannot exceed ${B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS} days`,
      {
        httpStatus: 422,
        details: { reasonCode: "SENSITIVE_MEDIA_INDEFINITE_BACKUP_FORBIDDEN" },
      },
    );
  }

  const canonicalPlaintext = canonicalJson(input.payload);
  const plaintextManifestSha256 = b46Sha256(canonicalPlaintext);
  const iv = randomBytes(12);
  const aad = buildBackupAad({
    tenantId: input.payload.tenantId,
    snapshotId: input.payload.snapshotId,
    encryptionKeyId: input.encryptionKeyId,
    policyVersion: input.catalog.policyVersion,
  });

  const cipher = createCipheriv("aes-256-gcm", Buffer.from(input.keyMaterialHex, "hex"), iv);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([
    cipher.update(Buffer.from(canonicalPlaintext, "utf8")),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  const ciphertextBase64 = encrypted.toString("base64");
  const ciphertextSha256 = b46Sha256(ciphertextBase64);

  const capturedMs = Date.parse(input.payload.capturedAtIso);
  const expiresAt = new Date(capturedMs + effectiveRetentionDays * 86_400_000).toISOString();

  return Object.freeze({
    snapshotId: input.payload.snapshotId,
    tenantId: input.payload.tenantId,
    catalogId: input.catalog.catalogId,
    catalogDigestSha256: input.catalog.catalogDigestSha256,
    policyVersion: input.catalog.policyVersion,
    encryptionKeyId: input.encryptionKeyId,
    encryptionAlgorithm: "AES-256-GCM",
    ivHex: iv.toString("hex"),
    authTagHex: authTag.toString("hex"),
    ciphertextBase64,
    plaintextManifestSha256,
    ciphertextSha256,
    containsSensitiveMedia,
    capturedAt: new Date(capturedMs).toISOString(),
    expiresAt,
    status: "retained_encrypted",
    destroyedAt: null,
    destructionReceiptSha256: null,
  });
}

export function decryptB46BackupSnapshotPayload(input: {
  readonly snapshot: B46EncryptedBackupSnapshotRecord;
  readonly keyMaterialHex: string | null;
  readonly keyMetadata: B46BackupKeyMetadataRecord | null;
}): B46PlaintextBackupPayload {
  if (input.snapshot.status !== "retained_encrypted") {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Backup snapshot '${input.snapshot.snapshotId}' has already been '${input.snapshot.status}' and cannot be restored`,
      { details: { reasonCode: "BACKUP_SNAPSHOT_ALREADY_DESTROYED" } },
    );
  }
  if (
    input.keyMetadata === null ||
    input.keyMetadata.keyState === "lost_or_destroyed" ||
    input.keyMaterialHex === null ||
    !HEX_KEY_256_RE.test(input.keyMaterialHex)
  ) {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      `Backup encryption key '${input.snapshot.encryptionKeyId}' is lost or destroyed; decryption failed closed`,
      {
        httpStatus: 503,
        details: {
          reasonCode: "BACKUP_ENCRYPTION_KEY_UNAVAILABLE",
          encryptionKeyId: input.snapshot.encryptionKeyId,
          snapshotId: input.snapshot.snapshotId,
        },
      },
    );
  }

  try {
    const decipher = createDecipheriv(
      "aes-256-gcm",
      Buffer.from(input.keyMaterialHex, "hex"),
      Buffer.from(input.snapshot.ivHex, "hex"),
    );
    decipher.setAAD(
      buildBackupAad({
        tenantId: input.snapshot.tenantId,
        snapshotId: input.snapshot.snapshotId,
        encryptionKeyId: input.snapshot.encryptionKeyId,
        policyVersion: input.snapshot.policyVersion,
      }),
    );
    decipher.setAuthTag(Buffer.from(input.snapshot.authTagHex, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(input.snapshot.ciphertextBase64, "base64")),
      decipher.final(),
    ]).toString("utf8");

    const actualSha = b46Sha256(decrypted);
    if (actualSha !== input.snapshot.plaintextManifestSha256) {
      throw new Error("Plaintext manifest digest mismatch");
    }
    return JSON.parse(decrypted) as B46PlaintextBackupPayload;
  } catch (err) {
    if (err instanceof DomainError) throw err;
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      `Backup snapshot '${input.snapshot.snapshotId}' failed AES-256-GCM authenticated decryption`,
      {
        httpStatus: 503,
        details: {
          reasonCode: "BACKUP_DECRYPTION_INTEGRITY_FAILED",
          snapshotId: input.snapshot.snapshotId,
        },
      },
    );
  }
}

export function assertB46CleanRoomDrillIsolation(input: {
  readonly drillEnvironment: string;
  readonly useProductionIdentity: boolean;
  readonly liveCustomerMessagingEnabled: boolean;
  readonly livePaymentCaptureEnabled: boolean;
  readonly outboundNotificationSink: string;
  readonly outboundPaymentSink: string;
}): "clean_room_sandbox" | "staging_isolated" {
  if (
    input.drillEnvironment === "production_live" ||
    (input.drillEnvironment !== "clean_room_sandbox" &&
      input.drillEnvironment !== "staging_isolated")
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Constraint 3 violation: recovery drills must run in 'clean_room_sandbox' or 'staging_isolated', never 'production_live'",
      { httpStatus: 422, details: { reasonCode: "DRILL_PRODUCTION_SIDE_EFFECT_FORBIDDEN" } },
    );
  }
  if (
    input.useProductionIdentity ||
    input.liveCustomerMessagingEnabled ||
    input.livePaymentCaptureEnabled ||
    input.outboundNotificationSink !== "null_drill_sink" ||
    input.outboundPaymentSink !== "null_drill_sink"
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Constraint 3 violation: recovery drills must never use production identities, message real users, or charge real payment adapters",
      { httpStatus: 422, details: { reasonCode: "DRILL_PRODUCTION_SIDE_EFFECT_FORBIDDEN" } },
    );
  }
  return input.drillEnvironment;
}

export function evaluateB46CleanRoomRestoreAndConsistency(
  input: B46CleanRoomRestoreDrillInput,
): B46CleanRoomRestoreDrillReport {
  const drillId = requireB46Identifier(input.drillId, "drillId");
  const nowIso = requireB46UtcIso(input.nowIso, "nowIso");
  const isolatedEnv = assertB46CleanRoomDrillIsolation({
    drillEnvironment: input.drillEnvironment,
    useProductionIdentity: input.useProductionIdentity,
    liveCustomerMessagingEnabled: input.liveCustomerMessagingEnabled,
    livePaymentCaptureEnabled: input.livePaymentCaptureEnabled,
    outboundNotificationSink: input.outboundNotificationSink,
    outboundPaymentSink: input.outboundPaymentSink,
  });

  // Step 1: Decrypt snapshot (Negative Case 1: fails closed on lost/destroyed/corrupt AES-256-GCM key!)
  const plaintext = decryptB46BackupSnapshotPayload({
    snapshot: input.snapshot,
    keyMaterialHex: input.keyMaterialHex,
    keyMetadata: input.keyMetadata,
  });

  // Step 2: Compile active tombstone suppression sets
  const tombstonedUsers = new Set<string>();
  const tombstonedParticipants = new Set<string>();
  const tombstonedAssets = new Set<string>();
  for (const ts of input.activeTombstones) {
    for (const u of ts.targetUserIds) tombstonedUsers.add(u);
    for (const p of ts.targetParticipantIds) tombstonedParticipants.add(p);
    for (const a of ts.targetAssetIds) tombstonedAssets.add(a);
  }

  const isUserTombstoned = (u: B46SnapshotUserItem): boolean =>
    tombstonedUsers.has(u.userId) || u.participantIds.some((p) => tombstonedParticipants.has(p));
  const isObjectTombstoned = (o: B46SnapshotObjectItem): boolean =>
    tombstonedAssets.has(o.assetId) ||
    tombstonedUsers.has(o.ownerActorId) ||
    o.participantIds.some((p) => tombstonedParticipants.has(p));
  const isShareTombstoned = (s: B46SnapshotShareItem): boolean =>
    tombstonedUsers.has(s.ownerActorId) ||
    s.participantIds.some((p) => tombstonedParticipants.has(p)) ||
    s.assetIds.some((a) => tombstonedAssets.has(a));

  let restoredUsers = [...plaintext.users];
  let restoredObjects = [...plaintext.objects];
  let restoredShares = [...plaintext.shares];
  let scrubbedUsersCount = 0;
  let scrubbedObjectsCount = 0;
  let scrubbedSharesCount = 0;

  // Step 3: Automatic Deletion Tombstone Replay (B46-R04)
  if (!input.skipTombstoneReplayForFaultTest) {
    const keptUsers: B46SnapshotUserItem[] = [];
    for (const u of restoredUsers) {
      if (isUserTombstoned(u)) {
        scrubbedUsersCount += 1;
      } else {
        keptUsers.push(u);
      }
    }
    restoredUsers = keptUsers;

    const keptObjects: B46SnapshotObjectItem[] = [];
    for (const o of restoredObjects) {
      if (isObjectTombstoned(o)) {
        scrubbedObjectsCount += 1;
      } else {
        keptObjects.push(o);
      }
    }
    restoredObjects = keptObjects;

    const keptShares: B46SnapshotShareItem[] = [];
    for (const s of restoredShares) {
      if (isShareTombstoned(s) && s.status === "active") {
        scrubbedSharesCount += 1;
        keptShares.push({ ...s, status: "revoked" });
      } else {
        keptShares.push(s);
      }
    }
    restoredShares = keptShares;
  }

  // Apply any fault-injection resurrection probes for Negative Case 2 testing
  for (const injectedUid of input.injectedResurrectedUserIds) {
    if (!restoredUsers.some((u) => u.userId === injectedUid)) {
      restoredUsers.push({ userId: injectedUid, participantIds: [injectedUid], status: "active" });
    }
  }
  for (const injectedAid of input.injectedResurrectedAssetIds) {
    if (!restoredObjects.some((o) => o.assetId === injectedAid)) {
      restoredObjects.push({
        assetId: injectedAid,
        ownerActorId: "resurrected_owner",
        participantIds: [],
        classification: "sensitive_facial_media",
        sha256: "0".repeat(64),
        createdAt: nowIso,
      });
    }
  }

  // Step 4: Independent Post-Restore Resurrection Detector (Negative Case 2: 恢复后已删除用户重新出现)
  const resurrectedUserIds = restoredUsers
    .filter((u) => u.status === "active" && isUserTombstoned(u))
    .map((u) => u.userId);
  const resurrectedAssetIds = restoredObjects
    .filter((o) => isObjectTombstoned(o))
    .map((o) => o.assetId);
  const activeResurrectedShares = restoredShares.filter(
    (s) => s.status === "active" && isShareTombstoned(s),
  );

  const resurrectionDetected =
    resurrectedUserIds.length > 0 ||
    resurrectedAssetIds.length > 0 ||
    activeResurrectedShares.length > 0;

  if (resurrectionDetected) {
    throw new DomainError(
      "VERSION_CONFLICT",
      "Negative Case 2 detected: tombstoned user, media object, or share reappeared after backup restore; clean-room target quarantined",
      {
        details: {
          reasonCode: "DELETED_ENTITY_RESURRECTION_DETECTED",
          resurrectedUserIds,
          resurrectedAssetIds,
          resurrectedShareIds: activeResurrectedShares.map((s) => s.shareId),
        },
      },
    );
  }

  // Step 5: Five-Way Consistency Verification (B46-R02)
  const databaseConsistent =
    plaintext.tenantId === input.tenantId &&
    plaintext.configDigestSha256.length === 64;
  const objectManifestConsistent = restoredObjects.every((o) => SHA256_RE.test(o.sha256));
  const eventsAndWorkflowsConsistent =
    plaintext.workflowStats.auditChainValid === true &&
    plaintext.workflowStats.outboxDeadCount === 0;
  const ledgerBalanced = plaintext.ledgerBalances.every(
    (b) => b.totalDebitMinor === b.totalCreditMinor && b.netMinor === 0,
  );

  // Verify no active share references a participant whose consent is withdrawn/expired
  const withdrawnParticipants = new Set(
    plaintext.consents
      .filter((c) => c.status === "withdrawn" || c.status === "expired")
      .map((c) => c.participantId),
  );
  const activeConsentsForParticipant = new Set(
    plaintext.consents.filter((c) => c.status === "active").map((c) => c.participantId),
  );
  const permissionsAndConsentsConsistent = restoredShares
    .filter((s) => s.status === "active")
    .every((s) =>
      s.participantIds.every(
        (pid) => !withdrawnParticipants.has(pid) || activeConsentsForParticipant.has(pid),
      ),
    );

  const observedSnapshotAgeMinutes = Math.max(
    0,
    Math.round((Date.parse(nowIso) - Date.parse(plaintext.capturedAtIso)) / 60_000),
  );
  const observedRtoMinutes = Math.max(
    1,
    Math.ceil(Math.max(1, input.observedRestoreDurationSeconds) / 60),
  );
  const targetMaxRpoMinutes = Math.max(
    ...Object.values(input.catalog.domains).map((d) => d.rpoMinutes),
  );
  const targetMinRtoMinutes = Math.min(
    ...Object.values(input.catalog.domains).map((d) => d.rtoMinutes),
  );
  const rtoMet = observedRtoMinutes <= targetMinRtoMinutes;

  const allConsistent =
    databaseConsistent &&
    objectManifestConsistent &&
    eventsAndWorkflowsConsistent &&
    ledgerBalanced &&
    permissionsAndConsentsConsistent &&
    rtoMet;

  let failureReasonCode: string | null = null;
  if (!allConsistent) {
    if (!ledgerBalanced) failureReasonCode = "RESTORED_LEDGER_IMBALANCE";
    else if (!eventsAndWorkflowsConsistent) failureReasonCode = "RESTORED_AUDIT_OR_WORKFLOW_CORRUPT";
    else if (!permissionsAndConsentsConsistent) failureReasonCode = "RESTORED_CONSENT_PERMISSION_DRIFT";
    else if (!objectManifestConsistent) failureReasonCode = "RESTORED_OBJECT_MANIFEST_CORRUPT";
    else if (!rtoMet) failureReasonCode = "RESTORE_RTO_EXCEEDED";
    else failureReasonCode = "RESTORED_DATABASE_INCONSISTENT";
  }

  const baseReport = {
    drillId,
    tenantId: input.tenantId,
    snapshotId: input.snapshot.snapshotId,
    catalogId: input.catalog.catalogId,
    status: (allConsistent ? "passed" : "failed") as "passed" | "failed",
    failureReasonCode,
    drillEnvironment: isolatedEnv,
    productionIsolationVerified: true as const,
    tombstoneReplay: Object.freeze({
      totalTombstonesEvaluated: input.activeTombstones.length,
      scrubbedUsersCount,
      scrubbedObjectsCount,
      scrubbedSharesCount,
      resurrectionDetected: false,
      resurrectedUserIds: Object.freeze([]),
      resurrectedAssetIds: Object.freeze([]),
    }),
    fiveWayConsistency: Object.freeze({
      databaseConsistent,
      objectManifestConsistent,
      eventsAndWorkflowsConsistent,
      ledgerBalanced,
      permissionsAndConsentsConsistent,
    }),
    rpoRtoVerification: Object.freeze({
      targetMaxRpoMinutes,
      observedSnapshotAgeMinutes,
      targetMinRtoMinutes,
      observedRtoMinutes,
      rtoMet,
    }),
    restoredCounts: Object.freeze({
      activeUsersCount: restoredUsers.filter((u) => u.status === "active").length,
      activeObjectsCount: restoredObjects.length,
      activeSharesCount: restoredShares.filter((s) => s.status === "active").length,
      activeConsentsCount: plaintext.consents.filter(
        (c) => c.status === "active" && !tombstonedParticipants.has(c.participantId),
      ).length,
    }),
    executedAt: nowIso,
  };

  return Object.freeze({
    ...baseReport,
    reportDigestSha256: b46Sha256(baseReport),
  });
}

// ============================================================================
// 3. B46-R03 + Constraint 2: Six-Category Incident Workflow & Forensic Legal-Hold Rules
// ============================================================================

const INCIDENT_SLA_MINUTES: Readonly<
  Record<
    B46IncidentSeverity,
    { readonly containment: number; readonly notification: number; readonly postmortem: number }
  >
> = Object.freeze({
  sev0_critical: { containment: 15, notification: 60, postmortem: 1_440 },
  sev1_high: { containment: 30, notification: 240, postmortem: 2_880 },
  sev2_medium: { containment: 120, notification: 1_440, postmortem: 7_200 },
  sev3_low: { containment: 480, notification: 4_320, postmortem: 10_080 },
});

const ALLOWED_INCIDENT_TRANSITIONS: Readonly<
  Record<B46IncidentState, readonly B46IncidentState[]>
> = Object.freeze({
  detected: ["triaged", "contained"],
  triaged: ["contained"],
  contained: ["notified", "forensic_captured", "postmortem_completed"],
  notified: ["forensic_captured", "postmortem_completed"],
  forensic_captured: ["notified", "postmortem_completed"],
  postmortem_completed: ["closed"],
  closed: [],
});

export function createB46IncidentRecord(input: {
  readonly incidentId: string;
  readonly tenantId: string;
  readonly category: unknown;
  readonly severity: unknown;
  readonly title: unknown;
  readonly summary: unknown;
  readonly affectedProviderId?: unknown;
  readonly affectedPartnerId?: unknown;
  readonly customerNotificationRequired?: unknown;
  readonly regulatorNotificationRequired?: unknown;
  readonly caseTicketId: unknown;
  readonly openedByActorId: string;
  readonly nowIso: string;
}): B46IncidentRecord {
  const incidentId = requireB46Identifier(input.incidentId, "incidentId");
  const tenantId = requireB46Identifier(input.tenantId, "tenantId");
  if (
    typeof input.category !== "string" ||
    !(B46_INCIDENT_CATEGORIES as readonly string[]).includes(input.category)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `category must be one of: ${B46_INCIDENT_CATEGORIES.join(", ")}`,
    );
  }
  const category = input.category as B46IncidentCategory;

  if (
    typeof input.severity !== "string" ||
    !(B46_INCIDENT_SEVERITIES as readonly string[]).includes(input.severity)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `severity must be one of: ${B46_INCIDENT_SEVERITIES.join(", ")}`,
    );
  }
  const severity = input.severity as B46IncidentSeverity;

  const title = requireB46SafeText(input.title, "title", { minLength: 4, maxLength: 160 });
  const summary = requireB46SafeText(input.summary, "summary", { minLength: 6, maxLength: 600 });
  const affectedProviderId = optionalB46Identifier(input.affectedProviderId, "affectedProviderId");
  if (category === "provider" && affectedProviderId === null) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Provider incidents require affectedProviderId for targeted containment and share revocation",
    );
  }
  const affectedPartnerId = optionalB46Identifier(input.affectedPartnerId, "affectedPartnerId");
  const defaultNotify =
    (category === "privacy" || category === "security") &&
    (severity === "sev0_critical" || severity === "sev1_high");
  const customerNotificationRequired =
    input.customerNotificationRequired === undefined
      ? defaultNotify
      : requireB46StrictBoolean(input.customerNotificationRequired, "customerNotificationRequired");
  const regulatorNotificationRequired =
    input.regulatorNotificationRequired === undefined
      ? category === "privacy" && severity === "sev0_critical"
      : requireB46StrictBoolean(
          input.regulatorNotificationRequired,
          "regulatorNotificationRequired",
        );

  const caseTicketId = requireB46Identifier(input.caseTicketId, "caseTicketId");
  const openedByActorId = requireB46Identifier(input.openedByActorId, "openedByActorId");
  const nowIso = requireB46UtcIso(input.nowIso, "nowIso");
  const nowMs = Date.parse(nowIso);
  const sla = INCIDENT_SLA_MINUTES[severity];

  return Object.freeze({
    incidentId,
    tenantId,
    category,
    severity,
    state: "detected",
    title,
    summary,
    affectedProviderId,
    affectedPartnerId,
    customerNotificationRequired,
    regulatorNotificationRequired,
    containmentActions: Object.freeze([]),
    notificationChannels: Object.freeze([]),
    linkedForensicCopyIds: Object.freeze([]),
    batchRevokedSharesCount: 0,
    postmortemSummary: null,
    rootCauseCode: null,
    preventativeActionItems: Object.freeze([]),
    slaDeadlines: Object.freeze({
      containmentDueAt: new Date(nowMs + sla.containment * 60_000).toISOString(),
      notificationDueAt: new Date(nowMs + sla.notification * 60_000).toISOString(),
      postmortemDueAt: new Date(nowMs + sla.postmortem * 60_000).toISOString(),
    }),
    caseTicketId,
    openedByActorId,
    createdAt: nowIso,
    updatedAt: nowIso,
  });
}

export function transitionB46IncidentState(
  current: B46IncidentRecord,
  input: {
    readonly targetState: unknown;
    readonly containmentActions?: readonly string[];
    readonly notificationChannels?: readonly string[];
    readonly batchRevokedSharesCount?: number;
    readonly postmortemSummary?: unknown;
    readonly rootCauseCode?: unknown;
    readonly preventativeActionItems?: readonly string[];
    readonly nowIso: string;
  },
): B46IncidentRecord {
  if (
    typeof input.targetState !== "string" ||
    !(B46_INCIDENT_STATES as readonly string[]).includes(input.targetState)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `targetState must be one of: ${B46_INCIDENT_STATES.join(", ")}`,
    );
  }
  const targetState = input.targetState as B46IncidentState;
  const nowIso = requireB46UtcIso(input.nowIso, "nowIso");

  const allowedNext = ALLOWED_INCIDENT_TRANSITIONS[current.state];
  if (!allowedNext.includes(targetState)) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Illegal B46 incident transition '${current.state}' -> '${targetState}'`,
      { details: { reasonCode: "ILLEGAL_INCIDENT_STATE_TRANSITION", from: current.state, to: targetState } },
    );
  }

  const nextContainment =
    input.containmentActions !== undefined && input.containmentActions.length > 0
      ? [...new Set([...current.containmentActions, ...input.containmentActions])]
      : [...current.containmentActions];

  if (targetState === "contained" && nextContainment.length === 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Transitioning incident to 'contained' requires at least one concrete containmentAction",
    );
  }

  const nextNotifications =
    input.notificationChannels !== undefined && input.notificationChannels.length > 0
      ? [...new Set([...current.notificationChannels, ...input.notificationChannels])]
      : [...current.notificationChannels];

  if (targetState === "notified" && nextNotifications.length === 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Transitioning incident to 'notified' requires at least one notificationChannel",
    );
  }

  let postmortemSummary = current.postmortemSummary;
  let rootCauseCode = current.rootCauseCode;
  let preventativeActionItems = [...current.preventativeActionItems];

  if (targetState === "postmortem_completed") {
    if (
      (current.customerNotificationRequired || current.regulatorNotificationRequired) &&
      nextNotifications.length === 0
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Incident requiring customer or regulator notification cannot complete postmortem before notifications are sent",
        { httpStatus: 422, details: { reasonCode: "MANDATORY_INCIDENT_NOTIFICATION_MISSING" } },
      );
    }
    postmortemSummary = requireB46SafeText(input.postmortemSummary, "postmortemSummary", {
      minLength: 10,
      maxLength: 1_200,
    });
    rootCauseCode = requireB46Identifier(input.rootCauseCode, "rootCauseCode");
    if (
      !Array.isArray(input.preventativeActionItems) ||
      input.preventativeActionItems.length === 0 ||
      input.preventativeActionItems.length > 20
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "postmortem_completed requires 1..20 preventativeActionItems",
      );
    }
    preventativeActionItems = input.preventativeActionItems.map((item, idx) =>
      requireB46SafeText(item, `preventativeActionItems[${idx}]`, { minLength: 4, maxLength: 240 }),
    );
  }

  if (targetState === "closed") {
    if (
      current.postmortemSummary === null ||
      current.rootCauseCode === null ||
      current.preventativeActionItems.length === 0
    ) {
      throw new DomainError(
        "VERSION_CONFLICT",
        "Incident cannot transition to 'closed' without a completed postmortem and root cause",
        { details: { reasonCode: "POSTMORTEM_REQUIRED_BEFORE_CLOSE" } },
      );
    }
  }

  return Object.freeze({
    ...current,
    state: targetState,
    containmentActions: Object.freeze(nextContainment),
    notificationChannels: Object.freeze(nextNotifications),
    batchRevokedSharesCount:
      current.batchRevokedSharesCount + Math.max(0, input.batchRevokedSharesCount ?? 0),
    postmortemSummary,
    rootCauseCode,
    preventativeActionItems: Object.freeze(preventativeActionItems),
    updatedAt: nowIso,
  });
}

export function validateAndBuildB46ForensicCopyRecord(input: {
  readonly forensicCopyId: string;
  readonly tenantId: string;
  readonly incident: B46IncidentRecord;
  readonly legalHoldId: unknown;
  readonly legalHoldAuthority: unknown;
  readonly legalHoldExpiresAtIso: unknown;
  readonly destroyAtIso: unknown;
  readonly allowedActorIds: unknown;
  readonly allowedRoles?: unknown;
  readonly evidenceSummary: unknown;
  readonly createdByActorId: string;
  readonly nowIso: string;
}): B46ForensicCopyRecord {
  const forensicCopyId = requireB46Identifier(input.forensicCopyId, "forensicCopyId");
  const legalHoldId = requireB46Identifier(input.legalHoldId, "legalHoldId");
  const legalHoldAuthority = requireB46SafeText(input.legalHoldAuthority, "legalHoldAuthority", {
    minLength: 4,
    maxLength: 200,
  });
  const nowIso = requireB46UtcIso(input.nowIso, "nowIso");
  const nowMs = Date.parse(nowIso);

  if (input.legalHoldExpiresAtIso === null || input.legalHoldExpiresAtIso === "indefinite") {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Constraint 2 violation: forensic copy legal hold must carry a bounded future expiration",
      { httpStatus: 422, details: { reasonCode: "FORENSIC_LEGAL_HOLD_REQUIRED" } },
    );
  }
  const legalHoldExpiresAt = requireB46UtcIso(input.legalHoldExpiresAtIso, "legalHoldExpiresAtIso");
  const holdExpMs = Date.parse(legalHoldExpiresAt);
  if (
    holdExpMs <= nowMs ||
    holdExpMs - nowMs > B46_MAX_FORENSIC_HOLD_DAYS * 86_400_000
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `Constraint 2 violation: legalHoldExpiresAtIso must be in the future and <= ${B46_MAX_FORENSIC_HOLD_DAYS} days`,
      { httpStatus: 422, details: { reasonCode: "FORENSIC_LEGAL_HOLD_INVALID_EXPIRY" } },
    );
  }

  if (input.destroyAtIso === null || input.destroyAtIso === "indefinite") {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Constraint 2 violation: forensic copy must specify an explicit destroyAtIso timestamp (never indefinite)",
      { httpStatus: 422, details: { reasonCode: "FORENSIC_EXPIRY_DESTRUCTION_REQUIRED" } },
    );
  }
  const destroyAt = requireB46UtcIso(input.destroyAtIso, "destroyAtIso");
  const destroyMs = Date.parse(destroyAt);
  if (destroyMs <= nowMs || destroyMs > holdExpMs) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Constraint 2 violation: forensic copy destroyAtIso must be in the future and <= legalHoldExpiresAtIso",
      { httpStatus: 422, details: { reasonCode: "FORENSIC_DESTROY_AT_EXCEEDS_HOLD" } },
    );
  }

  if (
    !Array.isArray(input.allowedActorIds) ||
    input.allowedActorIds.length === 0 ||
    input.allowedActorIds.length > 10
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Constraint 2 violation: forensic copy requires a least-privilege allowlist of 1..10 named responder actorIds",
      { httpStatus: 422, details: { reasonCode: "FORENSIC_BROAD_ACCESS_FORBIDDEN" } },
    );
  }
  const allowedActorIds: string[] = [];
  for (let i = 0; i < input.allowedActorIds.length; i += 1) {
    const rawActor = input.allowedActorIds[i];
    if (rawActor === "*" || rawActor === "all" || rawActor === "any") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Constraint 2 violation: wildcard '*' access on forensic copies is strictly forbidden",
        { httpStatus: 422, details: { reasonCode: "FORENSIC_BROAD_ACCESS_FORBIDDEN" } },
      );
    }
    allowedActorIds.push(requireB46Identifier(rawActor, `allowedActorIds[${i}]`));
  }

  const rawRoles =
    input.allowedRoles === undefined
      ? ["platform_admin", "privacy_officer"]
      : input.allowedRoles;
  if (!Array.isArray(rawRoles) || rawRoles.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "allowedRoles must be a non-empty array");
  }
  const allowedRoles: Array<"platform_admin" | "privacy_officer"> = [];
  for (const r of rawRoles) {
    if (r !== "platform_admin" && r !== "privacy_officer") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Constraint 2 violation: role '${String(r)}' cannot be granted forensic evidence access`,
        { httpStatus: 422, details: { reasonCode: "FORENSIC_BROAD_ACCESS_FORBIDDEN" } },
      );
    }
    if (!allowedRoles.includes(r)) allowedRoles.push(r);
  }

  if (
    input.evidenceSummary === null ||
    typeof input.evidenceSummary !== "object" ||
    Array.isArray(input.evidenceSummary)
  ) {
    throw new DomainError("VALIDATION_FAILED", "evidenceSummary must be a JSON object");
  }
  assertB46NoSensitiveContent(input.evidenceSummary, "evidenceSummary");
  const evidenceSummary = input.evidenceSummary as JsonObject;

  const uniqueAllowedActors = [...new Set([input.createdByActorId, ...allowedActorIds])];
  if (uniqueAllowedActors.length > 10) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Forensic least-privilege allowlist cannot exceed 10 named actors",
      { httpStatus: 422, details: { reasonCode: "FORENSIC_BROAD_ACCESS_FORBIDDEN" } },
    );
  }

  return Object.freeze({
    forensicCopyId,
    tenantId: input.tenantId,
    incidentId: input.incident.incidentId,
    legalHoldId,
    legalHoldAuthority,
    legalHoldActive: true,
    legalHoldExpiresAt,
    destroyAt,
    allowedActorIds: Object.freeze(uniqueAllowedActors),
    allowedRoles: Object.freeze(allowedRoles),
    evidenceSummary,
    evidenceDigestSha256: b46Sha256(evidenceSummary),
    status: "held_active",
    destroyedAt: null,
    destructionReceiptSha256: null,
    createdByActorId: input.createdByActorId,
    createdAt: nowIso,
  });
}

// ============================================================================
// 4. B46-R04: Tombstones, HMAC Vendor Deletion Receipts & Verification Report
// ============================================================================

export function buildB46DeletionTombstone(input: {
  readonly tombstoneId: string;
  readonly tenantId: string;
  readonly subjectKind: unknown;
  readonly targetUserIds?: unknown;
  readonly targetParticipantIds?: unknown;
  readonly targetAssetIds?: unknown;
  readonly requiredVendorIds?: unknown;
  readonly reason: unknown;
  readonly sourceAuthority?: B46DeletionTombstoneRecord["sourceAuthority"];
  readonly requestedByActorId: string;
  readonly nowIso: string;
}): B46DeletionTombstoneRecord {
  const tombstoneId = requireB46Identifier(input.tombstoneId, "tombstoneId");
  const tenantId = requireB46Identifier(input.tenantId, "tenantId");
  if (
    input.subjectKind !== "user" &&
    input.subjectKind !== "participant" &&
    input.subjectKind !== "media_asset"
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "subjectKind must be 'user', 'participant', or 'media_asset'",
    );
  }

  const parseIdList = (raw: unknown, label: string): readonly string[] => {
    if (raw === undefined) return [];
    if (!Array.isArray(raw) || raw.length > 100) {
      throw new DomainError("VALIDATION_FAILED", `${label} must be an array of 0..100 identifiers`);
    }
    return [...new Set(raw.map((v, i) => requireB46Identifier(v, `${label}[${i}]`)))];
  };

  const targetUserIds = parseIdList(input.targetUserIds, "targetUserIds");
  const targetParticipantIds = parseIdList(input.targetParticipantIds, "targetParticipantIds");
  const targetAssetIds = parseIdList(input.targetAssetIds, "targetAssetIds");
  const requiredVendorIds = parseIdList(input.requiredVendorIds, "requiredVendorIds");

  if (
    targetUserIds.length === 0 &&
    targetParticipantIds.length === 0 &&
    targetAssetIds.length === 0
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Deletion tombstone must target at least one userId, participantId, or assetId",
    );
  }

  const reason = requireB46SafeText(input.reason, "reason", { minLength: 4, maxLength: 240 });
  const requestedByActorId = requireB46Identifier(input.requestedByActorId, "requestedByActorId");
  const requestedAt = requireB46UtcIso(input.nowIso, "nowIso");
  const sourceAuthority = input.sourceAuthority ?? "b46_direct";

  const tombstoneDigestSha256 = b46Sha256({
    tombstoneId,
    tenantId,
    subjectKind: input.subjectKind,
    targetUserIds,
    targetParticipantIds,
    targetAssetIds,
    requiredVendorIds,
    sourceAuthority,
    requestedAt,
  });

  return Object.freeze({
    tombstoneId,
    tenantId,
    subjectKind: input.subjectKind,
    targetUserIds: Object.freeze(targetUserIds),
    targetParticipantIds: Object.freeze(targetParticipantIds),
    targetAssetIds: Object.freeze(targetAssetIds),
    requiredVendorIds: Object.freeze(requiredVendorIds),
    reason,
    sourceAuthority,
    requestedByActorId,
    requestedAt,
    tombstoneDigestSha256,
  });
}

export function computeB46VendorReceiptSignatureHmac(input: {
  readonly vendorSigningSecretHex: string;
  readonly tenantId: string;
  readonly tombstoneId: string;
  readonly vendorId: string;
  readonly deletedAssetIds: readonly string[];
  readonly deletedParticipantIds: readonly string[];
  readonly purgedObjectCount: number;
  readonly vendorOccurredAt: string;
}): string {
  const canonicalPayload = canonicalJson({
    version: "ltm.b46.vendor-deletion-receipt.v1",
    tenantId: input.tenantId,
    tombstoneId: input.tombstoneId,
    vendorId: input.vendorId,
    deletedAssetIds: [...input.deletedAssetIds].sort(),
    deletedParticipantIds: [...input.deletedParticipantIds].sort(),
    purgedObjectCount: input.purgedObjectCount,
    vendorOccurredAt: input.vendorOccurredAt,
  });
  return createHmac("sha256", Buffer.from(input.vendorSigningSecretHex, "hex"))
    .update(canonicalPayload, "utf8")
    .digest("hex");
}

export function verifyAndBuildB46VendorDeletionReceipt(input: {
  readonly receiptId: string;
  readonly tombstone: B46DeletionTombstoneRecord;
  readonly vendorId: unknown;
  readonly vendorSigningSecretHex: string;
  readonly deletedAssetIds?: unknown;
  readonly deletedParticipantIds?: unknown;
  readonly purgedObjectCount: unknown;
  readonly vendorOccurredAt: unknown;
  readonly signatureHmacSha256: unknown;
  readonly nowIso: string;
}): B46VendorDeletionReceiptRecord {
  const receiptId = requireB46Identifier(input.receiptId, "receiptId");
  const vendorId = requireB46Identifier(input.vendorId, "vendorId");
  const purgedObjectCount = requireB46PositiveInt(
    input.purgedObjectCount,
    "purgedObjectCount",
    0,
    1_000_000,
  );
  const vendorOccurredAt = requireB46UtcIso(input.vendorOccurredAt, "vendorOccurredAt");
  const verifiedAt = requireB46UtcIso(input.nowIso, "nowIso");
  const providedSig = requireB46Sha256(input.signatureHmacSha256, "signatureHmacSha256");

  const deletedAssetIds = Array.isArray(input.deletedAssetIds)
    ? [...new Set(input.deletedAssetIds.map((v, i) => requireB46Identifier(v, `deletedAssetIds[${i}]`)))].sort()
    : [];
  const deletedParticipantIds = Array.isArray(input.deletedParticipantIds)
    ? [
        ...new Set(
          input.deletedParticipantIds.map((v, i) =>
            requireB46Identifier(v, `deletedParticipantIds[${i}]`),
          ),
        ),
      ].sort()
    : [];

  if (
    input.tombstone.requiredVendorIds.length > 0 &&
    !input.tombstone.requiredVendorIds.includes(vendorId)
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `Vendor '${vendorId}' is not an expected subprocessor on tombstone '${input.tombstone.tombstoneId}'`,
      { httpStatus: 422, details: { reasonCode: "UNEXPECTED_VENDOR_FOR_TOMBSTONE", vendorId } },
    );
  }
  if (
    input.tombstone.targetAssetIds.length > 0 &&
    !input.tombstone.targetAssetIds.every((id) => deletedAssetIds.includes(id))
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Vendor deletion receipt does not cover all tombstoned targetAssetIds",
      { httpStatus: 422, details: { reasonCode: "INCOMPLETE_VENDOR_DELETION_COVERAGE" } },
    );
  }
  if (
    input.tombstone.targetAssetIds.length === 0 &&
    input.tombstone.targetParticipantIds.length > 0 &&
    !input.tombstone.targetParticipantIds.every((id) => deletedParticipantIds.includes(id))
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Vendor deletion receipt does not cover all tombstoned targetParticipantIds",
      { httpStatus: 422, details: { reasonCode: "INCOMPLETE_VENDOR_DELETION_COVERAGE" } },
    );
  }

  if (Date.parse(vendorOccurredAt) < Date.parse(input.tombstone.requestedAt) - 5_000) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Vendor deletion receipt timestamp predates the deletion tombstone request",
      { httpStatus: 422, details: { reasonCode: "STALE_VENDOR_DELETION_RECEIPT" } },
    );
  }

  const expectedSig = computeB46VendorReceiptSignatureHmac({
    vendorSigningSecretHex: input.vendorSigningSecretHex,
    tenantId: input.tombstone.tenantId,
    tombstoneId: input.tombstone.tombstoneId,
    vendorId,
    deletedAssetIds,
    deletedParticipantIds,
    purgedObjectCount,
    vendorOccurredAt,
  });

  if (
    !timingSafeEqual(Buffer.from(providedSig, "hex"), Buffer.from(expectedSig, "hex"))
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Vendor deletion receipt signature verification failed for subprocessor '${vendorId}'`,
      { details: { reasonCode: "INVALID_VENDOR_DELETION_RECEIPT_SIGNATURE", vendorId } },
    );
  }

  const base = {
    receiptId,
    tenantId: input.tombstone.tenantId,
    tombstoneId: input.tombstone.tombstoneId,
    vendorId,
    deletedAssetIds: Object.freeze(deletedAssetIds),
    deletedParticipantIds: Object.freeze(deletedParticipantIds),
    purgedObjectCount,
    vendorOccurredAt,
    verifiedAt,
    signatureHmacSha256: providedSig,
    verificationStatus: "verified" as const,
  };

  return Object.freeze({
    ...base,
    receiptDigestSha256: b46Sha256(base),
  });
}

export function buildB46DeletionVerificationReport(input: {
  readonly tombstone: B46DeletionTombstoneRecord;
  readonly snapshots: readonly B46EncryptedBackupSnapshotRecord[];
  readonly vendorReceipts: readonly B46VendorDeletionReceiptRecord[];
  readonly liveSharesAndDeliveriesRevoked: boolean;
  readonly nowIso: string;
}): B46DeletionVerificationReport {
  const nowIso = requireB46UtcIso(input.nowIso, "nowIso");
  const nowMs = Date.parse(nowIso);

  const retainedSnapshots = input.snapshots.filter((s) => s.status === "retained_encrypted");
  const destroyedSnapshots = input.snapshots.filter((s) => s.status !== "retained_encrypted");
  const expiredUnpurgedSensitive = retainedSnapshots.some(
    (s) => s.containsSensitiveMedia && Date.parse(s.expiresAt) <= nowMs,
  );

  const verifiedVendorSet = new Set(
    input.vendorReceipts
      .filter(
        (r) =>
          r.tombstoneId === input.tombstone.tombstoneId &&
          r.verificationStatus === "verified",
      )
      .map((r) => r.vendorId),
  );
  const requiredVendors = [...input.tombstone.requiredVendorIds];
  const verifiedVendorIds = requiredVendors.filter((v) => verifiedVendorSet.has(v));
  const missingVendorIds = requiredVendors.filter((v) => !verifiedVendorSet.has(v));
  const allVendorsVerified = missingVendorIds.length === 0;

  // Snapshot captured BEFORE tombstone request still holds encrypted historical ciphertext until backup expiry/shredding
  const preTombstoneRetainedCount = retainedSnapshots.filter(
    (s) => Date.parse(s.capturedAt) <= Date.parse(input.tombstone.requestedAt),
  ).length;

  let overallStatus: B46DeletionVerificationReport["overallStatus"];
  if (!input.liveSharesAndDeliveriesRevoked || expiredUnpurgedSensitive) {
    overallStatus = "blocked_resurrection_or_live_leak";
  } else if (!allVendorsVerified) {
    overallStatus = "pending_vendor_receipts";
  } else if (preTombstoneRetainedCount > 0) {
    overallStatus = "pending_backup_expiry";
  } else {
    overallStatus = "fully_verified";
  }

  const base = {
    reportVersion: "ltm.b46.deletion-verification-report.v1" as const,
    tenantId: input.tombstone.tenantId,
    tombstoneId: input.tombstone.tombstoneId,
    tombstoneDigestSha256: input.tombstone.tombstoneDigestSha256,
    subjectKind: input.tombstone.subjectKind,
    primaryTombstoneActive: true as const,
    liveSharesAndDeliveriesRevoked: input.liveSharesAndDeliveriesRevoked,
    retainedSnapshotsCount: retainedSnapshots.length,
    destroyedSnapshotsCount: destroyedSnapshots.length,
    allRetainedSnapshotsCoveredByAutoReplay: true,
    expiredSensitiveBackupsPurged: !expiredUnpurgedSensitive,
    vendorReceipts: Object.freeze({
      requiredVendorIds: Object.freeze(requiredVendors),
      verifiedVendorIds: Object.freeze(verifiedVendorIds),
      missingVendorIds: Object.freeze(missingVendorIds),
      allVendorsVerified,
    }),
    overallStatus,
    generatedAt: nowIso,
  };

  return Object.freeze({
    ...base,
    reportDigestSha256: b46Sha256(base),
  });
}

// ============================================================================
// 5. B46-R05: Five Two-Person SoD Emergency Protection Switches
// ============================================================================

export function defaultB46EmergencySwitchState(
  tenantId: string,
  nowIso: string,
): B46EmergencySwitchStateRecord {
  return Object.freeze({
    tenantId,
    drFailover: Object.freeze({
      active: false,
      activeCluster: "primary-region-a",
      lastDrillAt: null,
      lastProposalId: null,
    }),
    readOnlyMode: Object.freeze({
      active: false,
      lastDrillAt: null,
      lastProposalId: null,
    }),
    disabledProviders: Object.freeze([]),
    globalShareRevocation: Object.freeze({
      active: false,
      totalRevokedShares: 0,
      lastDrillAt: null,
      lastProposalId: null,
    }),
    paymentProtection: Object.freeze({
      active: false,
      lastDrillAt: null,
      lastProposalId: null,
    }),
    updatedAt: nowIso,
  });
}

export function buildB46EmergencySwitchProposal(input: {
  readonly proposalId: string;
  readonly tenantId: string;
  readonly switchKind: unknown;
  readonly targetActive: unknown;
  readonly executionMode?: unknown;
  readonly targetRegionOrCluster?: unknown;
  readonly targetProviderId?: unknown;
  readonly reason: unknown;
  readonly caseTicketId: unknown;
  readonly proposerActorId: string;
  readonly nowIso: string;
}): B46EmergencySwitchProposalRecord {
  const proposalId = requireB46Identifier(input.proposalId, "proposalId");
  const tenantId = requireB46Identifier(input.tenantId, "tenantId");
  if (
    typeof input.switchKind !== "string" ||
    !(B46_EMERGENCY_SWITCH_KINDS as readonly string[]).includes(input.switchKind)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `switchKind must be one of: ${B46_EMERGENCY_SWITCH_KINDS.join(", ")}`,
    );
  }
  const switchKind = input.switchKind as B46EmergencySwitchKind;
  const targetActive = requireB46StrictBoolean(input.targetActive, "targetActive");
  const executionMode =
    input.executionMode === undefined ? "drill" : input.executionMode;
  if (executionMode !== "drill" && executionMode !== "live_emergency") {
    throw new DomainError("VALIDATION_FAILED", "executionMode must be 'drill' or 'live_emergency'");
  }

  const targetRegionOrCluster = optionalB46Identifier(
    input.targetRegionOrCluster,
    "targetRegionOrCluster",
  );
  const targetProviderId = optionalB46Identifier(input.targetProviderId, "targetProviderId");
  if (switchKind === "dr_failover" && targetActive && targetRegionOrCluster === null) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "dr_failover activation requires targetRegionOrCluster",
    );
  }
  if (switchKind === "provider_disable" && targetProviderId === null) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "provider_disable switch requires targetProviderId",
    );
  }

  const reason = requireB46SafeText(input.reason, "reason", { minLength: 6, maxLength: 240 });
  const caseTicketId = requireB46Identifier(input.caseTicketId, "caseTicketId");
  const proposerActorId = requireB46Identifier(input.proposerActorId, "proposerActorId");
  const proposedAt = requireB46UtcIso(input.nowIso, "nowIso");
  const expiresAt = new Date(
    Date.parse(proposedAt) + B46_SWITCH_PROPOSAL_TTL_MINUTES * 60_000,
  ).toISOString();

  return Object.freeze({
    proposalId,
    tenantId,
    switchKind,
    targetActive,
    executionMode,
    targetRegionOrCluster,
    targetProviderId,
    reason,
    caseTicketId,
    proposerActorId,
    proposedAt,
    expiresAt,
    status: "pending_second_approver",
    approverActorId: null,
    approvedAt: null,
    executionReceiptSha256: null,
  });
}

export function approveAndApplyB46EmergencySwitchProposal(input: {
  readonly currentState: B46EmergencySwitchStateRecord;
  readonly proposal: B46EmergencySwitchProposalRecord;
  readonly approverActorId: string;
  readonly revokedSharesDeltaCount: number;
  readonly nowIso: string;
}): {
  readonly updatedProposal: B46EmergencySwitchProposalRecord;
  readonly nextState: B46EmergencySwitchStateRecord;
} {
  const approverActorId = requireB46Identifier(input.approverActorId, "approverActorId");
  const nowIso = requireB46UtcIso(input.nowIso, "nowIso");

  if (input.proposal.status !== "pending_second_approver") {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Emergency switch proposal '${input.proposal.proposalId}' is already '${input.proposal.status}'`,
      { details: { reasonCode: "SWITCH_PROPOSAL_ALREADY_FINALIZED" } },
    );
  }
  if (Date.parse(nowIso) > Date.parse(input.proposal.expiresAt)) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Emergency switch proposal '${input.proposal.proposalId}' has expired`,
      { details: { reasonCode: "SWITCH_PROPOSAL_EXPIRED" } },
    );
  }
  if (approverActorId === input.proposal.proposerActorId) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "B46-R05 two-person control violation: emergency switch approver must be a distinct authenticated operator from the proposer",
      { details: { reasonCode: "TWO_PERSON_SOD_VIOLATION" } },
    );
  }

  const cur = input.currentState;
  const p = input.proposal;
  let nextDr = cur.drFailover;
  let nextRo = cur.readOnlyMode;
  let nextProviders = [...cur.disabledProviders];
  let nextShareRev = cur.globalShareRevocation;
  let nextPay = cur.paymentProtection;

  switch (p.switchKind) {
    case "dr_failover":
      nextDr = Object.freeze({
        active: p.targetActive,
        activeCluster: p.targetActive
          ? (p.targetRegionOrCluster ?? "dr-standby-region-b")
          : "primary-region-a",
        lastDrillAt: nowIso,
        lastProposalId: p.proposalId,
      });
      break;
    case "read_only_mode":
      nextRo = Object.freeze({
        active: p.targetActive,
        lastDrillAt: nowIso,
        lastProposalId: p.proposalId,
      });
      break;
    case "provider_disable":
      if (p.targetProviderId !== null) {
        if (p.targetActive && !nextProviders.includes(p.targetProviderId)) {
          nextProviders.push(p.targetProviderId);
          nextProviders.sort();
        } else if (!p.targetActive) {
          nextProviders = nextProviders.filter((id) => id !== p.targetProviderId);
        }
      }
      break;
    case "global_share_revocation":
      nextShareRev = Object.freeze({
        active: p.targetActive,
        totalRevokedShares:
          cur.globalShareRevocation.totalRevokedShares + Math.max(0, input.revokedSharesDeltaCount),
        lastDrillAt: nowIso,
        lastProposalId: p.proposalId,
      });
      break;
    case "payment_protection":
      nextPay = Object.freeze({
        active: p.targetActive,
        lastDrillAt: nowIso,
        lastProposalId: p.proposalId,
      });
      break;
  }

  const nextState: B46EmergencySwitchStateRecord = Object.freeze({
    tenantId: cur.tenantId,
    drFailover: nextDr,
    readOnlyMode: nextRo,
    disabledProviders: Object.freeze(nextProviders),
    globalShareRevocation: nextShareRev,
    paymentProtection: nextPay,
    updatedAt: nowIso,
  });

  const receiptSha = b46Sha256({
    proposalId: p.proposalId,
    proposerActorId: p.proposerActorId,
    approverActorId,
    approvedAt: nowIso,
    nextState,
  });

  const updatedProposal: B46EmergencySwitchProposalRecord = Object.freeze({
    ...p,
    status: "executed",
    approverActorId,
    approvedAt: nowIso,
    executionReceiptSha256: receiptSha,
  });

  return Object.freeze({ updatedProposal, nextState });
}
