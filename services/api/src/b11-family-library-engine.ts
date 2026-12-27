import {
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { DomainError, canonicalJson, type JsonValue } from "@ltm/core";

export const B11_SUPPORTED_POLICY_VERSIONS = [
  "ltm.b11-family-library-policy.v1",
  "ltm.b11-family-library-policy.v2",
] as const;
export type B11PolicyVersion = (typeof B11_SUPPORTED_POLICY_VERSIONS)[number];

export const B11_STORAGE_PLAN_TIERS = [
  "free",
  "plus",
  "pro",
  "family_plus",
  "studio_enterprise",
] as const;
export type B11StoragePlanTier = (typeof B11_STORAGE_PLAN_TIERS)[number];

export const B11_ASSET_LAYERS = [
  "raw_media",
  "derived_work",
] as const;
export type B11AssetLayer = (typeof B11_ASSET_LAYERS)[number];

export const B11_DERIVED_ITEM_KINDS = [
  "timeline_project",
  "certified_work",
  "video_story",
  "export_package",
  "print_master",
  "future_self_time_capsule",
] as const;
export type B11DerivedItemKind = (typeof B11_DERIVED_ITEM_KINDS)[number];

export const B11_ASSET_LIFECYCLE_STATES = [
  "active",
  "archived",
  "deletion_conflict_frozen",
  "pending_erasure",
  "deleted",
] as const;
export type B11AssetLifecycleState = (typeof B11_ASSET_LIFECYCLE_STATES)[number];

export const B11_HOUSEHOLD_ROLES = [
  "household_admin",
  "editor",
  "viewer",
  "guardian",
] as const;
export type B11HouseholdRole = (typeof B11_HOUSEHOLD_ROLES)[number];

export const B11_PAID_ORDER_STATUSES = [
  "paid",
  "in_production",
  "shipped",
  "reprint_window",
  "completed",
  "refunded",
  "cancelled",
] as const;
export type B11PaidOrderStatus = (typeof B11_PAID_ORDER_STATUSES)[number];

export const B11_LIFECYCLE_EVENT_KINDS = [
  "member_exit",
  "account_closure",
  "guardianship_change",
] as const;
export type B11LifecycleEventKind = (typeof B11_LIFECYCLE_EVENT_KINDS)[number];

export interface B11StoragePlanSpec {
  readonly planTier: B11StoragePlanTier;
  readonly activeQuotaBytes: number;
  readonly archiveQuotaBytes: number;
  readonly activeRetentionDays: number;
  readonly archiveRetentionDays: number;
  readonly householdCollaborationAllowed: boolean;
  readonly maxHouseholdMembers: number;
}

export const B11_STORAGE_PLAN_TABLE: Readonly<Record<B11StoragePlanTier, B11StoragePlanSpec>> = Object.freeze({
  free: Object.freeze({
    planTier: "free",
    activeQuotaBytes: 50 * 1024 * 1024, // 50 MiB
    archiveQuotaBytes: 100 * 1024 * 1024, // 100 MiB
    activeRetentionDays: 30,
    archiveRetentionDays: 90,
    householdCollaborationAllowed: false,
    maxHouseholdMembers: 1,
  }),
  plus: Object.freeze({
    planTier: "plus",
    activeQuotaBytes: 500 * 1024 * 1024, // 500 MiB
    archiveQuotaBytes: 2 * 1024 * 1024 * 1024, // 2 GiB
    activeRetentionDays: 365,
    archiveRetentionDays: 730,
    householdCollaborationAllowed: true,
    maxHouseholdMembers: 4,
  }),
  pro: Object.freeze({
    planTier: "pro",
    activeQuotaBytes: 2 * 1024 * 1024 * 1024, // 2 GiB
    archiveQuotaBytes: 10 * 1024 * 1024 * 1024, // 10 GiB
    activeRetentionDays: 730,
    archiveRetentionDays: 1825,
    householdCollaborationAllowed: true,
    maxHouseholdMembers: 6,
  }),
  family_plus: Object.freeze({
    planTier: "family_plus",
    activeQuotaBytes: 5 * 1024 * 1024 * 1024, // 5 GiB
    archiveQuotaBytes: 25 * 1024 * 1024 * 1024, // 25 GiB
    activeRetentionDays: 1095,
    archiveRetentionDays: 2555,
    householdCollaborationAllowed: true,
    maxHouseholdMembers: 12,
  }),
  studio_enterprise: Object.freeze({
    planTier: "studio_enterprise",
    activeQuotaBytes: 20 * 1024 * 1024 * 1024, // 20 GiB
    archiveQuotaBytes: 100 * 1024 * 1024 * 1024, // 100 GiB
    activeRetentionDays: 1825,
    archiveRetentionDays: 3650,
    householdCollaborationAllowed: true,
    maxHouseholdMembers: 50,
  }),
});

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/u;
const HEX_SHA256_PATTERN = /^[a-f0-9]{64}$/u;
const EMAIL_BASIC_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/u;

const PROHIBITED_AUTO_MERGE_KEYS = new Set([
  "autoMergeBySameSurname",
  "autoMergeByLastName",
  "sameLastName",
  "sameSurname",
  "autoMergeBySameDevice",
  "sameDeviceId",
  "sharedDeviceFingerprint",
  "sharedIpAutoMerge",
  "uploaderDeclaredSamePerson",
  "unilateralIdentityMerge",
  "crossTenantDedupLookup",
  "biometricFaceClusterMerge",
]);

const ACTIVE_PRINT_HOLD_STATUSES = new Set<B11PaidOrderStatus>([
  "paid",
  "in_production",
  "shipped",
  "reprint_window",
]);

function asPlainObject(raw: unknown, label: string): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return raw as Record<string, unknown>;
}

export function assertB11ClosedObjectKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (PROHIBITED_AUTO_MERGE_KEYS.has(key)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Implicit identity auto-merge or cross-tenant biometric/dedup clustering ('${key}') is strictly prohibited`,
        { httpStatus: 422, details: { catalogCode: "IMPLICIT_IDENTITY_MERGE_FORBIDDEN", field: key } },
      );
    }
    if (!allowedSet.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

export function b11Sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function b11CanonicalJson(value: unknown): string {
  return canonicalJson(value as JsonValue);
}

export function requireB11Identifier(raw: unknown, label: string): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (!IDENTIFIER_PATTERN.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier (1..128 chars)`);
  }
  return trimmed;
}

export function requireB11IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", "Idempotency-Key header is required (8..128 chars)");
  }
  const trimmed = raw.trim();
  if (!IDEMPOTENCY_KEY_PATTERN.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", "Idempotency-Key must be 8..128 safe identifier chars");
  }
  return trimmed;
}

export function requireB11Sha256(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !HEX_SHA256_PATTERN.test(raw.trim().toLowerCase())) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a 64-character lowercase hex SHA-256 digest`);
  }
  return raw.trim().toLowerCase();
}

export function requireB11SafeText(raw: unknown, label: string, maxLength: number): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLength || /[\u0000-\u001f\u007f]/u.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be 1..${maxLength} printable characters`);
  }
  return trimmed;
}

export function normalizeAndHashB11Email(rawEmail: unknown, tenantEmailPepper: string): {
  readonly maskedEmailHint: string;
  readonly emailPepperMacHex: string;
} {
  if (typeof rawEmail !== "string") {
    throw new DomainError("VALIDATION_FAILED", "email must be a string");
  }
  const normalized = rawEmail.trim().toLowerCase();
  if (normalized.length > 254 || !EMAIL_BASIC_PATTERN.test(normalized)) {
    throw new DomainError("VALIDATION_FAILED", "email format is invalid");
  }
  const [localPart, domainPart] = normalized.split("@");
  const maskedLocal =
    localPart!.length <= 2
      ? `${localPart![0] ?? "*"}*`
      : `${localPart![0]}***${localPart![localPart!.length - 1]}`;
  const maskedEmailHint = `${maskedLocal}@${domainPart}`;
  const emailPepperMacHex = createHmac("sha256", tenantEmailPepper)
    .update(`ltm.b11.invite-email.v1:${normalized}`, "utf8")
    .digest("hex");
  return Object.freeze({ maskedEmailHint, emailPepperMacHex });
}

export function parseB11PolicyVersion(raw: unknown): B11PolicyVersion {
  const value = raw === undefined ? "ltm.b11-family-library-policy.v2" : raw;
  if (
    typeof value !== "string" ||
    !(B11_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(value)
  ) {
    throw new DomainError(
      "CONFIGURATION_INVALID",
      `Unknown or unsupported B11 policyVersion '${String(value)}'; failing closed`,
      { httpStatus: 503, details: { catalogCode: "POLICY_VERSION_UNKNOWN" } },
    );
  }
  return value as B11PolicyVersion;
}

export function parseB11StoragePlanTier(raw: unknown): B11StoragePlanTier {
  if (typeof raw !== "string" || !(B11_STORAGE_PLAN_TIERS as readonly string[]).includes(raw)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `planTier must be one of ${B11_STORAGE_PLAN_TIERS.join(", ")}`,
    );
  }
  return raw as B11StoragePlanTier;
}

export function parseB11HouseholdRole(raw: unknown): B11HouseholdRole {
  if (typeof raw !== "string" || !(B11_HOUSEHOLD_ROLES as readonly string[]).includes(raw)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `role must be one of ${B11_HOUSEHOLD_ROLES.join(", ")}`,
    );
  }
  return raw as B11HouseholdRole;
}

function constantTimeHexEqual(leftHex: string, rightHex: string): boolean {
  if (!HEX_SHA256_PATTERN.test(leftHex) || !HEX_SHA256_PATTERN.test(rightHex)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(leftHex, "hex"), Buffer.from(rightHex, "hex"));
}

// ============================================================================
// 1. B11-R02 & Negative Case 1: Explicit Identity Linking & Email-Bound Invites
// ============================================================================

export interface B11PersonAliasInput {
  readonly aliasId: string;
  readonly libraryScopeId: string;
  readonly participantId: string;
  readonly displayAlias: string;
  readonly explicitSubjectOrGuardianConfirmed: boolean;
  readonly mergeBasis?: unknown;
}

export interface B11ValidatedPersonAlias {
  readonly aliasId: string;
  readonly libraryScopeId: string;
  readonly participantId: string;
  readonly displayAlias: string;
  readonly identityBindingMode: "explicit_participant_bound";
}

export function validateB11ExplicitPersonAlias(rawInput: unknown): B11ValidatedPersonAlias {
  const obj = asPlainObject(rawInput, "personAliasInput");
  assertB11ClosedObjectKeys(
    obj,
    [
      "aliasId",
      "libraryScopeId",
      "participantId",
      "displayAlias",
      "explicitSubjectOrGuardianConfirmed",
      "mergeBasis",
    ],
    "personAliasInput",
  );
  if (obj.mergeBasis !== undefined && obj.mergeBasis !== "explicit_participant_consent") {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Person identities must never be auto-merged by surname, shared device, or uploader claim; explicit_participant_consent is required",
      { httpStatus: 422, details: { catalogCode: "IMPLICIT_IDENTITY_MERGE_FORBIDDEN" } },
    );
  }
  if (obj.explicitSubjectOrGuardianConfirmed !== true) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "Binding a person alias in a family library requires explicit participant or verified guardian confirmation",
    );
  }
  return Object.freeze({
    aliasId: requireB11Identifier(obj.aliasId, "aliasId"),
    libraryScopeId: requireB11Identifier(obj.libraryScopeId, "libraryScopeId"),
    participantId: requireB11Identifier(obj.participantId, "participantId"),
    displayAlias: requireB11SafeText(obj.displayAlias, "displayAlias", 80),
    identityBindingMode: "explicit_participant_bound",
  });
}

export interface B11MintedInvitation {
  readonly rawInviteToken: string;
  readonly tokenLookupId: string;
  readonly tokenMacHex: string;
  readonly inviteeEmailMacHex: string;
  readonly maskedEmailHint: string;
}

export function mintB11HouseholdInvitationToken(input: {
  readonly tenantId: string;
  readonly householdId: string;
  readonly invitationId: string;
  readonly inviteeEmail: string;
  readonly role: B11HouseholdRole;
  readonly expiresAtIso: string;
  readonly tenantInviteSecretHex: string;
}): B11MintedInvitation {
  const tenantId = requireB11Identifier(input.tenantId, "tenantId");
  const householdId = requireB11Identifier(input.householdId, "householdId");
  const invitationId = requireB11Identifier(input.invitationId, "invitationId");
  const { maskedEmailHint, emailPepperMacHex } = normalizeAndHashB11Email(
    input.inviteeEmail,
    input.tenantInviteSecretHex,
  );
  const secretBytes = randomBytes(32).toString("base64url");
  const rawInviteToken = `b11inv.${invitationId}.${secretBytes}`;
  const tokenLookupId = b11Sha256(`ltm.b11.inv-lookup.v1:${tenantId}:${invitationId}:${secretBytes}`);
  const tokenMacHex = createHmac("sha256", input.tenantInviteSecretHex)
    .update(
      `ltm.b11.inv-mac.v1|${tenantId}|${householdId}|${invitationId}|${emailPepperMacHex}|${input.role}|${input.expiresAtIso}|${secretBytes}`,
      "utf8",
    )
    .digest("hex");

  return Object.freeze({
    rawInviteToken,
    tokenLookupId,
    tokenMacHex,
    inviteeEmailMacHex: emailPepperMacHex,
    maskedEmailHint,
  });
}

export function verifyB11HouseholdInvitationAcceptance(input: {
  readonly rawInviteToken: unknown;
  readonly expectedTenantId: string;
  readonly expectedHouseholdId: string;
  readonly expectedInvitationId: string;
  readonly expectedRole: B11HouseholdRole;
  readonly expectedExpiresAtIso: string;
  readonly expectedTokenMacHex: string;
  readonly expectedInviteeEmailMacHex: string;
  readonly invitationStatus: "pending" | "accepted" | "revoked" | "expired";
  readonly acceptingActorVerifiedEmail: string;
  readonly tenantInviteSecretHex: string;
  readonly nowIso: string;
}): { readonly verified: true } {
  if (typeof input.rawInviteToken !== "string") {
    throw new DomainError("VALIDATION_FAILED", "inviteToken must be a string");
  }
  const parts = input.rawInviteToken.trim().split(".");
  if (parts.length !== 3 || parts[0] !== "b11inv" || parts[1] !== input.expectedInvitationId) {
    throw new DomainError("AUTH_FORBIDDEN", "Invalid household invitation token", {
      details: { catalogCode: "INVITATION_TOKEN_INVALID" },
    });
  }
  const secretPart = parts[2]!;
  if (input.invitationStatus === "revoked") {
    throw new DomainError(
      "EVIDENCE_EXPIRED",
      "This household invitation was revoked (e.g. misaddressed email recall)",
      { httpStatus: 410, details: { catalogCode: "INVITATION_REVOKED" } },
    );
  }
  if (input.invitationStatus !== "pending") {
    throw new DomainError("VERSION_CONFLICT", `Invitation is already '${input.invitationStatus}'`);
  }
  const nowMs = Date.parse(input.nowIso);
  const expMs = Date.parse(input.expectedExpiresAtIso);
  if (!Number.isFinite(nowMs) || !Number.isFinite(expMs) || expMs <= nowMs) {
    throw new DomainError("EVIDENCE_EXPIRED", "Household invitation has expired", {
      httpStatus: 410,
      details: { catalogCode: "INVITATION_EXPIRED" },
    });
  }

  // Negative Case 1 ("邀请发错邮箱"): verify accepting account's verified email matches inviteeEmailMacHex BEFORE/WITH token MAC!
  const acceptingEmail = normalizeAndHashB11Email(
    input.acceptingActorVerifiedEmail,
    input.tenantInviteSecretHex,
  );
  const computedTokenMac = createHmac("sha256", input.tenantInviteSecretHex)
    .update(
      `ltm.b11.inv-mac.v1|${input.expectedTenantId}|${input.expectedHouseholdId}|${input.expectedInvitationId}|${input.expectedInviteeEmailMacHex}|${input.expectedRole}|${input.expectedExpiresAtIso}|${secretPart}`,
      "utf8",
    )
    .digest("hex");

  if (!constantTimeHexEqual(computedTokenMac, input.expectedTokenMacHex)) {
    throw new DomainError("AUTH_FORBIDDEN", "Invalid household invitation token signature", {
      details: { catalogCode: "INVITATION_TOKEN_INVALID" },
    });
  }
  if (!constantTimeHexEqual(acceptingEmail.emailPepperMacHex, input.expectedInviteeEmailMacHex)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Household invitation email does not match the authenticated account's verified email",
      { details: { catalogCode: "INVITATION_EMAIL_MISMATCH" } },
    );
  }
  return Object.freeze({ verified: true });
}

// ============================================================================
// 2. Constraint 1: Adult Cannot Consent to Marketing or Public Share for Another Adult
// ============================================================================

export interface B11ParticipantConsentSummary {
  readonly participantId: string;
  readonly ownerActorId: string;
  readonly minorStatus: "adult" | "minor";
  readonly activeSelfPurposes: readonly string[];
  readonly activeGuardianPurposes: readonly string[];
  readonly verifiedGuardianActorId: string | null;
}

export function assertB11NoAdultProxyMarketingOrPublicShare(input: {
  readonly actingActorId: string;
  readonly requestedAction: "marketing_opt_in" | "public_share_publish" | "household_private_share";
  readonly depictedParticipants: readonly B11ParticipantConsentSummary[];
}): void {
  if (input.depictedParticipants.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "depictedParticipants must be non-empty");
  }
  if (input.requestedAction === "household_private_share") {
    return;
  }
  const requiredPurpose =
    input.requestedAction === "marketing_opt_in" ? "marketing" : "public_sharing";

  for (const part of input.depictedParticipants) {
    if (part.minorStatus === "minor") {
      if (input.requestedAction === "marketing_opt_in" || input.requestedAction === "public_share_publish") {
        throw new DomainError(
          "GUARDIAN_VERIFICATION_REQUIRED",
          `Minor participant '${part.participantId}' cannot be enrolled in marketing or public discovery sharing`,
          { httpStatus: 403, details: { catalogCode: "MINOR_MARKETING_OR_PUBLIC_FORBIDDEN" } },
        );
      }
      continue;
    }
    // Adult participant: Constraint 1 — another member CANNOT consent on their behalf,
    // and private "sharing" never satisfies "public_sharing"!
    const hasDirectSelfConsent = part.activeSelfPurposes.includes(requiredPurpose);

    if (part.ownerActorId !== input.actingActorId && !part.activeSelfPurposes.includes(requiredPurpose)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Household member '${input.actingActorId}' cannot consent to '${input.requestedAction}' on behalf of another adult participant '${part.participantId}'`,
        {
          httpStatus: 403,
          details: {
            catalogCode: "ADULT_PROXY_CONSENT_FORBIDDEN",
            participantId: part.participantId,
            requiredPurpose,
          },
        },
      );
    }
    if (!hasDirectSelfConsent) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        `Adult participant '${part.participantId}' has not granted direct self-consent for '${requiredPurpose}'`,
      );
    }
  }
}

// ============================================================================
// 3. Constraint 2: Tenant-Peppered Scope-Bound Dedup (Zero Cross-Tenant Inference)
// ============================================================================

export function computeB11TenantScopedDedupKey(input: {
  readonly tenantDedupSecretHex: string;
  readonly tenantId: string;
  readonly libraryScopeId: string;
  readonly layer: B11AssetLayer;
  readonly contentSha256: string;
}): string {
  const tenantId = requireB11Identifier(input.tenantId, "tenantId");
  const libraryScopeId = requireB11Identifier(input.libraryScopeId, "libraryScopeId");
  const contentSha256 = requireB11Sha256(input.contentSha256, "contentSha256");
  if (typeof input.tenantDedupSecretHex !== "string" || input.tenantDedupSecretHex.length < 32) {
    throw new DomainError("CONFIGURATION_INVALID", "tenantDedupSecretHex must be >= 32 chars");
  }
  return createHmac("sha256", input.tenantDedupSecretHex)
    .update(`ltm.b11.scoped-dedup.v1|${tenantId}|${libraryScopeId}|${input.layer}|${contentSha256}`, "utf8")
    .digest("hex");
}

// ============================================================================
// 4. B11-R04 & Negative Case 3: Quota, Archive/Restore & Paid Print Order Hold
// ============================================================================

export interface B11LibraryAssetQuotaEntry {
  readonly assetId: string;
  readonly dedupKey: string;
  readonly byteLength: number;
  readonly lifecycleState: B11AssetLifecycleState;
  readonly boundOrders: readonly {
    readonly orderId: string;
    readonly orderKind: "print" | "digital";
    readonly status: B11PaidOrderStatus;
  }[];
}

export interface B11QuotaSummary {
  readonly verifiedPlanTier: B11StoragePlanTier;
  readonly planExpiredDowngradedToFree: boolean;
  readonly activeQuotaBytes: number;
  readonly archiveQuotaBytes: number;
  readonly activePhysicalUsedBytes: number;
  readonly archivedPhysicalUsedBytes: number;
  readonly logicalTotalBytes: number;
  readonly deduplicatedSavedBytes: number;
  readonly overActiveQuotaFreeze: boolean;
  readonly paidPrintHoldAssetIds: readonly string[];
  readonly silentDeletionAllowed: false;
}

export function computeB11LibraryQuotaSummary(input: {
  readonly configuredPlanTier: B11StoragePlanTier;
  readonly planExpiresAtIso: string | null;
  readonly nowIso: string;
  readonly assets: readonly B11LibraryAssetQuotaEntry[];
}): B11QuotaSummary {
  const nowMs = Date.parse(input.nowIso);
  if (!Number.isFinite(nowMs)) {
    throw new DomainError("VALIDATION_FAILED", "nowIso must be a valid ISO-8601 timestamp");
  }
  let planExpiredDowngradedToFree = false;
  let effectiveTier = input.configuredPlanTier;
  if (input.planExpiresAtIso !== null) {
    const expMs = Date.parse(input.planExpiresAtIso);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      effectiveTier = "free";
      planExpiredDowngradedToFree = input.configuredPlanTier !== "free";
    }
  }
  const spec = B11_STORAGE_PLAN_TABLE[effectiveTier];

  const seenActiveDedup = new Set<string>();
  const seenArchiveDedup = new Set<string>();
  let activePhysicalUsedBytes = 0;
  let archivedPhysicalUsedBytes = 0;
  let logicalTotalBytes = 0;
  const paidPrintHoldAssetIds: string[] = [];

  for (const item of input.assets) {
    if (item.lifecycleState === "deleted" || item.lifecycleState === "pending_erasure") {
      continue;
    }
    logicalTotalBytes += item.byteLength;
    const hasPaidPrintHold = item.boundOrders.some(
      (o) => o.orderKind === "print" && ACTIVE_PRINT_HOLD_STATUSES.has(o.status),
    );
    if (hasPaidPrintHold) {
      paidPrintHoldAssetIds.push(item.assetId);
    }

    if (item.lifecycleState === "active" || item.lifecycleState === "deletion_conflict_frozen") {
      if (!seenActiveDedup.has(item.dedupKey)) {
        seenActiveDedup.add(item.dedupKey);
        activePhysicalUsedBytes += item.byteLength;
      }
    } else if (item.lifecycleState === "archived") {
      if (!seenArchiveDedup.has(item.dedupKey) && !seenActiveDedup.has(item.dedupKey)) {
        seenArchiveDedup.add(item.dedupKey);
        archivedPhysicalUsedBytes += item.byteLength;
      }
    }
  }

  const physicalTotal = activePhysicalUsedBytes + archivedPhysicalUsedBytes;
  const deduplicatedSavedBytes = Math.max(0, logicalTotalBytes - physicalTotal);

  return Object.freeze({
    verifiedPlanTier: effectiveTier,
    planExpiredDowngradedToFree,
    activeQuotaBytes: spec.activeQuotaBytes,
    archiveQuotaBytes: spec.archiveQuotaBytes,
    activePhysicalUsedBytes,
    archivedPhysicalUsedBytes,
    logicalTotalBytes,
    deduplicatedSavedBytes,
    overActiveQuotaFreeze: activePhysicalUsedBytes > spec.activeQuotaBytes,
    paidPrintHoldAssetIds: Object.freeze(paidPrintHoldAssetIds),
    silentDeletionAllowed: false,
  });
}

export function evaluateB11QuotaMutationAdmission(input: {
  readonly quotaSummary: B11QuotaSummary;
  readonly operation: "register_active" | "archive_asset" | "restore_archived" | "quota_expiry_sweep" | "delete_asset";
  readonly incomingPhysicalBytesDelta: number;
  readonly isDeduplicatedHit: boolean;
  readonly targetAssetHasActivePaidPrintOrder: boolean;
}): {
  readonly allowed: boolean;
  readonly deduplicatedZeroExtraBytes: boolean;
  readonly existingContentPreserved: true;
  readonly paidPrintOrderProtected: boolean;
  readonly actionOutcome: string;
} {
  const { quotaSummary } = input;
  const deltaBytes = input.isDeduplicatedHit ? 0 : Math.max(0, input.incomingPhysicalBytesDelta);

  if (input.operation === "register_active" || input.operation === "restore_archived") {
    if (
      deltaBytes > 0 &&
      quotaSummary.activePhysicalUsedBytes + deltaBytes > quotaSummary.activeQuotaBytes
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Storage active quota exceeded (${quotaSummary.activePhysicalUsedBytes + deltaBytes} > ${quotaSummary.activeQuotaBytes} bytes); existing user content is NEVER deleted automatically — archive older works or upgrade storage plan`,
        {
          httpStatus: 429,
          retryable: true,
          details: {
            catalogCode: "QUOTA_EXCEEDED",
            silentDeletionPerformed: false,
            activePhysicalUsedBytes: quotaSummary.activePhysicalUsedBytes,
            activeQuotaBytes: quotaSummary.activeQuotaBytes,
          },
        },
      );
    }
    return Object.freeze({
      allowed: true,
      deduplicatedZeroExtraBytes: input.isDeduplicatedHit,
      existingContentPreserved: true,
      paidPrintOrderProtected: input.targetAssetHasActivePaidPrintOrder,
      actionOutcome: input.isDeduplicatedHit
        ? "admitted_via_scoped_dedup_zero_extra_bytes"
        : "admitted_within_active_quota",
    });
  }

  if (input.operation === "archive_asset") {
    if (input.targetAssetHasActivePaidPrintOrder) {
      throw new DomainError(
        "VERSION_CONFLICT",
        "Asset bound to an active paid print order cannot be cold-archived until print fulfillment completes",
        { details: { catalogCode: "ORDER_STATE_CONFLICT", paidPrintOrderHoldActive: true } },
      );
    }
    if (quotaSummary.archivedPhysicalUsedBytes + deltaBytes > quotaSummary.archiveQuotaBytes) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Archive storage quota exceeded; existing content remains intact",
        { httpStatus: 429, retryable: true, details: { catalogCode: "QUOTA_EXCEEDED" } },
      );
    }
    return Object.freeze({
      allowed: true,
      deduplicatedZeroExtraBytes: false,
      existingContentPreserved: true,
      paidPrintOrderProtected: false,
      actionOutcome: "transitioned_to_cold_archive",
    });
  }

  if (input.operation === "quota_expiry_sweep") {
    // Negative Case 3: Quota expires while paid print order exists -> NEVER delete any content and NEVER archive paid-print-bound assets!
    return Object.freeze({
      allowed: true,
      deduplicatedZeroExtraBytes: false,
      existingContentPreserved: true,
      paidPrintOrderProtected: input.targetAssetHasActivePaidPrintOrder,
      actionOutcome: input.targetAssetHasActivePaidPrintOrder
        ? "retained_active_for_paid_print_fulfillment"
        : "frozen_read_only_no_silent_deletion",
    });
  }

  // delete_asset
  if (input.targetAssetHasActivePaidPrintOrder) {
    throw new DomainError(
      "VERSION_CONFLICT",
      "Asset bound to an active paid print order cannot be deleted before print fulfillment or order cancellation",
      { details: { catalogCode: "ORDER_STATE_CONFLICT", paidPrintOrderHoldActive: true } },
    );
  }
  return Object.freeze({
    allowed: true,
    deduplicatedZeroExtraBytes: false,
    existingContentPreserved: true,
    paidPrintOrderProtected: false,
    actionOutcome: "eligible_for_deletion_check",
  });
}

// ============================================================================
// 5. B11-R01 & B11-R03: Layered Raw/Derived Unified Library & Asset Governance Card
// ============================================================================

export interface B11AssetRecordProjectionInput {
  readonly assetId: string;
  readonly libraryScopeId: string;
  readonly scopeKind: "personal" | "household";
  readonly layer: B11AssetLayer;
  readonly derivedKind: B11DerivedItemKind | null;
  readonly title: string;
  readonly ownerActorId: string;
  readonly uploaderActorId: string;
  readonly participantIds: readonly string[];
  readonly projectId: string | null;
  readonly sourceRawAssetId: string | null;
  readonly versionNumber: number;
  readonly byteLength: number;
  readonly lifecycleState: B11AssetLifecycleState;
  readonly purposes: readonly string[];
  readonly albumIds: readonly string[];
  readonly favoritedByActorIds: readonly string[];
  readonly boundOrders: readonly {
    readonly orderId: string;
    readonly orderKind: "print" | "digital";
    readonly status: B11PaidOrderStatus;
  }[];
  readonly activeShareIds: readonly string[];
  readonly externalRedistributionRestricted?: boolean;
  readonly activeRetentionUntil: string;
  readonly archiveRetentionUntil: string;
  readonly createdAt: string;
}

export interface B11UnifiedLayeredLibraryView {
  readonly schemaVersion: "ltm.b11-layered-library.v1";
  readonly libraryScopeId: string;
  readonly scopeKind: "personal" | "household";
  readonly rawMediaLayer: {
    readonly storageGovernanceStore: "governed_raw_intake_store";
    readonly totalCount: number;
    readonly items: readonly B11AssetRecordProjectionInput[];
  };
  readonly derivedWorksLayer: {
    readonly storageGovernanceStore: "governed_derived_artifact_store";
    readonly illustrativeDisclosure: "AI 生成示意作品，非真实未来预测";
    readonly totalCount: number;
    readonly items: readonly B11AssetRecordProjectionInput[];
  };
  readonly projects: readonly {
    readonly projectId: string;
    readonly versionCount: number;
    readonly latestVersion: number;
    readonly assetIds: readonly string[];
  }[];
  readonly personAliases: readonly B11ValidatedPersonAlias[];
  readonly albums: readonly {
    readonly albumId: string;
    readonly title: string;
    readonly assetIds: readonly string[];
  }[];
  readonly favoritesForActor: readonly string[];
  readonly orders: readonly {
    readonly orderId: string;
    readonly assetId: string;
    readonly orderKind: "print" | "digital";
    readonly status: B11PaidOrderStatus;
  }[];
  readonly quota: B11QuotaSummary;
}

export function buildB11LayeredLibraryView(input: {
  readonly libraryScopeId: string;
  readonly scopeKind: "personal" | "household";
  readonly viewerActorId: string;
  readonly assets: readonly B11AssetRecordProjectionInput[];
  readonly personAliases: readonly B11ValidatedPersonAlias[];
  readonly albums: readonly { readonly albumId: string; readonly title: string; readonly assetIds: readonly string[] }[];
  readonly quota: B11QuotaSummary;
}): B11UnifiedLayeredLibraryView {
  const rawItems: B11AssetRecordProjectionInput[] = [];
  const derivedItems: B11AssetRecordProjectionInput[] = [];
  const projectMap = new Map<string, { versionCount: number; latestVersion: number; assetIds: string[] }>();
  const favoritesForActor: string[] = [];
  const orders: { orderId: string; assetId: string; orderKind: "print" | "digital"; status: B11PaidOrderStatus }[] = [];

  for (const asset of input.assets) {
    if (asset.lifecycleState === "deleted") continue;
    if (asset.layer === "raw_media") {
      if (asset.derivedKind !== null) {
        throw new DomainError("VALIDATION_FAILED", "raw_media layer item cannot carry a derivedKind");
      }
      rawItems.push(asset);
    } else {
      derivedItems.push(asset);
    }

    if (asset.projectId !== null) {
      const prev = projectMap.get(asset.projectId) ?? { versionCount: 0, latestVersion: 0, assetIds: [] };
      prev.versionCount += 1;
      prev.latestVersion = Math.max(prev.latestVersion, asset.versionNumber);
      prev.assetIds.push(asset.assetId);
      projectMap.set(asset.projectId, prev);
    }

    if (asset.favoritedByActorIds.includes(input.viewerActorId)) {
      favoritesForActor.push(asset.assetId);
    }
    for (const ord of asset.boundOrders) {
      orders.push({
        orderId: ord.orderId,
        assetId: asset.assetId,
        orderKind: ord.orderKind,
        status: ord.status,
      });
    }
  }

  return Object.freeze({
    schemaVersion: "ltm.b11-layered-library.v1",
    libraryScopeId: input.libraryScopeId,
    scopeKind: input.scopeKind,
    rawMediaLayer: Object.freeze({
      storageGovernanceStore: "governed_raw_intake_store",
      totalCount: rawItems.length,
      items: Object.freeze(rawItems),
    }),
    derivedWorksLayer: Object.freeze({
      storageGovernanceStore: "governed_derived_artifact_store",
      illustrativeDisclosure: "AI 生成示意作品，非真实未来预测",
      totalCount: derivedItems.length,
      items: Object.freeze(derivedItems),
    }),
    projects: Object.freeze(
      [...projectMap.entries()].map(([projectId, info]) =>
        Object.freeze({
          projectId,
          versionCount: info.versionCount,
          latestVersion: info.latestVersion,
          assetIds: Object.freeze(info.assetIds),
        }),
      ),
    ),
    personAliases: Object.freeze([...input.personAliases]),
    albums: Object.freeze([...input.albums]),
    favoritesForActor: Object.freeze(favoritesForActor),
    orders: Object.freeze(orders),
    quota: input.quota,
  });
}

export interface B11AssetGovernanceCard {
  readonly schemaVersion: "ltm.b11-asset-governance-card.v1";
  readonly assetId: string;
  readonly layer: B11AssetLayer;
  readonly lifecycleState: B11AssetLifecycleState;
  readonly purposes: readonly string[];
  readonly externalRedistributionRestricted: boolean;
  readonly sharedTargets: {
    readonly scopeKind: "personal" | "household";
    readonly householdMemberActorIds: readonly string[];
    readonly albumIds: readonly string[];
    readonly activeExternalShareIds: readonly string[];
  };
  readonly retention: {
    readonly activeRetentionUntil: string;
    readonly archiveRetentionUntil: string;
    readonly paidPrintOrderHoldActive: boolean;
    readonly activePaidPrintOrderIds: readonly string[];
  };
  readonly consentStatuses: readonly {
    readonly participantId: string;
    readonly purpose: string;
    readonly status: "active" | "withdrawn" | "missing";
  }[];
  readonly downloadEntrypoint: {
    readonly available: boolean;
    readonly signedDownloadPath: string | null;
    readonly blockedReason: string | null;
  };
  readonly deletionEntrypoint: {
    readonly available: boolean;
    readonly deletionMode:
      | "immediate_personal_delete"
      | "shared_conflict_review_required"
      | "blocked_by_paid_print_order";
    readonly actionPath: string;
  };
}

export function buildB11AssetGovernanceCard(input: {
  readonly asset: B11AssetRecordProjectionInput;
  readonly householdMemberActorIds: readonly string[];
  readonly consentStatuses: readonly {
    readonly participantId: string;
    readonly purpose: string;
    readonly status: "active" | "withdrawn" | "missing";
  }[];
  readonly signedDownloadPath: string | null;
  readonly viewingActorId?: string;
  readonly coParticipantOwnerActorIds?: readonly string[];
  readonly upstreamRevokedOrDeletedReason?: string | null;
  readonly revokedAccessForViewer?: boolean;
}): B11AssetGovernanceCard {
  const activePaidPrintOrders = input.asset.boundOrders.filter(
    (o) => o.orderKind === "print" && ACTIVE_PRINT_HOLD_STATUSES.has(o.status),
  );
  const paidPrintOrderHoldActive = activePaidPrintOrders.length > 0;
  const requiredCardPurposes: readonly string[] =
    input.asset.derivedKind === "future_self_time_capsule"
      ? ["future_self_narrative", "family_library"]
      : ["age_transformation"];
  const missingParticipantTransformConsent = input.asset.participantIds.some((pid) =>
    requiredCardPurposes.some(
      (reqP) =>
        !input.consentStatuses.some(
          (c) => c.participantId === pid && c.purpose === reqP && c.status === "active",
        ),
    ),
  );
  const anyRequiredConsentWithdrawn =
    missingParticipantTransformConsent ||
    input.consentStatuses.some(
      (c) => requiredCardPurposes.includes(c.purpose) && c.status !== "active",
    );

  let downloadAvailable = true;
  let blockedReason: string | null = null;
  if (input.revokedAccessForViewer === true) {
    downloadAvailable = false;
    blockedReason = "PRIOR_GUARDIAN_ACCESS_REVOKED";
  } else if (
    input.upstreamRevokedOrDeletedReason !== undefined &&
    input.upstreamRevokedOrDeletedReason !== null
  ) {
    downloadAvailable = false;
    blockedReason = input.upstreamRevokedOrDeletedReason;
  } else if (input.asset.lifecycleState === "archived") {
    downloadAvailable = false;
    blockedReason = "ASSET_ARCHIVED_RESTORE_REQUIRED";
  } else if (input.asset.lifecycleState === "deleted" || input.asset.lifecycleState === "pending_erasure") {
    downloadAvailable = false;
    blockedReason = "ASSET_DELETED";
  } else if (anyRequiredConsentWithdrawn) {
    downloadAvailable = false;
    blockedReason = "PARTICIPANT_CONSENT_WITHDRAWN";
  }

  let deletionMode:
    | "immediate_personal_delete"
    | "shared_conflict_review_required"
    | "blocked_by_paid_print_order";
  if (paidPrintOrderHoldActive) {
    deletionMode = "blocked_by_paid_print_order";
  } else {
    const conflictSim = evaluateB11SharedDeletionConflict({
      requestingActorId: input.viewingActorId ?? input.asset.ownerActorId,
      asset: input.asset,
      activeHouseholdMemberActorIds: input.householdMemberActorIds,
      coParticipantOwnerActorIds: input.coParticipantOwnerActorIds ?? [],
    });
    deletionMode = conflictSim.conflictDetected
      ? "shared_conflict_review_required"
      : "immediate_personal_delete";
  }

  return Object.freeze({
    schemaVersion: "ltm.b11-asset-governance-card.v1",
    assetId: input.asset.assetId,
    layer: input.asset.layer,
    lifecycleState: input.asset.lifecycleState,
    purposes: Object.freeze([...input.asset.purposes]),
    externalRedistributionRestricted: input.asset.externalRedistributionRestricted === true,
    sharedTargets: Object.freeze({
      scopeKind: input.asset.scopeKind,
      householdMemberActorIds: Object.freeze([...input.householdMemberActorIds]),
      albumIds: Object.freeze([...input.asset.albumIds]),
      activeExternalShareIds: Object.freeze([...input.asset.activeShareIds]),
    }),
    retention: Object.freeze({
      activeRetentionUntil: input.asset.activeRetentionUntil,
      archiveRetentionUntil: input.asset.archiveRetentionUntil,
      paidPrintOrderHoldActive,
      activePaidPrintOrderIds: Object.freeze(activePaidPrintOrders.map((o) => o.orderId)),
    }),
    consentStatuses: Object.freeze([...input.consentStatuses]),
    downloadEntrypoint: Object.freeze({
      available: downloadAvailable,
      signedDownloadPath: downloadAvailable ? input.signedDownloadPath : null,
      blockedReason,
    }),
    deletionEntrypoint: Object.freeze({
      available:
        !paidPrintOrderHoldActive &&
        input.asset.lifecycleState !== "deleted" &&
        input.asset.lifecycleState !== "pending_erasure" &&
        input.asset.lifecycleState !== "deletion_conflict_frozen" &&
        input.revokedAccessForViewer !== true,
      deletionMode,
      actionPath: `/v1/library/b11/assets/${encodeURIComponent(input.asset.assetId)}/delete-requests`,
    }),
  });
}

// ============================================================================
// 6. Constraint 3: Shared Space Deletion Conflict Freeze, Audit & Appeal
// ============================================================================

export interface B11DeletionConflictEvaluation {
  readonly conflictDetected: boolean;
  readonly nextLifecycleState: "pending_erasure" | "deletion_conflict_frozen";
  readonly suspendExternalSharesImmediately: true;
  readonly auditRequired: true;
  readonly appealAllowed: boolean;
  readonly conflictingStakeholderActorIds: readonly string[];
  readonly explanation: string;
}

export function evaluateB11SharedDeletionConflict(input: {
  readonly requestingActorId: string;
  readonly asset: B11AssetRecordProjectionInput;
  readonly activeHouseholdMemberActorIds: readonly string[];
  readonly coParticipantOwnerActorIds: readonly string[];
}): B11DeletionConflictEvaluation {
  const activePrintHold = input.asset.boundOrders.some(
    (o) => o.orderKind === "print" && ACTIVE_PRINT_HOLD_STATUSES.has(o.status),
  );
  if (activePrintHold) {
    throw new DomainError(
      "VERSION_CONFLICT",
      "Cannot delete asset while an active paid print order is in fulfillment",
      { details: { catalogCode: "ORDER_STATE_CONFLICT" } },
    );
  }

  if (input.asset.scopeKind === "personal") {
    return Object.freeze({
      conflictDetected: false,
      nextLifecycleState: "pending_erasure",
      suspendExternalSharesImmediately: true,
      auditRequired: true,
      appealAllowed: false,
      conflictingStakeholderActorIds: Object.freeze([]),
      explanation: "Personal single-owner asset scheduled directly for erasure with external shares revoked.",
    });
  }

  const stakeholders = new Set<string>();
  if (input.asset.ownerActorId !== input.requestingActorId) {
    stakeholders.add(input.asset.ownerActorId);
  }
  if (input.asset.uploaderActorId !== input.requestingActorId) {
    stakeholders.add(input.asset.uploaderActorId);
  }
  for (const favActor of input.asset.favoritedByActorIds) {
    if (favActor !== input.requestingActorId && input.activeHouseholdMemberActorIds.includes(favActor)) {
      stakeholders.add(favActor);
    }
  }
  for (const coOwner of input.coParticipantOwnerActorIds) {
    if (coOwner !== input.requestingActorId && input.activeHouseholdMemberActorIds.includes(coOwner)) {
      stakeholders.add(coOwner);
    }
  }
  if (input.asset.albumIds.length > 0) {
    for (const memberId of input.activeHouseholdMemberActorIds) {
      if (memberId !== input.requestingActorId) {
        stakeholders.add(memberId);
      }
    }
  }

  if (stakeholders.size === 0) {
    return Object.freeze({
      conflictDetected: false,
      nextLifecycleState: "pending_erasure",
      suspendExternalSharesImmediately: true,
      auditRequired: true,
      appealAllowed: false,
      conflictingStakeholderActorIds: Object.freeze([]),
      explanation: "No conflicting household co-stakeholders; scheduled for erasure.",
    });
  }

  const list = [...stakeholders].sort();
  return Object.freeze({
    conflictDetected: true,
    nextLifecycleState: "deletion_conflict_frozen",
    suspendExternalSharesImmediately: true,
    auditRequired: true,
    appealAllowed: true,
    conflictingStakeholderActorIds: Object.freeze(list),
    explanation: `Shared household asset deletion requested by '${input.requestingActorId}' conflicts with co-stakeholders [${list.join(", ")}]; external sharing suspended immediately, asset frozen under audit hold with appeal open.`,
  });
}

// ============================================================================
// 7. B11-R05 & Negative Case 2: Member Exit, Admin Deletion Succession & Guardianship Change
// ============================================================================

export interface B11HouseholdMemberEntry {
  readonly actorId: string;
  readonly role: B11HouseholdRole;
  readonly isAdult: boolean;
  readonly joinedAtIso: string;
  readonly status: "active" | "exited" | "closed";
}

export interface B11LifecycleTransitionDecision {
  readonly ruleId:
    | "B11-RULE-MEMBER-EXIT-V1"
    | "B11-RULE-ADMIN-ACCOUNT-CLOSURE-SUCCESSION-V1"
    | "B11-RULE-MEMBER-ACCOUNT-CLOSURE-V1"
    | "B11-RULE-GUARDIANSHIP-TRANSFER-V1";
  readonly eventKind: B11LifecycleEventKind;
  readonly householdStatusAfter: "active" | "admin_succession_pending_freeze" | "closed_empty";
  readonly electedSuccessorAdminActorId: string | null;
  readonly revokedAccessActorIds: readonly string[];
  readonly repatriatedPersonalAssetIds: readonly string[];
  readonly restrictedMultiPersonAssetIds: readonly string[];
  readonly retainedForPaidPrintAssetIds: readonly string[];
  readonly scheduledPersonalErasureAssetIds: readonly string[];
  readonly guardianshipTransferredAssetIds: readonly string[];
  readonly newStewardActorId: string | null;
  readonly explanation: string;
}

export function evaluateB11LifecycleTransitionRules(input: {
  readonly eventKind: B11LifecycleEventKind;
  readonly targetActorId: string;
  readonly designatedSuccessorActorId?: string | null;
  readonly minorParticipantId?: string | null;
  readonly newGuardianActorId?: string | null;
  readonly newGuardianVerified?: boolean;
  readonly members: readonly B11HouseholdMemberEntry[];
  readonly householdAssets: readonly B11AssetRecordProjectionInput[];
  readonly householdStatus?: "active" | "admin_succession_pending_freeze" | "closed_empty";
}): B11LifecycleTransitionDecision {
  const activeMembers = input.members.filter((m) => m.status === "active");
  const targetMember = activeMembers.find((m) => m.actorId === input.targetActorId);

  if (input.eventKind === "guardianship_change") {
    const minorPid = requireB11Identifier(input.minorParticipantId, "minorParticipantId");
    const newGuardian = requireB11Identifier(input.newGuardianActorId, "newGuardianActorId");
    if (input.newGuardianVerified !== true) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "Guardianship transfer requires verified guardian authority evidence for the new guardian",
        { httpStatus: 403 },
      );
    }
    if (newGuardian === input.targetActorId) {
      throw new DomainError("VALIDATION_FAILED", "newGuardianActorId must differ from prior guardian");
    }
    const transferredAssetIds = input.householdAssets
      .filter((a) => a.participantIds.includes(minorPid) && a.lifecycleState !== "deleted")
      .map((a) => a.assetId);
    const priorIsMemberOrSteward =
      targetMember !== undefined ||
      input.householdAssets.some(
        (a) =>
          a.lifecycleState !== "deleted" &&
          a.participantIds.includes(minorPid) &&
          (a.ownerActorId === input.targetActorId || a.uploaderActorId === input.targetActorId),
      ) ||
      input.householdStatus === "admin_succession_pending_freeze";
    if (!priorIsMemberOrSteward) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Prior guardian '${input.targetActorId}' is not an active member or steward of minor '${minorPid}' in this household`,
      );
    }
    if (transferredAssetIds.length === 0 && input.householdStatus !== "admin_succession_pending_freeze") {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `No active household assets depict minor participant '${minorPid}'`,
      );
    }

    return Object.freeze({
      ruleId: "B11-RULE-GUARDIANSHIP-TRANSFER-V1",
      eventKind: "guardianship_change",
      householdStatusAfter: "active",
      electedSuccessorAdminActorId: null,
      revokedAccessActorIds: Object.freeze([input.targetActorId]),
      repatriatedPersonalAssetIds: Object.freeze([]),
      restrictedMultiPersonAssetIds: Object.freeze([]),
      retainedForPaidPrintAssetIds: Object.freeze([]),
      scheduledPersonalErasureAssetIds: Object.freeze([]),
      guardianshipTransferredAssetIds: Object.freeze(transferredAssetIds),
      newStewardActorId: newGuardian,
      explanation: `Verified guardianship for minor '${minorPid}' transferred from '${input.targetActorId}' to '${newGuardian}'; prior guardian management/share/delete access revoked across ${transferredAssetIds.length} asset(s).`,
    });
  }

  if (targetMember === undefined) {
    throw new DomainError("RESOURCE_NOT_FOUND", `Active household member '${input.targetActorId}' was not found`);
  }

  const remainingActiveMembers = activeMembers.filter((m) => m.actorId !== input.targetActorId);

  if (input.eventKind === "member_exit") {
    if (
      targetMember.role === "household_admin" &&
      !remainingActiveMembers.some((m) => m.role === "household_admin" && m.isAdult) &&
      remainingActiveMembers.length > 0 &&
      (input.designatedSuccessorActorId === undefined || input.designatedSuccessorActorId === null)
    ) {
      throw new DomainError(
        "VERSION_CONFLICT",
        "Sole household_admin cannot voluntarily exit a non-empty household without designating an adult successor",
      );
    }

    let electedAdmin: string | null = null;
    if (targetMember.role === "household_admin" && remainingActiveMembers.length > 0) {
      if (input.designatedSuccessorActorId !== undefined && input.designatedSuccessorActorId !== null) {
        const cand = remainingActiveMembers.find(
          (m) => m.actorId === input.designatedSuccessorActorId && m.isAdult,
        );
        if (cand === undefined) {
          throw new DomainError("VALIDATION_FAILED", "Designated successor must be an active adult household member");
        }
        electedAdmin = cand.actorId;
      }
    }

    const repatriated: string[] = [];
    const restrictedShared: string[] = [];
    for (const asset of input.householdAssets) {
      if (asset.lifecycleState === "deleted") continue;
      if (asset.ownerActorId === input.targetActorId && asset.participantIds.length <= 1) {
        repatriated.push(asset.assetId);
      } else if (asset.ownerActorId === input.targetActorId || asset.uploaderActorId === input.targetActorId) {
        restrictedShared.push(asset.assetId);
      }
    }

    return Object.freeze({
      ruleId: "B11-RULE-MEMBER-EXIT-V1",
      eventKind: "member_exit",
      householdStatusAfter: remainingActiveMembers.length === 0 ? "closed_empty" : "active",
      electedSuccessorAdminActorId: electedAdmin,
      revokedAccessActorIds: Object.freeze([input.targetActorId]),
      repatriatedPersonalAssetIds: Object.freeze(repatriated),
      restrictedMultiPersonAssetIds: Object.freeze(restrictedShared),
      retainedForPaidPrintAssetIds: Object.freeze([]),
      scheduledPersonalErasureAssetIds: Object.freeze([]),
      guardianshipTransferredAssetIds: Object.freeze([]),
      newStewardActorId: electedAdmin,
      explanation: `Member '${input.targetActorId}' exited household: household access revoked, ${repatriated.length} single-owner asset(s) repatriated to personal library, and ${restrictedShared.length} multi-person shared asset(s) restricted from external redistribution.`,
    });
  }

  // Negative Case 2 ("家庭管理员账户被删除") & B11-R05 account_closure
  let householdStatusAfter: "active" | "admin_succession_pending_freeze" | "closed_empty" = "active";
  let electedSuccessorAdminActorId: string | null = null;

  if (remainingActiveMembers.length === 0) {
    householdStatusAfter = "closed_empty";
  } else if (targetMember.role === "household_admin") {
    const otherAdmins = remainingActiveMembers
      .filter((m) => m.role === "household_admin" && m.isAdult)
      .sort((a, b) => Date.parse(a.joinedAtIso) - Date.parse(b.joinedAtIso));
    if (
      input.designatedSuccessorActorId !== undefined &&
      input.designatedSuccessorActorId !== null
    ) {
      const designated = remainingActiveMembers.find(
        (m) => m.actorId === input.designatedSuccessorActorId && m.isAdult,
      );
      if (designated !== undefined) {
        electedSuccessorAdminActorId = designated.actorId;
      }
    }
    if (electedSuccessorAdminActorId === null && otherAdmins.length > 0) {
      electedSuccessorAdminActorId = otherAdmins[0]!.actorId;
    }
    if (electedSuccessorAdminActorId === null) {
      const adultEditorsOrGuardians = remainingActiveMembers
        .filter((m) => m.isAdult && (m.role === "editor" || m.role === "guardian"))
        .sort((a, b) => Date.parse(a.joinedAtIso) - Date.parse(b.joinedAtIso));
      if (adultEditorsOrGuardians.length > 0) {
        electedSuccessorAdminActorId = adultEditorsOrGuardians[0]!.actorId;
      } else {
        const anyAdult = remainingActiveMembers
          .filter((m) => m.isAdult)
          .sort((a, b) => Date.parse(a.joinedAtIso) - Date.parse(b.joinedAtIso));
        if (anyAdult.length > 0) {
          electedSuccessorAdminActorId = anyAdult[0]!.actorId;
        } else {
          // Only minor/non-adult members remain -> protective succession freeze, zero data loss!
          householdStatusAfter = "admin_succession_pending_freeze";
        }
      }
    }
  }

  const retainedForPaidPrint: string[] = [];
  const scheduledPersonalErasure: string[] = [];
  const restrictedMultiPerson: string[] = [];

  for (const asset of input.householdAssets) {
    if (asset.lifecycleState === "deleted") continue;
    if (asset.ownerActorId !== input.targetActorId) continue;

    const hasPaidPrint = asset.boundOrders.some(
      (o) => o.orderKind === "print" && ACTIVE_PRINT_HOLD_STATUSES.has(o.status),
    );
    if (hasPaidPrint) {
      retainedForPaidPrint.push(asset.assetId);
    } else if (remainingActiveMembers.length > 0 && asset.participantIds.length > 1) {
      restrictedMultiPerson.push(asset.assetId);
    } else {
      scheduledPersonalErasure.push(asset.assetId);
    }
  }

  const isAdminClosure = targetMember.role === "household_admin";
  return Object.freeze({
    ruleId: isAdminClosure
      ? "B11-RULE-ADMIN-ACCOUNT-CLOSURE-SUCCESSION-V1"
      : "B11-RULE-MEMBER-ACCOUNT-CLOSURE-V1",
    eventKind: "account_closure",
    householdStatusAfter,
    electedSuccessorAdminActorId,
    revokedAccessActorIds: Object.freeze([input.targetActorId]),
    repatriatedPersonalAssetIds: Object.freeze([]),
    restrictedMultiPersonAssetIds: Object.freeze(restrictedMultiPerson),
    retainedForPaidPrintAssetIds: Object.freeze(retainedForPaidPrint),
    scheduledPersonalErasureAssetIds: Object.freeze(scheduledPersonalErasure),
    guardianshipTransferredAssetIds: Object.freeze([]),
    newStewardActorId: electedSuccessorAdminActorId,
    explanation: isAdminClosure
      ? `Household admin '${input.targetActorId}' account closed: household status='${householdStatusAfter}', successor='${electedSuccessorAdminActorId ?? "pending_verified_guardian"}', other members' assets preserved intact, ${retainedForPaidPrint.length} paid-print asset(s) held for fulfillment, ${scheduledPersonalErasure.length} sole-owner asset(s) scheduled for B05 erasure.`
      : `Member '${input.targetActorId}' account closed: access revoked, ${retainedForPaidPrint.length} paid-print asset(s) held for fulfillment, ${scheduledPersonalErasure.length} sole-owner asset(s) scheduled for B05 erasure.`,
  });
}
