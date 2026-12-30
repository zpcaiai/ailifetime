import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { DomainError, canonicalJson } from "@ltm/core";
import type { EntitlementSnapshot } from "@ltm/commerce-platform";

export const B28_POLICY_VERSIONS = ["b28-orders-delivery-v1"] as const;
export type B28PolicyVersion = (typeof B28_POLICY_VERSIONS)[number];

export const B28_ORDER_STATES = [
  "awaiting-consent",
  "paid",
  "processing",
  "partial",
  "fulfilled",
  "cancelled",
  "refunded",
  "disputed",
] as const;
export type B28OrderState = (typeof B28_ORDER_STATES)[number];

export const B28_ITEM_STATES = [
  "pending",
  "processing",
  "partial",
  "fulfilled",
  "remedied_settled",
  "cancelled",
  "refunded",
] as const;
export type B28OrderItemState = (typeof B28_ITEM_STATES)[number];

export const B28_VERIFIED_EVENT_SOURCES = [
  "verified_consent_authority",
  "verified_payment_ledger",
  "verified_generation_workflow",
  "verified_support_governance",
] as const;
export type B28VerifiedEventSource = (typeof B28_VERIFIED_EVENT_SOURCES)[number];

export const B28_REMEDY_KINDS = [
  "deliver_available_partial",
  "redo_failed_nodes",
  "grant_pro_rata_credits",
  "partial_refund",
] as const;
export type B28RemedyKind = (typeof B28_REMEDY_KINDS)[number];

export const B28_POST_REFUND_POLICIES = [
  "revoke_all_and_delete_local_copies",
  "revoke_cloud_and_statutory_fault_retain_downloaded_personal_copy",
] as const;
export type B28PostRefundPolicy = (typeof B28_POST_REFUND_POLICIES)[number];

export const B28_LICENSE_SCOPES = [
  "personal_non_commercial",
  "partner_contract_commercial",
] as const;
export type B28LicenseScope = (typeof B28_LICENSE_SCOPES)[number];

export const B28_ILLUSTRATIVE_AI_DISCLOSURE =
  "AI 合成艺术模拟作品（非真实外貌、健康、寿命、财富或人生结果预测），包含显式 AI 生成标识与 C2PA 内容溯源签名。";

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const STRICT_UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;

const ISO_4217_CURRENCY_EXPONENTS: Readonly<Record<string, 0 | 2 | 3>> = Object.freeze({
  AUD: 2,
  BHD: 3,
  CAD: 2,
  CHF: 2,
  CNY: 2,
  EUR: 2,
  GBP: 2,
  HKD: 2,
  JOD: 3,
  JPY: 0,
  KRW: 0,
  KWD: 3,
  MYR: 2,
  NZD: 2,
  OMR: 3,
  SGD: 2,
  THB: 2,
  TWD: 2,
  USD: 2,
  VND: 0,
});

const FORBIDDEN_CLIENT_OVERRIDE_KEYS = new Set<string>([
  "bypassConsent",
  "skipConsentVerification",
  "clientVerifiedPayment",
  "forceOrderState",
  "forceFulfilledOnFailure",
  "disableAiSyntheticLabels",
  "stripAiWatermark",
  "exposeInternalStoragePath",
  "transferAccountPermissions",
  "unlimitedDownloads",
]);

const PROHIBITED_SENSITIVE_SUBSTRINGS = [
  "rawphoto",
  "originalphoto",
  "sourceimagebytes",
  "imagebase64",
  "faceembedding",
  "biometrictemplate",
  "fullprompt",
  "rawprompt",
  "llmprompt",
  "dialoguetranscript",
  "conversationtranscript",
  "futureselfmessage",
  "cardnumber",
  "cardpan",
  "cardcvv",
  "privatekey",
  "clientsecret",
  "apikey",
] as const;

const INLINE_MEDIA_URI_RE =
  /data:\s*(?:(?:image|video|audio|application\/octet-stream|multipart)\/[a-z0-9.+-]+(?:\s*;\s*[a-z0-9._+-]+(?:=[^;,\s]+)?)*\s*,|[^,\s]{0,120};\s*base64\s*,)/i;
const BINARY_MEDIA_MAGIC_RE =
  /(?:iVBORw0KGgo|\/9j\/4AA|_9j_4AA|R0lGOD(?:dh|lh)|UklGR[A-Za-z0-9+/_-]{4,16}WEB|AAAA[A-Za-z0-9+/_-]{2,8}ftyp)[A-Za-z0-9+/_-]{12,}={0,2}/;
const PADDED_BASE64_RE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{64,}={1,2}(?![A-Za-z0-9+/=])/;
const UNANCHORED_BASE64_RE = /[A-Za-z0-9+/_-]{120,}={0,2}/;
const SECRET_VALUE_RE =
  /\b(?:sk_live_[A-Za-z0-9]{12,}|sk_test_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,}|Bearer\s+[A-Za-z0-9._~+/-]{16,})\b/i;
const PEM_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i;
const CANDIDATE_PAN_RE = /(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])/g;

export const B28_LEGAL_ORDER_TRANSITIONS: Readonly<
  Record<B28OrderState, readonly B28OrderState[]>
> = Object.freeze({
  "awaiting-consent": ["paid", "cancelled"],
  paid: ["processing", "cancelled", "refunded", "disputed"],
  processing: ["partial", "fulfilled", "cancelled", "refunded", "disputed"],
  partial: ["processing", "fulfilled", "refunded", "disputed"],
  fulfilled: ["refunded", "disputed"],
  cancelled: ["refunded"],
  refunded: [],
  disputed: ["refunded", "fulfilled", "partial"],
});

export interface B28DeliveryPromiseSnapshot {
  readonly slaTargetMinutes: number;
  readonly summary: string;
}

export interface B28OrderItemInput {
  readonly itemId: string;
  readonly quoteId: string;
  readonly sku: string;
  readonly skuVersion: number;
  readonly priceVersion: number;
  readonly subtotalMinor: number;
  readonly taxMinor: number;
  readonly totalMinor: number;
  readonly currency: string;
  readonly entitlement: EntitlementSnapshot;
  readonly templateId: string;
  readonly templateVersion: string;
  readonly participantIds: readonly string[];
  readonly deliveryPromise: B28DeliveryPromiseSnapshot;
  readonly quoteSnapshotSha256: string;
  readonly expectedNodeCount?: number;
  readonly companionVideoRequired?: boolean;
  readonly generationJobIds?: readonly string[];
  readonly videoJobIds?: readonly string[];
  readonly exportIds?: readonly string[];
  readonly shareIds?: readonly string[];
}

export interface B28OrderItemSnapshot {
  readonly itemId: string;
  readonly quoteId: string;
  readonly sku: string;
  readonly skuVersion: number;
  readonly priceVersion: number;
  readonly subtotalMinor: number;
  readonly taxMinor: number;
  readonly totalMinor: number;
  readonly currency: string;
  readonly entitlement: EntitlementSnapshot;
  readonly templateId: string;
  readonly templateVersion: string;
  readonly participantIds: readonly string[];
  readonly deliveryPromise: B28DeliveryPromiseSnapshot;
  readonly quoteSnapshotSha256: string;
  readonly expectedNodeCount: number;
  readonly deliveredNodeCount: number;
  readonly failedNodeIds: readonly string[];
  readonly companionVideoRequired: boolean;
  readonly companionVideoDelivered: boolean;
  readonly generationJobIds: readonly string[];
  readonly videoJobIds: readonly string[];
  readonly exportIds: readonly string[];
  readonly shareIds: readonly string[];
  readonly itemState: B28OrderItemState;
  readonly refundedMinor: number;
  readonly creditedUnits: number;
  readonly voluntaryRedoUsedCount: number;
  readonly technicalFaultRedoCount: number;
  readonly itemSnapshotSha256: string;
}

export interface B28OrderRecord {
  readonly orderId: string;
  readonly tenantId: string;
  readonly buyerActorId: string;
  readonly partnerId: string | null;
  readonly contractId: string | null;
  readonly state: B28OrderState;
  readonly currency: string;
  readonly subtotalMinor: number;
  readonly taxMinor: number;
  readonly totalMinor: number;
  readonly refundedTotalMinor: number;
  readonly creditedTotalUnits: number;
  readonly settledCreditUnits: number;
  readonly paymentId: string | null;
  readonly settlementKind: "b26_payment" | "b27_credits" | null;
  readonly settlementVerified: boolean;
  readonly paidAt: string | null;
  readonly consentVerified: boolean;
  readonly consentEvidenceSha256: string | null;
  readonly licenseScope: B28LicenseScope;
  readonly postRefundPolicy: B28PostRefundPolicy;
  readonly jurisdictionRegion: string;
  readonly licenseGrantVersion: number;
  readonly items: readonly B28OrderItemSnapshot[];
  readonly itemSnapshotsSha256: string;
  readonly processedEventIds: readonly string[];
  readonly preDisputeDeliveryState: "paid" | "processing" | "partial" | "fulfilled" | null;
  readonly policyVersion: B28PolicyVersion;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B28StoredDeliveryAssetRecord {
  readonly assetId: string;
  readonly tenantId: string;
  readonly orderId: string;
  readonly itemId: string;
  readonly deliverableKind: "age_node_image" | "timeline_composite" | "companion_video" | "export_bundle";
  readonly artifactSha256: string;
  readonly internalStorageUri: string;
  readonly contentType: "image/jpeg" | "image/png" | "image/webp" | "video/mp4" | "application/zip";
  readonly byteLength: number;
  readonly visibleAiLabelApplied: true;
  readonly c2paManifestDigestSha256: string;
  readonly maximumDownloads: number;
  readonly downloadCount: number;
  readonly expiresAt: string;
  readonly status: "active" | "revoked_refund" | "revoked_consent" | "expired";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B28PublicDeliveryAssetView {
  readonly assetId: string;
  readonly orderId: string;
  readonly itemId: string;
  readonly deliveryHandle: string;
  readonly deliverableKind: B28StoredDeliveryAssetRecord["deliverableKind"];
  readonly artifactSha256: string;
  readonly contentType: B28StoredDeliveryAssetRecord["contentType"];
  readonly byteLength: number;
  readonly visibleAiLabelApplied: true;
  readonly c2paManifestDigestSha256: string;
  readonly maximumDownloads: number;
  readonly downloadCount: number;
  readonly remainingDownloads: number;
  readonly expiresAt: string;
  readonly status: B28StoredDeliveryAssetRecord["status"];
  readonly internalStorageRedacted: true;
}

export interface B28RemedyLedgerEntry {
  readonly remedyId: string;
  readonly orderId: string;
  readonly itemId: string;
  readonly remedyKind: B28RemedyKind;
  readonly failureCause: "platform_technical_fault" | "customer_voluntary_redo";
  readonly deliveredNodesCount: number;
  readonly failedNodeIds: readonly string[];
  readonly companionVideoDelivered: boolean;
  readonly refundAmountMinor: number;
  readonly creditUnitsGranted: number;
  readonly voluntaryRedoConsumed: number;
  readonly reason: string;
  readonly caseTicketId: string | null;
  readonly createdAt: string;
}

export interface B28VerifiedOrderEventInput {
  readonly eventId: string;
  readonly eventSource: B28VerifiedEventSource;
  readonly sourceArtifactSha256: string;
  readonly occurredAtIso: string;
  readonly eventKind:
    | "consent.verified"
    | "payment.settled"
    | "workflow.started"
    | "workflow.item_outcome"
    | "order.cancel"
    | "payment.disputed"
    | "payment.dispute_won"
    | "payment.refunded";
  readonly consentEvidenceSha256?: string;
  readonly paymentId?: string;
  readonly settlementKind?: "b26_payment" | "b27_credits";
  readonly settledAmountMinor?: number;
  readonly settledCreditUnits?: number;
  readonly settledCurrency?: string;
  readonly itemId?: string;
  readonly generationJobId?: string;
  readonly videoJobId?: string;
  readonly exportId?: string;
  readonly shareId?: string;
  readonly deliveredNodeCount?: number;
  readonly failedNodeIds?: readonly string[];
  readonly companionVideoDelivered?: boolean;
  readonly explicitTargetState?: B28OrderState;
  readonly refundAmountMinor?: number;
  readonly refundCause?: "platform_technical_fault" | "customer_requested" | "chargeback_loss";
}

export interface B28OrderTransitionDecision {
  readonly deduplicated: boolean;
  readonly stateChanged: boolean;
  readonly previousState: B28OrderState;
  readonly nextState: B28OrderState;
  readonly nextOrder: B28OrderRecord;
  readonly revokeCloudDeliveryAndShares: boolean;
}

export interface B28SignedDownloadTokenEnvelope {
  readonly downloadToken: string;
  readonly tokenId: string;
  readonly deliveryHandle: string;
  readonly boundActorId: string;
  readonly orderId: string;
  readonly itemId: string;
  readonly assetId: string;
  readonly expectedSha256: string;
  readonly expiresAtIso: string;
  readonly accountPermissionsTransferred: false;
  readonly internalStorageRedacted: true;
}

export interface B28OrderReceiptAndLicenseDossier {
  readonly schemaVersion: "ltm.b28.order-receipt-license.v1";
  readonly receiptNumber: string;
  readonly generatedAtIso: string;
  readonly orderId: string;
  readonly tenantId: string;
  readonly buyerActorId: string;
  readonly partnerId: string | null;
  readonly state: B28OrderState;
  readonly invoiceAndPaymentSummary: {
    readonly paymentId: string | null;
    readonly settlementKind: B28OrderRecord["settlementKind"];
    readonly currency: string;
    readonly subtotalMinor: number;
    readonly taxMinor: number;
    readonly grossTotalMinor: number;
    readonly catalogReferenceTotalMinor: number;
    readonly refundedTotalMinor: number;
    readonly netPaidMinor: number;
    readonly settledCreditUnits: number;
    readonly creditedRemediesUnits: number;
    readonly paidAt: string | null;
    readonly invoiceEligible: boolean;
    readonly invoiceRequestPath: string;
  };
  readonly licenseCertificate: {
    readonly licenseScope: B28LicenseScope;
    readonly licenseGrantVersion: number;
    readonly transferable: false;
    readonly grantsAccountOrStorageAccess: false;
    readonly permittedUsageSummary: string;
    readonly prohibitedRegulatedUses: readonly string[];
    readonly cloudRedownloadAllowed: boolean;
    readonly postRefundPolicy: B28PostRefundPolicy;
    readonly postRefundDownloadedCopyObligation:
      | "not_applicable_active_license"
      | "cease_use_and_delete_downloaded_copies_immediately"
      | "cloud_and_shares_revoked_prior_personal_copy_retained_under_statutory_fault_remedy";
  };
  readonly aiLabelAndProvenanceNotice: {
    readonly illustrativeOnlyNotPredictive: true;
    readonly visibleSyntheticLabelRequired: true;
    readonly c2paCryptographicProvenanceRequired: true;
    readonly disclosureText: string;
    readonly activeAssetDigestsSha256: readonly string[];
  };
  readonly retentionAndPrivacyControls: {
    readonly minItemRetentionDays: number;
    readonly maxItemRetentionDays: number;
    readonly earliestScheduledRetentionExpiryIso: string;
    readonly selfServiceDeletionPath: string;
    readonly privacyCenterPath: string;
    readonly revocationCascadesSharesAndDownloads: true;
  };
  readonly customerSupportEntrypoint: {
    readonly supportOrderPath: string;
    readonly disputeAndRemedyPath: string;
    readonly supportTier: EntitlementSnapshot["supportTier"];
    readonly partialFailureRemediesCount: number;
  };
  readonly itemSnapshotsSha256: string;
  readonly items: readonly {
    readonly itemId: string;
    readonly sku: string;
    readonly itemState: B28OrderItemState;
    readonly totalMinor: number;
    readonly refundedMinor: number;
    readonly expectedNodeCount: number;
    readonly deliveredNodeCount: number;
    readonly failedNodeCount: number;
    readonly companionVideoRequired: boolean;
    readonly companionVideoDelivered: boolean;
  }[];
}

export function b28Sha256(value: unknown): string {
  const raw = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

function b28HmacHex(secretHex: string, message: string): string {
  return createHmac("sha256", Buffer.from(secretHex, "hex")).update(message, "utf8").digest("hex");
}

function passesLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function containsPaymentPan(text: string): boolean {
  const matches = text.match(CANDIDATE_PAN_RE);
  if (!matches) return false;
  return matches.some((m) => passesLuhn(m.replace(/\D/g, "")));
}

function isProhibitedSensitiveKey(key: string): boolean {
  const norm = key.replace(/[^a-zA-Z0-9]/g, "").toLowerCase();
  if (PROHIBITED_SENSITIVE_SUBSTRINGS.some((s) => norm.includes(s))) return true;
  const tokens = key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map((t) => t.toLowerCase());
  return tokens.some((t) => ["pan", "cvv", "cvc", "cvv2", "secret", "password"].includes(t));
}

export function assertB28NoSensitiveContent(value: unknown, label: string, depth = 0): void {
  if (depth > 14) {
    throw new DomainError("VALIDATION_FAILED", `${label} exceeds max object nesting depth`);
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (
      INLINE_MEDIA_URI_RE.test(trimmed) ||
      BINARY_MEDIA_MAGIC_RE.test(trimmed) ||
      PADDED_BASE64_RE.test(trimmed) ||
      UNANCHORED_BASE64_RE.test(trimmed)
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `${label} must not embed inline media data URIs or raw base64 media payloads`,
        { httpStatus: 422, details: { reasonCode: "SENSITIVE_ORDER_MEDIA_PAYLOAD_FORBIDDEN" } },
      );
    }
    if (PEM_KEY_RE.test(trimmed) || SECRET_VALUE_RE.test(trimmed)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `${label} must not embed raw credentials or private keys`,
        { httpStatus: 422, details: { reasonCode: "SENSITIVE_ORDER_CREDENTIAL_FORBIDDEN" } },
      );
    }
    if (containsPaymentPan(trimmed)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `${label} must not embed a raw payment card number (PAN)`,
        { httpStatus: 422, details: { reasonCode: "PCI_PAN_FORBIDDEN_IN_ORDER_METADATA" } },
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertB28NoSensitiveContent(value[i], `${label}[${i}]`, depth + 1);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_CLIENT_OVERRIDE_KEYS.has(k)) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Client-supplied privilege/policy override '${k}' is forbidden in ${label}`,
          { details: { reasonCode: "CLIENT_ORDER_POLICY_OVERRIDE_FORBIDDEN", field: k } },
        );
      }
      if (isProhibitedSensitiveKey(k)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Prohibited sensitive field '${k}' in ${label}`,
          { httpStatus: 422, details: { reasonCode: "SENSITIVE_ORDER_FIELD_FORBIDDEN", field: k } },
        );
      }
      assertB28NoSensitiveContent(v, `${label}.${k}`, depth + 1);
    }
  }
}

export function assertB28ClosedObjectKeys(
  raw: unknown,
  allowedKeys: readonly string[],
  contextLabel: string,
): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${contextLabel} must be a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_CLIENT_OVERRIDE_KEYS.has(key)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Client-supplied privilege/policy override '${key}' is forbidden in ${contextLabel}`,
        { details: { reasonCode: "CLIENT_ORDER_POLICY_OVERRIDE_FORBIDDEN", field: key } },
      );
    }
    if (isProhibitedSensitiveKey(key)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Prohibited sensitive field '${key}' in ${contextLabel}`,
        {
          httpStatus: 422,
          details: { reasonCode: "SENSITIVE_ORDER_FIELD_FORBIDDEN", field: key },
        },
      );
    }
    if (!allowed.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${contextLabel}`, {
        details: { field: key },
      });
    }
  }
  return obj;
}

export function requireB28Identifier(raw: unknown, field: string): string {
  if (typeof raw !== "string" || !IDENTIFIER_RE.test(raw.trim())) {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a valid identifier`);
  }
  return raw.trim();
}

export function optionalB28Identifier(raw: unknown, field: string): string | null {
  if (raw === undefined || raw === null) return null;
  return requireB28Identifier(raw, field);
}

export function requireB28IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string" || raw.trim().length < 8 || raw.trim().length > 128) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key (8..128 chars) is required for B28 order and delivery mutations",
    );
  }
  return raw.trim();
}

export function requireB28Sha256(raw: unknown, field: string): string {
  if (typeof raw !== "string" || !SHA256_RE.test(raw.trim())) {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a 64-character lowercase SHA-256 hex digest`);
  }
  return raw.trim();
}

export function requireB28UtcIso(raw: unknown, field: string): string {
  if (typeof raw !== "string" || !STRICT_UTC_ISO_RE.test(raw.trim())) {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a strict UTC ISO-8601 timestamp`);
  }
  const ms = Date.parse(raw.trim());
  if (!Number.isFinite(ms)) {
    throw new DomainError("VALIDATION_FAILED", `${field} is not a valid calendar date`);
  }
  return new Date(ms).toISOString();
}

export function requireB28StrictBoolean(raw: unknown, field: string): boolean {
  if (typeof raw !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a strict boolean`);
  }
  return raw;
}

export function requireB28SafeText(
  raw: unknown,
  field: string,
  bounds: { readonly minLength?: number; readonly maxLength?: number } = {},
): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a string`);
  }
  const trimmed = raw.trim();
  const min = bounds.minLength ?? 1;
  const max = bounds.maxLength ?? 280;
  if (trimmed.length < min || trimmed.length > max) {
    throw new DomainError("VALIDATION_FAILED", `${field} length must be ${min}..${max} chars`);
  }
  assertB28NoSensitiveContent(trimmed, field);
  return trimmed;
}

export function parseB28PolicyVersion(raw: unknown): B28PolicyVersion {
  if (raw === undefined) return "b28-orders-delivery-v1";
  if (typeof raw !== "string" || !(B28_POLICY_VERSIONS as readonly string[]).includes(raw)) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported B28 policyVersion '${String(raw)}'`);
  }
  return raw as B28PolicyVersion;
}

function validateCurrencyCode(raw: unknown, field = "currency"): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be an ISO-4217 currency code`);
  }
  const upper = raw.trim().toUpperCase();
  if (ISO_4217_CURRENCY_EXPONENTS[upper] === undefined) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported ISO-4217 currency '${upper}'`);
  }
  return upper;
}

function validateEntitlementSnapshot(raw: unknown, field: string): EntitlementSnapshot {
  const obj = assertB28ClosedObjectKeys(
    raw,
    [
      "ageNodes",
      "participants",
      "resolution",
      "redoCount",
      "retentionDays",
      "exportAllowed",
      "printAllowed",
      "supportTier",
    ],
    field,
  );
  if (
    !Number.isSafeInteger(obj.ageNodes) ||
    (obj.ageNodes as number) < 1 ||
    (obj.ageNodes as number) > 101 ||
    !Number.isSafeInteger(obj.participants) ||
    (obj.participants as number) < 1 ||
    (obj.participants as number) > 32 ||
    typeof obj.resolution !== "string" ||
    obj.resolution.trim().length < 2 ||
    !Number.isSafeInteger(obj.redoCount) ||
    (obj.redoCount as number) < 0 ||
    (obj.redoCount as number) > 50 ||
    !Number.isSafeInteger(obj.retentionDays) ||
    (obj.retentionDays as number) < 1 ||
    (obj.retentionDays as number) > 3650 ||
    typeof obj.exportAllowed !== "boolean" ||
    typeof obj.printAllowed !== "boolean" ||
    (obj.supportTier !== "standard" &&
      obj.supportTier !== "priority" &&
      obj.supportTier !== "managed")
  ) {
    throw new DomainError("VALIDATION_FAILED", `${field} has invalid entitlement fields`);
  }
  return Object.freeze({
    ageNodes: obj.ageNodes as number,
    participants: obj.participants as number,
    resolution: obj.resolution.trim(),
    redoCount: obj.redoCount as number,
    retentionDays: obj.retentionDays as number,
    exportAllowed: obj.exportAllowed,
    printAllowed: obj.printAllowed,
    supportTier: obj.supportTier,
  });
}

// ============================================================================
// 1. B28-R01: Immutable Order & Order-Item Snapshot Builder
// ============================================================================

export function validateAndBuildB28OrderSnapshot(input: {
  readonly orderId: string;
  readonly tenantId: string;
  readonly buyerActorId: string;
  readonly partnerId?: string | null;
  readonly contractId?: string | null;
  readonly licenseScope?: B28LicenseScope;
  readonly postRefundPolicy?: B28PostRefundPolicy;
  readonly jurisdictionRegion?: string;
  readonly consentVerified: boolean;
  readonly consentEvidenceSha256?: string | null;
  readonly policyVersion?: B28PolicyVersion;
  readonly nowIso: string;
  readonly items: readonly B28OrderItemInput[];
}): B28OrderRecord {
  const orderId = requireB28Identifier(input.orderId, "orderId");
  const tenantId = requireB28Identifier(input.tenantId, "tenantId");
  const buyerActorId = requireB28Identifier(input.buyerActorId, "buyerActorId");
  const partnerId = optionalB28Identifier(input.partnerId, "partnerId");
  const contractId = optionalB28Identifier(input.contractId, "contractId");
  if (contractId !== null && partnerId === null) {
    throw new DomainError("VALIDATION_FAILED", "contractId requires a bound partnerId");
  }
  const licenseScope: B28LicenseScope =
    input.licenseScope ?? (partnerId !== null ? "partner_contract_commercial" : "personal_non_commercial");
  if (!(B28_LICENSE_SCOPES as readonly string[]).includes(licenseScope)) {
    throw new DomainError("VALIDATION_FAILED", `Invalid licenseScope '${String(licenseScope)}'`);
  }
  if (licenseScope === "partner_contract_commercial" && partnerId === null) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "partner_contract_commercial license requires an authenticated partnerId",
    );
  }
  const postRefundPolicy: B28PostRefundPolicy =
    input.postRefundPolicy ?? "revoke_all_and_delete_local_copies";
  if (!(B28_POST_REFUND_POLICIES as readonly string[]).includes(postRefundPolicy)) {
    throw new DomainError("VALIDATION_FAILED", `Invalid postRefundPolicy '${String(postRefundPolicy)}'`);
  }
  const jurisdictionRegion = requireB28Identifier(
    input.jurisdictionRegion ?? "GLOBAL",
    "jurisdictionRegion",
  );
  const nowIso = requireB28UtcIso(input.nowIso, "nowIso");
  const policyVersion = parseB28PolicyVersion(input.policyVersion);

  const consentVerified = requireB28StrictBoolean(input.consentVerified, "consentVerified");
  const consentEvidenceSha256 =
    input.consentEvidenceSha256 === undefined || input.consentEvidenceSha256 === null
      ? null
      : requireB28Sha256(input.consentEvidenceSha256, "consentEvidenceSha256");
  if (consentVerified && consentEvidenceSha256 === null) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "consentVerified=true requires a server-computed consentEvidenceSha256",
    );
  }

  if (!Array.isArray(input.items) || input.items.length === 0 || input.items.length > 25) {
    throw new DomainError("VALIDATION_FAILED", "Order must contain 1..25 order items");
  }

  const seenItemIds = new Set<string>();
  let orderCurrency: string | null = null;
  let subtotalMinor = 0;
  let taxMinor = 0;
  let totalMinor = 0;
  const builtItems: B28OrderItemSnapshot[] = [];

  for (let idx = 0; idx < input.items.length; idx += 1) {
    const rawItem = input.items[idx]!;
    const itemId = requireB28Identifier(rawItem.itemId, `items[${idx}].itemId`);
    if (seenItemIds.has(itemId)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate order itemId '${itemId}'`);
    }
    seenItemIds.add(itemId);

    const quoteId = requireB28Identifier(rawItem.quoteId, `items[${idx}].quoteId`);
    const sku = requireB28Identifier(rawItem.sku, `items[${idx}].sku`);
    if (
      !Number.isSafeInteger(rawItem.skuVersion) ||
      rawItem.skuVersion < 1 ||
      !Number.isSafeInteger(rawItem.priceVersion) ||
      rawItem.priceVersion < 1
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `items[${idx}] skuVersion and priceVersion must be positive integers`,
      );
    }
    if (
      !Number.isSafeInteger(rawItem.subtotalMinor) ||
      rawItem.subtotalMinor < 0 ||
      !Number.isSafeInteger(rawItem.taxMinor) ||
      rawItem.taxMinor < 0 ||
      !Number.isSafeInteger(rawItem.totalMinor) ||
      rawItem.totalMinor < 0 ||
      rawItem.subtotalMinor + rawItem.taxMinor !== rawItem.totalMinor
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `items[${idx}] subtotalMinor + taxMinor must equal totalMinor`,
      );
    }

    const currency = validateCurrencyCode(rawItem.currency, `items[${idx}].currency`);
    if (orderCurrency === null) {
      orderCurrency = currency;
    } else if (orderCurrency !== currency) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Mixed currencies ('${orderCurrency}' vs '${currency}') in one order are forbidden`,
      );
    }

    const entitlement = validateEntitlementSnapshot(
      rawItem.entitlement,
      `items[${idx}].entitlement`,
    );
    const templateId = requireB28Identifier(rawItem.templateId, `items[${idx}].templateId`);
    const templateVersion = requireB28Identifier(
      rawItem.templateVersion,
      `items[${idx}].templateVersion`,
    );

    if (!Array.isArray(rawItem.participantIds) || rawItem.participantIds.length === 0) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `items[${idx}].participantIds must contain at least 1 identifiable participant`,
      );
    }
    const participantIds: string[] = [
      ...new Set(
        (rawItem.participantIds as readonly unknown[]).map((p: unknown, pIdx: number) =>
          requireB28Identifier(p, `items[${idx}].participantIds[${pIdx}]`),
        ),
      ),
    ];
    if (participantIds.length > entitlement.participants) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `items[${idx}] participant count (${participantIds.length}) exceeds SKU entitlement (${entitlement.participants})`,
        {
          httpStatus: 422,
          details: { reasonCode: "PARTICIPANT_COUNT_EXCEEDS_ENTITLEMENT" },
        },
      );
    }

    const dpObj = assertB28ClosedObjectKeys(
      rawItem.deliveryPromise,
      ["slaTargetMinutes", "summary"],
      `items[${idx}].deliveryPromise`,
    );
    if (
      !Number.isSafeInteger(dpObj.slaTargetMinutes) ||
      (dpObj.slaTargetMinutes as number) < 1 ||
      (dpObj.slaTargetMinutes as number) > 43_200
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `items[${idx}].deliveryPromise.slaTargetMinutes must be 1..43200`,
      );
    }
    const deliveryPromise: B28DeliveryPromiseSnapshot = Object.freeze({
      slaTargetMinutes: dpObj.slaTargetMinutes as number,
      summary: requireB28SafeText(dpObj.summary, `items[${idx}].deliveryPromise.summary`, {
        minLength: 3,
        maxLength: 160,
      }),
    });

    const quoteSnapshotSha256 = requireB28Sha256(
      rawItem.quoteSnapshotSha256,
      `items[${idx}].quoteSnapshotSha256`,
    );
    const expectedNodeCount =
      rawItem.expectedNodeCount === undefined ? entitlement.ageNodes : rawItem.expectedNodeCount;
    if (
      !Number.isSafeInteger(expectedNodeCount) ||
      expectedNodeCount < 1 ||
      expectedNodeCount > entitlement.ageNodes
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `items[${idx}].expectedNodeCount must be 1..${entitlement.ageNodes}`,
      );
    }
    const companionVideoRequired =
      rawItem.companionVideoRequired === undefined
        ? false
        : requireB28StrictBoolean(
            rawItem.companionVideoRequired,
            `items[${idx}].companionVideoRequired`,
          );

    const normalizeIdList = (arr: readonly string[] | undefined, lbl: string): readonly string[] =>
      Object.freeze([
        ...new Set((arr ?? []).map((v, j) => requireB28Identifier(v, `${lbl}[${j}]`))),
      ]);

    const generationJobIds = normalizeIdList(
      rawItem.generationJobIds,
      `items[${idx}].generationJobIds`,
    );
    const videoJobIds = normalizeIdList(rawItem.videoJobIds, `items[${idx}].videoJobIds`);
    const exportIds = normalizeIdList(rawItem.exportIds, `items[${idx}].exportIds`);
    const shareIds = normalizeIdList(rawItem.shareIds, `items[${idx}].shareIds`);

    const snapshotCore = {
      itemId,
      quoteId,
      sku,
      skuVersion: rawItem.skuVersion,
      priceVersion: rawItem.priceVersion,
      subtotalMinor: rawItem.subtotalMinor,
      taxMinor: rawItem.taxMinor,
      totalMinor: rawItem.totalMinor,
      currency,
      entitlement,
      templateId,
      templateVersion,
      participantIds,
      deliveryPromise,
      quoteSnapshotSha256,
      expectedNodeCount,
      companionVideoRequired,
    };

    subtotalMinor += rawItem.subtotalMinor;
    taxMinor += rawItem.taxMinor;
    totalMinor += rawItem.totalMinor;

    builtItems.push(
      Object.freeze({
        ...snapshotCore,
        participantIds: Object.freeze(participantIds),
        deliveredNodeCount: 0,
        failedNodeIds: Object.freeze([]),
        companionVideoDelivered: false,
        generationJobIds,
        videoJobIds,
        exportIds,
        shareIds,
        itemState: "pending",
        refundedMinor: 0,
        creditedUnits: 0,
        voluntaryRedoUsedCount: 0,
        technicalFaultRedoCount: 0,
        itemSnapshotSha256: b28Sha256(snapshotCore),
      }),
    );
  }

  const frozenItems = Object.freeze(builtItems);
  const itemSnapshotsSha256 = b28Sha256(frozenItems.map((i) => i.itemSnapshotSha256));

  // New orders always start in 'awaiting-consent' until BOTH participant consent AND verified payment/credit settlement are established (B28-R03 + Constraint 2).
  return Object.freeze({
    orderId,
    tenantId,
    buyerActorId,
    partnerId,
    contractId,
    state: "awaiting-consent",
    currency: orderCurrency!,
    subtotalMinor,
    taxMinor,
    totalMinor,
    refundedTotalMinor: 0,
    creditedTotalUnits: 0,
    settledCreditUnits: 0,
    paymentId: null,
    settlementKind: null,
    settlementVerified: false,
    paidAt: null,
    consentVerified,
    consentEvidenceSha256: consentVerified ? consentEvidenceSha256 : null,
    licenseScope,
    postRefundPolicy,
    jurisdictionRegion,
    licenseGrantVersion: 1,
    items: frozenItems,
    itemSnapshotsSha256,
    processedEventIds: Object.freeze([]),
    preDisputeDeliveryState: null,
    policyVersion,
    createdAt: nowIso,
    updatedAt: nowIso,
  });
}

// ============================================================================
// 2. B28-R03 + Constraint 2 + Negative Cases 1 & 3:
//    Verified-Event-Only State Machine & Partial-Failure Honesty
// ============================================================================

function assertLegalOrderTransition(from: B28OrderState, to: B28OrderState): void {
  if (from === to) return;
  if (!B28_LEGAL_ORDER_TRANSITIONS[from].includes(to)) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Illegal B28 order state transition '${from}' -> '${to}'`,
      { details: { reasonCode: "ILLEGAL_ORDER_STATE_TRANSITION", fromState: from, toState: to } },
    );
  }
}

function deriveAggregateDeliveryOrderState(
  items: readonly B28OrderItemSnapshot[],
): "processing" | "partial" | "fulfilled" {
  const activeItems = items.filter(
    (it) => it.itemState !== "cancelled" && it.itemState !== "refunded",
  );
  if (activeItems.length === 0) {
    return "processing";
  }
  const allFulfilled = activeItems.every((it) => it.itemState === "fulfilled");
  if (allFulfilled) {
    return "fulfilled";
  }
  const anyPartialOrDeliveredPiece = activeItems.some(
    (it) =>
      it.itemState === "partial" ||
      it.itemState === "fulfilled" ||
      it.itemState === "remedied_settled" ||
      it.failedNodeIds.length > 0 ||
      it.deliveredNodeCount > 0 ||
      it.companionVideoDelivered,
  );
  if (anyPartialOrDeliveredPiece) {
    const anyFailureOrPartial = activeItems.some(
      (it) =>
        it.itemState === "partial" ||
        it.itemState === "remedied_settled" ||
        it.failedNodeIds.length > 0 ||
        (it.companionVideoDelivered && it.deliveredNodeCount < it.expectedNodeCount) ||
        (it.deliveredNodeCount > 0 &&
          (it.deliveredNodeCount < it.expectedNodeCount ||
            (it.companionVideoRequired && !it.companionVideoDelivered))),
    );
    if (anyFailureOrPartial) {
      return "partial";
    }
  }
  return "processing";
}

export function computeB28AuthoritativeOrderCreditCost(
  order: Pick<B28OrderRecord, "items">,
): number {
  return order.items.reduce(
    (sum, it) => sum + Math.max(1, it.expectedNodeCount) + (it.companionVideoRequired ? 2 : 0),
    0,
  );
}

export function evaluateB28VerifiedOrderEventTransition(
  currentOrder: B28OrderRecord,
  rawEvent: B28VerifiedOrderEventInput,
): B28OrderTransitionDecision {
  const eventId = requireB28Identifier(rawEvent.eventId, "eventId");
  if (
    typeof rawEvent.eventSource !== "string" ||
    !(B28_VERIFIED_EVENT_SOURCES as readonly string[]).includes(rawEvent.eventSource)
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B28 Constraint 2 violation: order state transitions require a server-verified payment, consent, workflow, or support governance event",
      {
        httpStatus: 422,
        details: { reasonCode: "UNVERIFIED_ORDER_EVENT_SOURCE" },
      },
    );
  }
  requireB28Sha256(rawEvent.sourceArtifactSha256, "sourceArtifactSha256");
  const nowIso = requireB28UtcIso(rawEvent.occurredAtIso, "occurredAtIso");

  // Negative Case 1: Duplicate completion / payment / workflow event deduplication!
  if (currentOrder.processedEventIds.includes(eventId)) {
    return Object.freeze({
      deduplicated: true,
      stateChanged: false,
      previousState: currentOrder.state,
      nextState: currentOrder.state,
      nextOrder: currentOrder,
      revokeCloudDeliveryAndShares: false,
    });
  }

  const nextProcessedEvents = Object.freeze([...currentOrder.processedEventIds, eventId]);

  if (rawEvent.eventKind === "consent.verified") {
    if (rawEvent.eventSource !== "verified_consent_authority") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "consent.verified requires verified_consent_authority source",
        { httpStatus: 422, details: { reasonCode: "UNVERIFIED_ORDER_EVENT_SOURCE" } },
      );
    }
    if (currentOrder.state === "cancelled" || currentOrder.state === "refunded") {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Cannot attach participant consent to terminal order '${currentOrder.orderId}' in state '${currentOrder.state}'`,
      );
    }
    const evidenceSha = requireB28Sha256(
      rawEvent.consentEvidenceSha256,
      "consentEvidenceSha256",
    );
    const canTransitionToPaid =
      currentOrder.state === "awaiting-consent" && currentOrder.settlementVerified;
    const nextState: B28OrderState = canTransitionToPaid ? "paid" : currentOrder.state;
    if (canTransitionToPaid) {
      assertLegalOrderTransition(currentOrder.state, "paid");
    }
    const nextOrder: B28OrderRecord = Object.freeze({
      ...currentOrder,
      state: nextState,
      consentVerified: true,
      consentEvidenceSha256: evidenceSha,
      ...(canTransitionToPaid && currentOrder.paidAt === null ? { paidAt: nowIso } : {}),
      processedEventIds: nextProcessedEvents,
      updatedAt: nowIso,
    });
    return Object.freeze({
      deduplicated: false,
      stateChanged: nextState !== currentOrder.state,
      previousState: currentOrder.state,
      nextState,
      nextOrder,
      revokeCloudDeliveryAndShares: false,
    });
  }

  if (rawEvent.eventKind === "payment.settled") {
    if (rawEvent.eventSource !== "verified_payment_ledger") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "payment.settled requires verified_payment_ledger source",
        { httpStatus: 422, details: { reasonCode: "UNVERIFIED_ORDER_EVENT_SOURCE" } },
      );
    }
    const paymentId = requireB28Identifier(rawEvent.paymentId, "paymentId");
    const settlementKind = rawEvent.settlementKind ?? "b26_payment";
    if (settlementKind !== "b26_payment" && settlementKind !== "b27_credits") {
      throw new DomainError("VALIDATION_FAILED", "Invalid settlementKind");
    }
    let settledCreditUnits = 0;
    if (settlementKind === "b26_payment") {
      if (
        rawEvent.settledAmountMinor !== currentOrder.totalMinor ||
        validateCurrencyCode(rawEvent.settledCurrency, "settledCurrency") !== currentOrder.currency
      ) {
        throw new DomainError(
          "VERSION_CONFLICT",
          "Verified payment amount or currency does not match immutable order snapshot total",
          { details: { reasonCode: "PAYMENT_AMOUNT_MISMATCH" } },
        );
      }
    } else {
      const requiredCredits = computeB28AuthoritativeOrderCreditCost(currentOrder);
      if (
        !Number.isSafeInteger(rawEvent.settledCreditUnits) ||
        rawEvent.settledCreditUnits !== requiredCredits
      ) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B27 credit settlement requires exact server-authoritative credit cost (${requiredCredits} units); client override is forbidden`,
          {
            httpStatus: 422,
            details: {
              reasonCode: "CLIENT_CREDIT_PRICE_OVERRIDE_FORBIDDEN",
              requiredCreditUnits: requiredCredits,
            },
          },
        );
      }
      settledCreditUnits = requiredCredits;
    }
    if (currentOrder.paymentId !== null && currentOrder.paymentId !== paymentId) {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Order '${currentOrder.orderId}' is already bound to payment '${currentOrder.paymentId}'`,
      );
    }
    if (
      currentOrder.settlementVerified &&
      currentOrder.paymentId === paymentId &&
      currentOrder.state !== "awaiting-consent"
    ) {
      return Object.freeze({
        deduplicated: true,
        stateChanged: false,
        previousState: currentOrder.state,
        nextState: currentOrder.state,
        nextOrder: currentOrder,
        revokeCloudDeliveryAndShares: false,
      });
    }
    if (!currentOrder.consentVerified) {
      // Record settlementVerified while staying in awaiting-consent until participant consent completes!
      if (currentOrder.state !== "awaiting-consent") {
        throw new DomainError(
          "VERSION_CONFLICT",
          `Unexpected unconsented order state '${currentOrder.state}'`,
        );
      }
      const nextOrder: B28OrderRecord = Object.freeze({
        ...currentOrder,
        paymentId,
        settlementKind,
        settledCreditUnits,
        settlementVerified: true,
        paidAt: nowIso,
        processedEventIds: nextProcessedEvents,
        updatedAt: nowIso,
      });
      return Object.freeze({
        deduplicated: false,
        stateChanged: false,
        previousState: currentOrder.state,
        nextState: "awaiting-consent",
        nextOrder,
        revokeCloudDeliveryAndShares: false,
      });
    }
    assertLegalOrderTransition(currentOrder.state, "paid");
    const nextOrder: B28OrderRecord = Object.freeze({
      ...currentOrder,
      state: "paid",
      paymentId,
      settlementKind,
      settledCreditUnits,
      settlementVerified: true,
      paidAt: currentOrder.paidAt ?? nowIso,
      processedEventIds: nextProcessedEvents,
      updatedAt: nowIso,
    });
    return Object.freeze({
      deduplicated: false,
      stateChanged: currentOrder.state !== "paid",
      previousState: currentOrder.state,
      nextState: "paid",
      nextOrder,
      revokeCloudDeliveryAndShares: false,
    });
  }

  if (rawEvent.eventKind === "workflow.started") {
    if (rawEvent.eventSource !== "verified_generation_workflow") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "workflow.started requires verified_generation_workflow source",
        { httpStatus: 422, details: { reasonCode: "UNVERIFIED_ORDER_EVENT_SOURCE" } },
      );
    }
    if (!currentOrder.consentVerified || !currentOrder.settlementVerified) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Order cannot enter processing before participant consent and payment settlement are verified",
        { httpStatus: 422, details: { reasonCode: "ORDER_NOT_PAID_AND_CONSENTED" } },
      );
    }
    if (currentOrder.state === "processing") {
      return Object.freeze({
        deduplicated: true,
        stateChanged: false,
        previousState: "processing",
        nextState: "processing",
        nextOrder: currentOrder,
        revokeCloudDeliveryAndShares: false,
      });
    }
    assertLegalOrderTransition(currentOrder.state, "processing");
    const targetItemId = optionalB28Identifier(rawEvent.itemId, "itemId");
    const genJobId = optionalB28Identifier(rawEvent.generationJobId, "generationJobId");
    const vidJobId = optionalB28Identifier(rawEvent.videoJobId, "videoJobId");

    const nextItems = currentOrder.items.map((it) => {
      if (targetItemId !== null && it.itemId !== targetItemId) return it;
      if (it.itemState === "cancelled" || it.itemState === "refunded") return it;
      return Object.freeze({
        ...it,
        itemState: it.itemState === "fulfilled" ? ("fulfilled" as const) : ("processing" as const),
        generationJobIds:
          genJobId !== null && !it.generationJobIds.includes(genJobId)
            ? Object.freeze([...it.generationJobIds, genJobId])
            : it.generationJobIds,
        videoJobIds:
          vidJobId !== null && !it.videoJobIds.includes(vidJobId)
            ? Object.freeze([...it.videoJobIds, vidJobId])
            : it.videoJobIds,
      });
    });

    const nextOrder: B28OrderRecord = Object.freeze({
      ...currentOrder,
      state: "processing",
      items: Object.freeze(nextItems),
      processedEventIds: nextProcessedEvents,
      updatedAt: nowIso,
    });
    return Object.freeze({
      deduplicated: false,
      stateChanged: true,
      previousState: currentOrder.state,
      nextState: "processing",
      nextOrder,
      revokeCloudDeliveryAndShares: false,
    });
  }

  if (rawEvent.eventKind === "workflow.item_outcome") {
    if (rawEvent.eventSource !== "verified_generation_workflow") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "workflow.item_outcome requires verified_generation_workflow source",
        { httpStatus: 422, details: { reasonCode: "UNVERIFIED_ORDER_EVENT_SOURCE" } },
      );
    }
    if (!currentOrder.consentVerified || !currentOrder.settlementVerified) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Cannot apply generation outcome to an unpaid or unconsented order",
        { httpStatus: 422, details: { reasonCode: "ORDER_NOT_PAID_AND_CONSENTED" } },
      );
    }
    const itemId = requireB28Identifier(rawEvent.itemId, "itemId");
    const itemIndex = currentOrder.items.findIndex((it) => it.itemId === itemId);
    if (itemIndex < 0) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Order item '${itemId}' does not exist`);
    }
    const curItem = currentOrder.items[itemIndex]!;
    const deliveredNodeCount =
      rawEvent.deliveredNodeCount === undefined
        ? curItem.deliveredNodeCount
        : rawEvent.deliveredNodeCount;
    if (
      !Number.isSafeInteger(deliveredNodeCount) ||
      deliveredNodeCount < 0 ||
      deliveredNodeCount > curItem.expectedNodeCount
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `deliveredNodeCount must be 0..${curItem.expectedNodeCount}`,
      );
    }
    const failedNodeIds = Object.freeze([
      ...new Set(
        (rawEvent.failedNodeIds ?? []).map((n, idx) =>
          requireB28Identifier(n, `failedNodeIds[${idx}]`),
        ),
      ),
    ]);
    if (deliveredNodeCount + failedNodeIds.length > curItem.expectedNodeCount) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `deliveredNodeCount (${deliveredNodeCount}) + failedNodeIds (${failedNodeIds.length}) exceeds expectedNodeCount (${curItem.expectedNodeCount})`,
      );
    }
    const companionVideoDelivered =
      rawEvent.companionVideoDelivered === undefined
        ? curItem.companionVideoDelivered
        : requireB28StrictBoolean(rawEvent.companionVideoDelivered, "companionVideoDelivered");

    // B28-R04 + Negative Case 3: Never allow technical partial failure to masquerade as 'fulfilled',
    // EVEN IF companionVideoDelivered === true!
    const itemFullyComplete =
      deliveredNodeCount === curItem.expectedNodeCount &&
      failedNodeIds.length === 0 &&
      (!curItem.companionVideoRequired || companionVideoDelivered);

    if (rawEvent.explicitTargetState === "fulfilled" && !itemFullyComplete) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B28-R04 violation: technical or partial node failure must NEVER be marked as 'fulfilled' (even when companion video succeeded)",
        {
          httpStatus: 422,
          details: {
            reasonCode: "PARTIAL_FAILURE_CANNOT_MASQUERADE_AS_FULFILLED",
            deliveredNodeCount,
            expectedNodeCount: curItem.expectedNodeCount,
            failedNodeIds: [...failedNodeIds],
            companionVideoDelivered,
          },
        },
      );
    }

    const genJobId = optionalB28Identifier(rawEvent.generationJobId, "generationJobId");
    const vidJobId = optionalB28Identifier(rawEvent.videoJobId, "videoJobId");
    const exportId = optionalB28Identifier(rawEvent.exportId, "exportId");
    const shareId = optionalB28Identifier(rawEvent.shareId, "shareId");

    const nextItemState: B28OrderItemState = itemFullyComplete
      ? "fulfilled"
      : failedNodeIds.length > 0 || deliveredNodeCount > 0 || companionVideoDelivered
        ? "partial"
        : "processing";

    // Negative Case 1 (idempotent duplicate outcome payload even under new eventId if item already fulfilled identically)
    if (
      curItem.itemState === "fulfilled" &&
      nextItemState === "fulfilled" &&
      curItem.deliveredNodeCount === deliveredNodeCount &&
      curItem.companionVideoDelivered === companionVideoDelivered &&
      (genJobId === null || curItem.generationJobIds.includes(genJobId)) &&
      (vidJobId === null || curItem.videoJobIds.includes(vidJobId)) &&
      (exportId === null || curItem.exportIds.includes(exportId)) &&
      (shareId === null || curItem.shareIds.includes(shareId)) &&
      currentOrder.state === deriveAggregateDeliveryOrderState(currentOrder.items)
    ) {
      return Object.freeze({
        deduplicated: true,
        stateChanged: false,
        previousState: currentOrder.state,
        nextState: currentOrder.state,
        nextOrder: Object.freeze({
          ...currentOrder,
          processedEventIds: nextProcessedEvents,
        }),
        revokeCloudDeliveryAndShares: false,
      });
    }

    const updatedItem: B28OrderItemSnapshot = Object.freeze({
      ...curItem,
      deliveredNodeCount,
      failedNodeIds,
      companionVideoDelivered,
      itemState: nextItemState,
      generationJobIds:
        genJobId !== null && !curItem.generationJobIds.includes(genJobId)
          ? Object.freeze([...curItem.generationJobIds, genJobId])
          : curItem.generationJobIds,
      videoJobIds:
        vidJobId !== null && !curItem.videoJobIds.includes(vidJobId)
          ? Object.freeze([...curItem.videoJobIds, vidJobId])
          : curItem.videoJobIds,
      exportIds:
        exportId !== null && !curItem.exportIds.includes(exportId)
          ? Object.freeze([...curItem.exportIds, exportId])
          : curItem.exportIds,
      shareIds:
        shareId !== null && !curItem.shareIds.includes(shareId)
          ? Object.freeze([...curItem.shareIds, shareId])
          : curItem.shareIds,
    });

    const nextItems = currentOrder.items.map((it, i) => (i === itemIndex ? updatedItem : it));
    let nextOrderState = deriveAggregateDeliveryOrderState(nextItems);
    if (currentOrder.state === "paid") {
      // Allow paid -> processing -> partial/fulfilled via explicit step or validate paid -> processing first
      if (nextOrderState === "fulfilled" || nextOrderState === "partial") {
        assertLegalOrderTransition("paid", "processing");
        assertLegalOrderTransition("processing", nextOrderState);
      } else {
        assertLegalOrderTransition("paid", nextOrderState);
      }
    } else {
      assertLegalOrderTransition(currentOrder.state, nextOrderState);
    }

    const nextOrder: B28OrderRecord = Object.freeze({
      ...currentOrder,
      state: nextOrderState,
      items: Object.freeze(nextItems),
      processedEventIds: nextProcessedEvents,
      updatedAt: nowIso,
    });

    return Object.freeze({
      deduplicated: false,
      stateChanged: nextOrderState !== currentOrder.state,
      previousState: currentOrder.state,
      nextState: nextOrderState,
      nextOrder,
      revokeCloudDeliveryAndShares: false,
    });
  }

  if (rawEvent.eventKind === "order.cancel") {
    assertLegalOrderTransition(currentOrder.state, "cancelled");
    const nextItems = currentOrder.items.map((it) =>
      it.itemState === "fulfilled" || it.itemState === "refunded"
        ? it
        : Object.freeze({ ...it, itemState: "cancelled" as const }),
    );
    const nextOrder: B28OrderRecord = Object.freeze({
      ...currentOrder,
      state: "cancelled",
      licenseGrantVersion: currentOrder.licenseGrantVersion + 1,
      items: Object.freeze(nextItems),
      processedEventIds: nextProcessedEvents,
      updatedAt: nowIso,
    });
    return Object.freeze({
      deduplicated: false,
      stateChanged: currentOrder.state !== "cancelled",
      previousState: currentOrder.state,
      nextState: "cancelled",
      nextOrder,
      revokeCloudDeliveryAndShares: true,
    });
  }

  if (rawEvent.eventKind === "payment.disputed") {
    if (
      rawEvent.eventSource !== "verified_payment_ledger" &&
      rawEvent.eventSource !== "verified_support_governance"
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "payment.disputed requires verified_payment_ledger or verified_support_governance",
        { httpStatus: 422, details: { reasonCode: "UNVERIFIED_ORDER_EVENT_SOURCE" } },
      );
    }
    assertLegalOrderTransition(currentOrder.state, "disputed");
    const savedDeliveryState =
      currentOrder.state === "paid" ||
      currentOrder.state === "processing" ||
      currentOrder.state === "partial" ||
      currentOrder.state === "fulfilled"
        ? currentOrder.state
        : currentOrder.preDisputeDeliveryState;
    const nextOrder: B28OrderRecord = Object.freeze({
      ...currentOrder,
      state: "disputed",
      licenseGrantVersion: currentOrder.licenseGrantVersion + 1,
      preDisputeDeliveryState: savedDeliveryState,
      processedEventIds: nextProcessedEvents,
      updatedAt: nowIso,
    });
    return Object.freeze({
      deduplicated: false,
      stateChanged: currentOrder.state !== "disputed",
      previousState: currentOrder.state,
      nextState: "disputed",
      nextOrder,
      revokeCloudDeliveryAndShares: true,
    });
  }

  if (rawEvent.eventKind === "payment.dispute_won") {
    if (
      rawEvent.eventSource !== "verified_payment_ledger" &&
      rawEvent.eventSource !== "verified_support_governance"
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "payment.dispute_won requires verified_payment_ledger or verified_support_governance",
        { httpStatus: 422, details: { reasonCode: "UNVERIFIED_ORDER_EVENT_SOURCE" } },
      );
    }
    if (currentOrder.state !== "disputed") {
      throw new DomainError("VERSION_CONFLICT", "Order is not currently in 'disputed' state");
    }
    const restored: B28OrderState =
      currentOrder.preDisputeDeliveryState === "partial" ? "partial" : "fulfilled";
    if (
      restored === "fulfilled" &&
      deriveAggregateDeliveryOrderState(currentOrder.items) !== "fulfilled"
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Cannot restore disputed order to 'fulfilled' when underlying items are only partially delivered",
        { httpStatus: 422, details: { reasonCode: "PARTIAL_FAILURE_CANNOT_MASQUERADE_AS_FULFILLED" } },
      );
    }
    assertLegalOrderTransition("disputed", restored);
    const nextOrder: B28OrderRecord = Object.freeze({
      ...currentOrder,
      state: restored,
      processedEventIds: nextProcessedEvents,
      updatedAt: nowIso,
    });
    return Object.freeze({
      deduplicated: false,
      stateChanged: true,
      previousState: "disputed",
      nextState: restored,
      nextOrder,
      revokeCloudDeliveryAndShares: false,
    });
  }

  if (rawEvent.eventKind === "payment.refunded") {
    if (
      rawEvent.eventSource !== "verified_payment_ledger" &&
      rawEvent.eventSource !== "verified_support_governance"
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "payment.refunded requires verified_payment_ledger or verified_support_governance",
        { httpStatus: 422, details: { reasonCode: "UNVERIFIED_ORDER_EVENT_SOURCE" } },
      );
    }

    if (currentOrder.settlementKind === "b27_credits") {
      if (rawEvent.refundAmountMinor !== undefined && rawEvent.refundAmountMinor !== 0) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          "Fiat monetary refundAmountMinor is forbidden on a B27 credit-settled order",
          { httpStatus: 422, details: { reasonCode: "FIAT_REFUND_FORBIDDEN_ON_CREDIT_SETTLED_ORDER" } },
        );
      }
      assertLegalOrderTransition(currentOrder.state, "refunded");
      const statutoryFaultRetain =
        rawEvent.refundCause === "platform_technical_fault" &&
        ["CN", "EU", "UK", "AU"].includes(currentOrder.jurisdictionRegion.toUpperCase());
      const nextPolicy: B28PostRefundPolicy = statutoryFaultRetain
        ? "revoke_cloud_and_statutory_fault_retain_downloaded_personal_copy"
        : "revoke_all_and_delete_local_copies";
      const nextOrder: B28OrderRecord = Object.freeze({
        ...currentOrder,
        state: "refunded",
        refundedTotalMinor: 0,
        creditedTotalUnits: Math.max(currentOrder.creditedTotalUnits, currentOrder.settledCreditUnits),
        postRefundPolicy: nextPolicy,
        licenseGrantVersion: currentOrder.licenseGrantVersion + 1,
        items: Object.freeze(
          currentOrder.items.map((it) =>
            Object.freeze({
              ...it,
              itemState: "refunded" as const,
            }),
          ),
        ),
        processedEventIds: nextProcessedEvents,
        updatedAt: nowIso,
      });
      return Object.freeze({
        deduplicated: false,
        stateChanged: currentOrder.state !== "refunded",
        previousState: currentOrder.state,
        nextState: "refunded",
        nextOrder,
        revokeCloudDeliveryAndShares: true,
      });
    }

    const refundAmt =
      rawEvent.refundAmountMinor ?? currentOrder.totalMinor - currentOrder.refundedTotalMinor;
    if (
      !Number.isSafeInteger(refundAmt) ||
      refundAmt <= 0 ||
      currentOrder.refundedTotalMinor + refundAmt > currentOrder.totalMinor
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "Refund amount must be positive and cannot exceed remaining refundable order total",
      );
    }
    const newRefundedTotal = currentOrder.refundedTotalMinor + refundAmt;
    const isFullRefund = newRefundedTotal === currentOrder.totalMinor;
    const nextState: B28OrderState = isFullRefund ? "refunded" : currentOrder.state;
    if (isFullRefund) {
      assertLegalOrderTransition(currentOrder.state, "refunded");
    }

    const nextItems = isFullRefund
      ? currentOrder.items.map((it) =>
          Object.freeze({
            ...it,
            itemState: "refunded" as const,
            refundedMinor: it.totalMinor,
          }),
        )
      : currentOrder.items;

    const statutoryFaultRetain =
      rawEvent.refundCause === "platform_technical_fault" &&
      ["CN", "EU", "UK", "AU"].includes(currentOrder.jurisdictionRegion.toUpperCase());

    const resolvedPostRefundPolicy: B28PostRefundPolicy = statutoryFaultRetain
      ? "revoke_cloud_and_statutory_fault_retain_downloaded_personal_copy"
      : currentOrder.postRefundPolicy;

    const nextOrder: B28OrderRecord = Object.freeze({
      ...currentOrder,
      state: nextState,
      refundedTotalMinor: newRefundedTotal,
      postRefundPolicy: resolvedPostRefundPolicy,
      licenseGrantVersion: currentOrder.licenseGrantVersion + 1,
      items: Object.freeze(nextItems),
      processedEventIds: nextProcessedEvents,
      updatedAt: nowIso,
    });
    return Object.freeze({
      deduplicated: false,
      stateChanged: nextState !== currentOrder.state,
      previousState: currentOrder.state,
      nextState,
      nextOrder,
      revokeCloudDeliveryAndShares: isFullRefund,
    });
  }

  throw new DomainError("VALIDATION_FAILED", `Unsupported B28 eventKind '${String(rawEvent.eventKind)}'`);
}

// ============================================================================
// 3. B28-R02 + Constraint 1 + Negative Case 2:
//    Short-Lived Actor-Bound HMAC Signed Download Tokens & Integrity Verification
// ============================================================================

interface DecodedB28DownloadTokenPayload {
  readonly v: 1;
  readonly tid: string;
  readonly oid: string;
  readonly iid: string;
  readonly aid: string;
  readonly sub: string;
  readonly lgv: number;
  readonly exp: number;
  readonly sha: string;
  readonly jti: string;
}

export function projectB28PublicDeliveryAssetView(
  stored: B28StoredDeliveryAssetRecord,
): B28PublicDeliveryAssetView {
  return Object.freeze({
    assetId: stored.assetId,
    orderId: stored.orderId,
    itemId: stored.itemId,
    deliveryHandle: `dlh_${b28Sha256(`${stored.tenantId}:${stored.orderId}:${stored.assetId}`).slice(0, 28)}`,
    deliverableKind: stored.deliverableKind,
    artifactSha256: stored.artifactSha256,
    contentType: stored.contentType,
    byteLength: stored.byteLength,
    visibleAiLabelApplied: true,
    c2paManifestDigestSha256: stored.c2paManifestDigestSha256,
    maximumDownloads: stored.maximumDownloads,
    downloadCount: stored.downloadCount,
    remainingDownloads: Math.max(0, stored.maximumDownloads - stored.downloadCount),
    expiresAt: stored.expiresAt,
    status: stored.status,
    internalStorageRedacted: true,
  });
}

export function mintB28SignedDownloadToken(input: {
  readonly signingSecretHex: string;
  readonly order: B28OrderRecord;
  readonly asset: B28StoredDeliveryAssetRecord;
  readonly recipientActorId: string;
  readonly ttlSeconds: number;
  readonly nowMs: number;
}): B28SignedDownloadTokenEnvelope {
  if (!/^[a-f0-9]{64,128}$/.test(input.signingSecretHex)) {
    throw new DomainError("CONFIGURATION_INVALID", "B28 delivery signing secret hex is invalid");
  }
  const recipientActorId = requireB28Identifier(input.recipientActorId, "recipientActorId");
  if (
    input.order.tenantId !== input.asset.tenantId ||
    input.order.orderId !== input.asset.orderId
  ) {
    throw new DomainError("TENANT_SCOPE_MISMATCH", "Delivery asset does not belong to target order");
  }
  if (
    input.order.state === "awaiting-consent" ||
    input.order.state === "cancelled" ||
    input.order.state === "refunded" ||
    input.order.state === "disputed"
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Cloud download token issuance is forbidden while order '${input.order.orderId}' is '${input.order.state}'`,
      { details: { reasonCode: "ORDER_DELIVERY_ACCESS_REVOKED_OR_UNPAID" } },
    );
  }
  const parentItem = input.order.items.find((it) => it.itemId === input.asset.itemId);
  if (parentItem === undefined || parentItem.itemState === "refunded" || parentItem.itemState === "cancelled") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Order item '${input.asset.itemId}' is cancelled or refunded`,
      { details: { reasonCode: "ITEM_DELIVERY_ACCESS_REVOKED" } },
    );
  }
  if (!parentItem.entitlement.exportAllowed) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Order item '${input.asset.itemId}' entitlement does not include digital export/download`,
      { details: { reasonCode: "EXPORT_ENTITLEMENT_DISABLED" } },
    );
  }
  if (input.asset.status !== "active") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Delivery asset '${input.asset.assetId}' status is '${input.asset.status}'`,
      { details: { reasonCode: "DELIVERY_ASSET_NOT_ACTIVE" } },
    );
  }
  if (!Number.isSafeInteger(input.ttlSeconds) || input.ttlSeconds < 10 || input.ttlSeconds > 900) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Short-lived signed download token ttlSeconds must be an integer between 10 and 900 seconds",
    );
  }
  const assetExpiryMs = Date.parse(input.asset.expiresAt);
  if (!Number.isFinite(assetExpiryMs) || assetExpiryMs <= input.nowMs) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Delivery asset '${input.asset.assetId}' download window has expired`,
      { details: { reasonCode: "DELIVERY_WINDOW_EXPIRED" } },
    );
  }
  if (input.asset.downloadCount >= input.asset.maximumDownloads) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `Delivery asset '${input.asset.assetId}' maximum download quota (${input.asset.maximumDownloads}) has been exhausted`,
      { httpStatus: 422, details: { reasonCode: "DELIVERY_DOWNLOAD_QUOTA_EXHAUSTED" } },
    );
  }

  const expiresAtMs = Math.min(assetExpiryMs, input.nowMs + input.ttlSeconds * 1_000);
  const tokenId = `b28dlt_${randomUUID().replace(/-/g, "").slice(0, 24)}`;
  const payloadObj: DecodedB28DownloadTokenPayload = {
    v: 1,
    tid: input.order.tenantId,
    oid: input.order.orderId,
    iid: input.asset.itemId,
    aid: input.asset.assetId,
    sub: recipientActorId,
    lgv: input.order.licenseGrantVersion,
    exp: expiresAtMs,
    sha: input.asset.artifactSha256,
    jti: tokenId,
  };
  const encodedPayload = Buffer.from(canonicalJson(payloadObj), "utf8").toString("base64url");
  const sigHex = b28HmacHex(input.signingSecretHex, encodedPayload);
  const publicView = projectB28PublicDeliveryAssetView(input.asset);

  return Object.freeze({
    downloadToken: `${encodedPayload}.${sigHex}`,
    tokenId,
    deliveryHandle: publicView.deliveryHandle,
    boundActorId: recipientActorId,
    orderId: input.order.orderId,
    itemId: input.asset.itemId,
    assetId: input.asset.assetId,
    expectedSha256: input.asset.artifactSha256,
    expiresAtIso: new Date(expiresAtMs).toISOString(),
    accountPermissionsTransferred: false,
    internalStorageRedacted: true,
  });
}

export function verifyB28SignedDownloadTokenAndIntegrity(input: {
  readonly signingSecretHex: string;
  readonly downloadToken: string;
  readonly callerTenantId: string;
  readonly callerActorId: string;
  readonly order: B28OrderRecord;
  readonly asset: B28StoredDeliveryAssetRecord;
  readonly nowMs: number;
  readonly fetchedObjectOutcome: {
    readonly fetchSucceeded: boolean;
    readonly actualBytesSha256: string | null;
  };
}): {
  readonly verified: true;
  readonly incrementDownloadCount: 1;
  readonly nextDownloadCount: number;
  readonly remainingDownloads: number;
  readonly deliveryView: B28PublicDeliveryAssetView;
  readonly integrityChecksumSha256: string;
} {
  if (typeof input.downloadToken !== "string") {
    throw new DomainError("VALIDATION_FAILED", "downloadToken must be a string");
  }
  const parts = input.downloadToken.trim().split(".");
  if (parts.length !== 2 || !parts[0] || !/^[a-f0-9]{64}$/.test(parts[1]!)) {
    throw new DomainError("AUTH_FORBIDDEN", "Malformed B28 signed download token", {
      details: { reasonCode: "INVALID_DOWNLOAD_TOKEN_SIGNATURE" },
    });
  }
  const expectedSigHex = b28HmacHex(input.signingSecretHex, parts[0]);
  if (
    !timingSafeEqual(Buffer.from(parts[1]!, "hex"), Buffer.from(expectedSigHex, "hex"))
  ) {
    throw new DomainError("AUTH_FORBIDDEN", "Invalid B28 signed download token HMAC signature", {
      details: { reasonCode: "INVALID_DOWNLOAD_TOKEN_SIGNATURE" },
    });
  }

  let decoded: DecodedB28DownloadTokenPayload;
  try {
    decoded = JSON.parse(
      Buffer.from(parts[0], "base64url").toString("utf8"),
    ) as DecodedB28DownloadTokenPayload;
  } catch {
    throw new DomainError("VALIDATION_FAILED", "Corrupted B28 download token payload");
  }

  if (decoded.v !== 1 || decoded.tid !== input.callerTenantId || decoded.tid !== input.order.tenantId) {
    throw new DomainError("TENANT_SCOPE_MISMATCH", "Cross-tenant download token use is forbidden");
  }
  if (decoded.oid !== input.order.orderId || decoded.aid !== input.asset.assetId) {
    throw new DomainError("AUTH_FORBIDDEN", "Download token does not match requested order/asset", {
      details: { reasonCode: "DOWNLOAD_TOKEN_TARGET_MISMATCH" },
    });
  }

  // Constraint 1 & Negative Case 2: Forwarded download links MUST NEVER transfer account permissions
  // or allow another actor to redeem a recipient-bound token!
  if (decoded.sub !== input.callerActorId) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "B28 Constraint 1 / Negative Case 2: forwarded delivery link is strictly non-transferable and bound to the authorized recipient",
      { details: { reasonCode: "FORWARDED_DELIVERY_TOKEN_FORBIDDEN" } },
    );
  }

  if (decoded.exp <= input.nowMs || Date.parse(input.asset.expiresAt) <= input.nowMs) {
    throw new DomainError("AUTH_FORBIDDEN", "Short-lived download token or delivery window has expired", {
      details: { reasonCode: "DOWNLOAD_TOKEN_EXPIRED" },
    });
  }

  // Constraint 3: Refunded, cancelled, disputed, or revoked orders bump licenseGrantVersion & block cloud downloads
  if (
    decoded.lgv !== input.order.licenseGrantVersion ||
    input.order.state === "refunded" ||
    input.order.state === "cancelled" ||
    input.order.state === "disputed" ||
    input.asset.status !== "active"
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Delivery license grant has been revoked due to refund, dispute, cancellation, or consent withdrawal",
      { details: { reasonCode: "DOWNLOAD_LICENSE_REVOKED" } },
    );
  }

  const parentItem = input.order.items.find((it) => it.itemId === input.asset.itemId);
  if (parentItem === undefined || parentItem.itemState === "refunded" || parentItem.itemState === "cancelled") {
    throw new DomainError("AUTH_FORBIDDEN", "Order item delivery entitlement has been revoked", {
      details: { reasonCode: "ITEM_DELIVERY_ACCESS_REVOKED" },
    });
  }

  if (input.asset.downloadCount >= input.asset.maximumDownloads) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Maximum download count reached for this digital deliverable",
      { httpStatus: 422, details: { reasonCode: "DELIVERY_DOWNLOAD_QUOTA_EXHAUSTED" } },
    );
  }

  if (decoded.sha !== input.asset.artifactSha256) {
    throw new DomainError(
      "VERSION_CONFLICT",
      "Delivery asset digest changed since token issuance",
      { details: { reasonCode: "DELIVERY_ASSET_DIGEST_DRIFT" } },
    );
  }

  // B28-R02: Failed or checksum-mismatched downloads MUST NOT increment downloadCount or deduct entitlement!
  if (
    !input.fetchedObjectOutcome.fetchSucceeded ||
    input.fetchedObjectOutcome.actualBytesSha256 !== input.asset.artifactSha256
  ) {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      "Digital delivery stream failed or SHA-256 integrity check mismatched; download quota was NOT deducted",
      {
        retryable: true,
        details: {
          reasonCode: "DOWNLOAD_INTEGRITY_OR_FETCH_FAILED_NOT_CHARGED",
          downloadQuotaCharged: false,
        },
      },
    );
  }

  const updatedAsset: B28StoredDeliveryAssetRecord = Object.freeze({
    ...input.asset,
    downloadCount: input.asset.downloadCount + 1,
  });

  return Object.freeze({
    verified: true,
    incrementDownloadCount: 1,
    nextDownloadCount: updatedAsset.downloadCount,
    remainingDownloads: Math.max(0, updatedAsset.maximumDownloads - updatedAsset.downloadCount),
    deliveryView: projectB28PublicDeliveryAssetView(updatedAsset),
    integrityChecksumSha256: updatedAsset.artifactSha256,
  });
}

// ============================================================================
// 4. B28-R04 + Negative Case 3:
//    Item-Level Partial Failure Remedies (Partial Deliver, Redo, Pro-Rata Credits, Partial Refund)
// ============================================================================

export function evaluateB28PartialFailureAndItemRemedy(input: {
  readonly order: B28OrderRecord;
  readonly itemId: string;
  readonly remedyKind: B28RemedyKind;
  readonly failureCause: "platform_technical_fault" | "customer_voluntary_redo";
  readonly requestedRefundAmountMinor?: number;
  readonly requestedCreditUnits?: number;
  readonly reason: string;
  readonly caseTicketId?: string | null;
  readonly nowIso: string;
}): {
  readonly updatedOrder: B28OrderRecord;
  readonly remedyEntry: B28RemedyLedgerEntry;
  readonly proRataFailedShareMinor: number;
  readonly revokeItemDeliveryAssets: boolean;
} {
  const itemId = requireB28Identifier(input.itemId, "itemId");
  const nowIso = requireB28UtcIso(input.nowIso, "nowIso");
  const reason = requireB28SafeText(input.reason, "reason", { minLength: 4, maxLength: 240 });
  const caseTicketId = optionalB28Identifier(input.caseTicketId, "caseTicketId");

  if (!(B28_REMEDY_KINDS as readonly string[]).includes(input.remedyKind)) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported remedyKind '${String(input.remedyKind)}'`);
  }
  if (
    input.failureCause !== "platform_technical_fault" &&
    input.failureCause !== "customer_voluntary_redo"
  ) {
    throw new DomainError("VALIDATION_FAILED", "Invalid failureCause");
  }

  if (
    input.order.state !== "partial" &&
    input.order.state !== "processing" &&
    !(
      input.failureCause === "customer_voluntary_redo" &&
      input.remedyKind === "redo_failed_nodes" &&
      input.order.state === "fulfilled"
    )
  ) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Order '${input.order.orderId}' in state '${input.order.state}' is not eligible for partial-failure remedy`,
      { details: { reasonCode: "ORDER_STATE_INELIGIBLE_FOR_REMEDY" } },
    );
  }

  const itemIdx = input.order.items.findIndex((it) => it.itemId === itemId);
  if (itemIdx < 0) {
    throw new DomainError("RESOURCE_NOT_FOUND", `Order item '${itemId}' does not exist`);
  }
  const item = input.order.items[itemIdx]!;
  if (item.itemState === "cancelled" || item.itemState === "refunded") {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Order item '${itemId}' is already '${item.itemState}'`,
    );
  }
  if (
    item.itemState === "remedied_settled" &&
    input.remedyKind !== "deliver_available_partial"
  ) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Order item '${itemId}' has already been compensated and settled ('remedied_settled')`,
      { details: { reasonCode: "ITEM_REMEDY_ALREADY_SETTLED" } },
    );
  }

  const videoWeight = item.companionVideoRequired ? 2 : 0;
  const totalDeliverableWeight = item.expectedNodeCount + videoWeight;
  const deliveredWeight =
    item.deliveredNodeCount + (item.companionVideoRequired && item.companionVideoDelivered ? 2 : 0);

  // P0-1: In 'processing' state before outcome evaluation, pending unrun nodes are NOT failed!
  // Only actual recorded failedNodeIds count in 'processing'; full undelivered shortfall counts only once itemState === 'partial'.
  const actualFailedWeight =
    item.itemState === "partial"
      ? Math.max(0, totalDeliverableWeight - deliveredWeight)
      : item.failedNodeIds.length;

  const alreadyCompensatedWeight =
    item.creditedUnits +
    (item.totalMinor > 0
      ? Math.round((item.refundedMinor * totalDeliverableWeight) / item.totalMinor)
      : 0);
  const remainingUncompensatedWeight = Math.max(0, actualFailedWeight - alreadyCompensatedWeight);

  const proRataFailedShareMinor =
    totalDeliverableWeight > 0
      ? Math.round((item.totalMinor * remainingUncompensatedWeight) / totalDeliverableWeight)
      : 0;
  const remainingRefundableMinor = Math.max(0, item.totalMinor - item.refundedMinor);

  if (
    input.remedyKind !== "redo_failed_nodes" &&
    actualFailedWeight === 0 &&
    item.failedNodeIds.length === 0
  ) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `Order item '${itemId}' has zero verified failed nodes/units; partial-failure compensation is not applicable`,
      { details: { reasonCode: "NO_PARTIAL_FAILURE_ON_ITEM" } },
    );
  }

  let refundAmountMinor = 0;
  let creditUnitsGranted = 0;
  let voluntaryRedoConsumed = 0;
  let nextItemState: B28OrderItemState = item.itemState;
  let revokeItemDeliveryAssets = false;

  if (input.remedyKind === "deliver_available_partial") {
    if (item.deliveredNodeCount === 0 && !item.companionVideoDelivered) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Order item '${itemId}' has zero completed artifacts available to deliver`,
        { httpStatus: 422, details: { reasonCode: "ZERO_AVAILABLE_ARTIFACTS_TO_DELIVER" } },
      );
    }
    // Keep itemState as 'partial' so failed nodes are never disguised as 'fulfilled'!
    nextItemState = item.itemState === "remedied_settled" ? "remedied_settled" : "partial";
  } else if (input.remedyKind === "redo_failed_nodes") {
    if (input.failureCause === "customer_voluntary_redo") {
      if (item.voluntaryRedoUsedCount >= item.entitlement.redoCount) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Voluntary redo allowance (${item.entitlement.redoCount}) exhausted for item '${itemId}'`,
          { httpStatus: 422, details: { reasonCode: "VOLUNTARY_REDO_QUOTA_EXHAUSTED" } },
        );
      }
      voluntaryRedoConsumed = 1;
    }
    nextItemState = "processing";
  } else if (input.remedyKind === "grant_pro_rata_credits") {
    if (remainingUncompensatedWeight <= 0) {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Order item '${itemId}' has no remaining uncompensated failed deliverable units`,
        { details: { reasonCode: "ITEM_REMEDY_ALREADY_SETTLED" } },
      );
    }
    const maxAllowedCredits = Math.max(1, totalDeliverableWeight - alreadyCompensatedWeight);
    creditUnitsGranted =
      input.requestedCreditUnits === undefined
        ? remainingUncompensatedWeight
        : input.requestedCreditUnits;
    if (
      !Number.isSafeInteger(creditUnitsGranted) ||
      creditUnitsGranted < 1 ||
      creditUnitsGranted > maxAllowedCredits
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `creditUnitsGranted (${creditUnitsGranted}) must be 1..${maxAllowedCredits}`,
        { details: { reasonCode: "REMEDY_CREDITS_EXCEED_ITEM_WEIGHT" } },
      );
    }
    nextItemState = "remedied_settled";
  } else if (input.remedyKind === "partial_refund") {
    if (input.order.settlementKind === "b27_credits") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Fiat partial_refund is forbidden on a B27 credit-settled order; use grant_pro_rata_credits or redo_failed_nodes",
        { httpStatus: 422, details: { reasonCode: "FIAT_REFUND_FORBIDDEN_ON_CREDIT_SETTLED_ORDER" } },
      );
    }
    if (remainingUncompensatedWeight <= 0 && input.requestedRefundAmountMinor === undefined) {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Order item '${itemId}' has no remaining uncompensated failed deliverable share`,
        { details: { reasonCode: "ITEM_REMEDY_ALREADY_SETTLED" } },
      );
    }
    const defaultRefund = Math.min(
      remainingRefundableMinor,
      Math.max(1, proRataFailedShareMinor),
    );
    refundAmountMinor =
      input.requestedRefundAmountMinor === undefined
        ? defaultRefund
        : input.requestedRefundAmountMinor;
    if (
      !Number.isSafeInteger(refundAmountMinor) ||
      refundAmountMinor <= 0 ||
      refundAmountMinor > remainingRefundableMinor
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `refundAmountMinor (${refundAmountMinor}) must be 1..${remainingRefundableMinor}`,
        { details: { reasonCode: "REMEDY_EXCEEDS_ITEM_PAID_AMOUNT" } },
      );
    }
    const itemFullyRefunded = item.refundedMinor + refundAmountMinor === item.totalMinor;
    nextItemState = itemFullyRefunded ? "refunded" : "remedied_settled";
    revokeItemDeliveryAssets = itemFullyRefunded;
  }

  const updatedItem: B28OrderItemSnapshot = Object.freeze({
    ...item,
    itemState: nextItemState,
    refundedMinor: item.refundedMinor + refundAmountMinor,
    creditedUnits: item.creditedUnits + creditUnitsGranted,
    voluntaryRedoUsedCount: item.voluntaryRedoUsedCount + voluntaryRedoConsumed,
    technicalFaultRedoCount:
      input.remedyKind === "redo_failed_nodes" && input.failureCause === "platform_technical_fault"
        ? item.technicalFaultRedoCount + 1
        : item.technicalFaultRedoCount,
  });

  const nextItems = input.order.items.map((it, i) => (i === itemIdx ? updatedItem : it));
  const nextRefundedTotal = input.order.refundedTotalMinor + refundAmountMinor;
  const nextCreditedTotal = input.order.creditedTotalUnits + creditUnitsGranted;
  const allItemsRefunded = nextItems.every((it) => it.itemState === "refunded");

  let nextOrderState: B28OrderState = input.order.state;
  if (
    input.order.settlementKind !== "b27_credits" &&
    (allItemsRefunded || (input.order.totalMinor > 0 && nextRefundedTotal === input.order.totalMinor))
  ) {
    assertLegalOrderTransition(input.order.state, "refunded");
    nextOrderState = "refunded";
  } else if (input.remedyKind === "redo_failed_nodes") {
    assertLegalOrderTransition(input.order.state, "processing");
    nextOrderState = "processing";
  } else {
    // B28-R04: Partial technical failure settled via credit or partial refund NEVER claims 'fulfilled'!
    nextOrderState = "partial";
  }

  const updatedOrder: B28OrderRecord = Object.freeze({
    ...input.order,
    state: nextOrderState,
    refundedTotalMinor: nextRefundedTotal,
    creditedTotalUnits: nextCreditedTotal,
    licenseGrantVersion: revokeItemDeliveryAssets
      ? input.order.licenseGrantVersion + 1
      : input.order.licenseGrantVersion,
    items: Object.freeze(nextItems),
    updatedAt: nowIso,
  });

  const deterministicRemedyKey = b28Sha256(
    `${input.order.orderId}:${itemId}:${input.remedyKind}:${item.creditedUnits}:${item.refundedMinor}:${item.voluntaryRedoUsedCount}:${item.technicalFaultRedoCount}`,
  ).slice(0, 24);
  const remedyEntry: B28RemedyLedgerEntry = Object.freeze({
    remedyId: `b28rem_${deterministicRemedyKey}`,
    orderId: input.order.orderId,
    itemId,
    remedyKind: input.remedyKind,
    failureCause: input.failureCause,
    deliveredNodesCount: item.deliveredNodeCount,
    failedNodeIds: item.failedNodeIds,
    companionVideoDelivered: item.companionVideoDelivered,
    refundAmountMinor,
    creditUnitsGranted,
    voluntaryRedoConsumed,
    reason,
    caseTicketId,
    createdAt: nowIso,
  });

  return Object.freeze({
    updatedOrder,
    remedyEntry,
    proRataFailedShareMinor,
    revokeItemDeliveryAssets,
  });
}

// ============================================================================
// 5. B28-R05 + Constraint 3:
//    Unified Order Receipt, Invoice Metadata, License Scope, AI Disclosure, Retention & Support Dossier
// ============================================================================

export function buildB28OrderReceiptAndLicenseDossier(input: {
  readonly order: B28OrderRecord;
  readonly assets: readonly B28StoredDeliveryAssetRecord[];
  readonly remediesCount: number;
  readonly nowIso: string;
}): B28OrderReceiptAndLicenseDossier {
  const nowIso = requireB28UtcIso(input.nowIso, "nowIso");
  const { order } = input;
  const isCreditSettled = order.settlementKind === "b27_credits";
  const fiatSubtotalMinor = isCreditSettled ? 0 : order.subtotalMinor;
  const fiatTaxMinor = isCreditSettled ? 0 : order.taxMinor;
  const fiatGrossTotalMinor = isCreditSettled ? 0 : order.totalMinor;
  const netPaidMinor = isCreditSettled
    ? 0
    : Math.max(0, order.totalMinor - order.refundedTotalMinor);

  const cloudRedownloadAllowed =
    order.settlementVerified &&
    order.consentVerified &&
    (order.state === "processing" || order.state === "partial" || order.state === "fulfilled");

  let postRefundObligation: B28OrderReceiptAndLicenseDossier["licenseCertificate"]["postRefundDownloadedCopyObligation"] =
    "not_applicable_active_license";
  if (order.state === "refunded" || order.refundedTotalMinor > 0) {
    postRefundObligation =
      order.postRefundPolicy ===
      "revoke_cloud_and_statutory_fault_retain_downloaded_personal_copy"
        ? "cloud_and_shares_revoked_prior_personal_copy_retained_under_statutory_fault_remedy"
        : "cease_use_and_delete_downloaded_copies_immediately";
  }

  const retentionDaysList = order.items.map((it) => it.entitlement.retentionDays);
  const minRetentionDays = Math.min(...retentionDaysList);
  const maxRetentionDays = Math.max(...retentionDaysList);
  const baseMs = Date.parse(order.paidAt ?? order.createdAt);
  const earliestExpiryIso = new Date(baseMs + minRetentionDays * 86_400_000).toISOString();

  const tierRank: Record<EntitlementSnapshot["supportTier"], number> = {
    standard: 1,
    priority: 2,
    managed: 3,
  };
  let highestSupportTier: EntitlementSnapshot["supportTier"] = "standard";
  for (const it of order.items) {
    if (tierRank[it.entitlement.supportTier] > tierRank[highestSupportTier]) {
      highestSupportTier = it.entitlement.supportTier;
    }
  }

  const activeDigests = [
    ...new Set(
      input.assets
        .filter((a) => a.orderId === order.orderId && a.status === "active")
        .map((a) => a.artifactSha256),
    ),
  ];

  return Object.freeze({
    schemaVersion: "ltm.b28.order-receipt-license.v1",
    receiptNumber: `RCP-${order.orderId.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 16)}-${order.itemSnapshotsSha256.slice(0, 8).toUpperCase()}`,
    generatedAtIso: nowIso,
    orderId: order.orderId,
    tenantId: order.tenantId,
    buyerActorId: order.buyerActorId,
    partnerId: order.partnerId,
    state: order.state,
    invoiceAndPaymentSummary: Object.freeze({
      paymentId: order.paymentId,
      settlementKind: order.settlementKind,
      currency: order.currency,
      subtotalMinor: fiatSubtotalMinor,
      taxMinor: fiatTaxMinor,
      grossTotalMinor: fiatGrossTotalMinor,
      catalogReferenceTotalMinor: order.totalMinor,
      refundedTotalMinor: isCreditSettled ? 0 : order.refundedTotalMinor,
      netPaidMinor,
      settledCreditUnits: order.settledCreditUnits,
      creditedRemediesUnits: order.creditedTotalUnits,
      paidAt: order.paidAt,
      invoiceEligible: !isCreditSettled && order.settlementVerified && netPaidMinor > 0,
      invoiceRequestPath: `/v1/finance/invoices?orderId=${encodeURIComponent(order.orderId)}`,
    }),
    licenseCertificate: Object.freeze({
      licenseScope: order.licenseScope,
      licenseGrantVersion: order.licenseGrantVersion,
      transferable: false,
      grantsAccountOrStorageAccess: false,
      permittedUsageSummary:
        order.licenseScope === "partner_contract_commercial"
          ? "仅限已签署伙伴合同范围内的授权终端客户展示与交付，严禁转售、用于生物识别评分或撤回同意后的继续传播。"
          : "仅限购买者个人及经授权家庭成员非商业纪念与展示使用，下载链接不可转发，撤回同意或全额退款后云端重下与分享立即失效。",
      prohibitedRegulatedUses: Object.freeze([
        "insurance_underwriting_or_pricing",
        "credit_or_lending_decisioning",
        "employment_screening",
        "medical_or_longevity_diagnosis",
        "unconsented_third_party_likeness",
        "ai_label_or_c2pa_removal",
      ]),
      cloudRedownloadAllowed,
      postRefundPolicy: order.postRefundPolicy,
      postRefundDownloadedCopyObligation: postRefundObligation,
    }),
    aiLabelAndProvenanceNotice: Object.freeze({
      illustrativeOnlyNotPredictive: true,
      visibleSyntheticLabelRequired: true,
      c2paCryptographicProvenanceRequired: true,
      disclosureText: B28_ILLUSTRATIVE_AI_DISCLOSURE,
      activeAssetDigestsSha256: Object.freeze(activeDigests),
    }),
    retentionAndPrivacyControls: Object.freeze({
      minItemRetentionDays: minRetentionDays,
      maxItemRetentionDays: maxRetentionDays,
      earliestScheduledRetentionExpiryIso: earliestExpiryIso,
      selfServiceDeletionPath: `/privacy/deletion?orderId=${encodeURIComponent(order.orderId)}`,
      privacyCenterPath: "/account/privacy-and-consents",
      revocationCascadesSharesAndDownloads: true,
    }),
    customerSupportEntrypoint: Object.freeze({
      supportOrderPath: `/support/orders/${encodeURIComponent(order.orderId)}`,
      disputeAndRemedyPath: `/v1/commerce/b28/orders/${encodeURIComponent(order.orderId)}/remedies`,
      supportTier: highestSupportTier,
      partialFailureRemediesCount: input.remediesCount,
    }),
    itemSnapshotsSha256: order.itemSnapshotsSha256,
    items: Object.freeze(
      order.items.map((it) =>
        Object.freeze({
          itemId: it.itemId,
          sku: it.sku,
          itemState: it.itemState,
          totalMinor: it.totalMinor,
          refundedMinor: it.refundedMinor,
          expectedNodeCount: it.expectedNodeCount,
          deliveredNodeCount: it.deliveredNodeCount,
          failedNodeCount: it.failedNodeIds.length,
          companionVideoRequired: it.companionVideoRequired,
          companionVideoDelivered: it.companionVideoDelivered,
        }),
      ),
    ),
  });
}
