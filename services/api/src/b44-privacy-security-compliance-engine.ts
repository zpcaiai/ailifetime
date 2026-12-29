import { createHash } from "node:crypto";
import { DATA_DICTIONARY, DomainError, canonicalJson, type JsonValue } from "@ltm/core";

export const B44_SUPPORTED_POLICY_VERSIONS = [
  "ltm.b44.privacy-security-compliance.v1",
  "ltm.b44.privacy-security-compliance.v2",
] as const;
export type B44PolicyVersion = (typeof B44_SUPPORTED_POLICY_VERSIONS)[number];

export const B44_NON_LEGAL_ADVICE_DISCLAIMER =
  "本 B44 控制矩阵与发布门禁属于工程与技术合规控制框架，不构成亦不替代持牌律师出具的地域法律意见；任何备案/登记未完成、条款漂移或法律确认缺失均按 fail-closed 阻断。";

export const B44_FACIAL_STORAGE_FILING_THRESHOLD = 100_000;

export const B44_REQUIRED_SECURITY_SCANS = [
  "sast",
  "dast",
  "sca",
  "secrets",
  "iac",
  "container",
  "sbom",
] as const;
export type B44SecurityScanClass = (typeof B44_REQUIRED_SECURITY_SCANS)[number];

export const B44_GOVERNED_STORES = [
  "raw_media_store",
  "derived_media_store",
  "ephemeral_embeddings_store",
  "business_relational_store",
  "audit_telemetry_log_store",
] as const;
export type B44GovernedStore = (typeof B44_GOVERNED_STORES)[number];

export const B44_DATA_CLASSIFICATIONS = [
  "public",
  "internal",
  "confidential",
  "restricted",
  "sensitive_personal_biometric",
  "sensitive_personal_minor",
] as const;
export type B44DataClassification = (typeof B44_DATA_CLASSIFICATIONS)[number];

export const B44_LEGAL_BASES = [
  "explicit_individual_consent",
  "separate_sensitive_consent",
  "verified_guardian_separate_consent",
  "contract_necessity",
  "statutory_obligation",
] as const;
export type B44LegalBasis = (typeof B44_LEGAL_BASES)[number];

export const B44_REQUIRED_DSR_RIGHTS = [
  "access",
  "copy_portability",
  "rectification",
  "withdraw_consent",
  "restrict_processing",
  "delete_erasure",
  "automated_decision_explanation",
] as const;
export type B44DsrRight = (typeof B44_REQUIRED_DSR_RIGHTS)[number];

export const B44_PROHIBITED_REGULATED_PURPOSES: ReadonlySet<string> = new Set([
  "credit_decision",
  "employment_decision",
  "insurance_eligibility",
  "insurance_pricing",
  "insurance_underwriting",
  "insurance_claims_scoring",
  "medical_diagnosis",
  "medical_treatment",
  "lifespan_prediction",
  "wealth_prediction",
]);

export const B44_MANDATORY_THREAT_DOMAINS = [
  "facial_biometric_abuse",
  "minor_exploitation",
  "consent_bypass",
  "cross_tenant_leakage",
  "partner_webhook_spoofing",
  "prompt_injection_dialogue",
  "supply_chain_tampering",
] as const;
export type B44ThreatDomain = (typeof B44_MANDATORY_THREAT_DOMAINS)[number];

export const B44_MANDATORY_POLICY_DOCUMENTS = [
  "privacy_policy",
  "children_privacy_policy",
  "biometric_separate_consent_policy",
  "ai_synthetic_disclosure_policy",
] as const;
export type B44PolicyDocumentKind = (typeof B44_MANDATORY_POLICY_DOCUMENTS)[number];

export const B44_VULNERABILITY_SLA_HOURS = Object.freeze({
  critical: 24,
  high: 24 * 7,
  medium: 24 * 30,
  low: 24 * 90,
});

export const B44_MAX_SCAN_FRESHNESS_HOURS = 24 * 7;
export const B44_MAX_CRYPTO_KEY_ROTATION_DAYS = 90;
export const B44_MAX_ANNUAL_PI_AUDIT_AGE_DAYS = 365;
export const B44_MAX_PENTEST_REDTEAM_AGE_DAYS = 180;
export const B44_IMPLICIT_WATERMARK_REQUIRED_QUORUM = 5;

export const B44_AUDIT_TRIGGER_KINDS = [
  "100k_facial_threshold_crossed",
  "vendor_tos_drift_incident",
  "new_cross_border_route",
  "minor_or_dialogue_surface_launch",
  "security_or_privacy_incident",
] as const;
export type B44AuditTriggerKind = (typeof B44_AUDIT_TRIGGER_KINDS)[number];

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/u;
const HEX_SHA256_PATTERN = /^[a-f0-9]{64}$/u;
const STRICT_UTC_ISO_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u;

const CLIENT_BYPASS_ASSERTION_KEYS = new Set([
  "legalConfirmation",
  "bypassComplianceGate",
  "skip100kThresholdCheck",
  "allowVendorTraining",
  "retainHashedFaceEmbeddings",
  "skipImplicitWatermarkCheck",
  "forceApproveRelease",
]);

const FACIAL_BIOMETRIC_CONCEPT_PATTERN =
  /(?:face|facial|biometric|embedding|feature[\s_-]*vector|landmark|identity[\s_-]*anchor|portrait|人脸|人像|生物特征|特征向量|身份锚)/iu;

const DEIDENTIFIED_OR_HASHED_RETENTION_CONCEPT_PATTERN =
  /(?:hash(?:ed|ing)?|salted|sha-?256|sha-?512|hmac|simhash|lsh|de[_\s-]?identif(?:ied|y|ication)|anonymiz(?:ed|e|ation)|pseudonymiz(?:ed|e|ation)|desensitiz(?:ed|e|ation)|masked[_\s-]*(?:vector|embedding|feature)|哈希|散列|加盐|去标识|匿名化|假名化|脱敏)/iu;

function containsDisguisedFacialFeatureRetention(texts: readonly (string | undefined)[]): boolean {
  const combined = texts.filter((t): t is string => typeof t === "string" && t.length > 0).join(" | ");
  if (combined.length === 0) return false;
  return (
    FACIAL_BIOMETRIC_CONCEPT_PATTERN.test(combined) &&
    DEIDENTIFIED_OR_HASHED_RETENTION_CONCEPT_PATTERN.test(combined)
  );
}

const PROHIBITED_LOG_PAYLOAD_CATEGORIES: ReadonlySet<string> = new Set([
  "raw_original_image",
  "raw_facial_embedding",
  "complete_sensitive_prompt",
  "payment_credential_pan_cvv",
  "private_future_self_conversation",
  "unredacted_secret_or_token",
]);

export function b44Sha256(input: string | JsonValue): string {
  const text = typeof input === "string" ? input : canonicalJson(input);
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function b44CanonicalJson(value: JsonValue): string {
  return canonicalJson(value);
}

export function assertB44ClosedObjectKeys(
  raw: unknown,
  allowedKeys: readonly string[],
  label: string,
): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (CLIENT_BYPASS_ASSERTION_KEYS.has(key)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Client-supplied compliance bypass assertion '${key}' is forbidden in ${label}`,
        { details: { reasonCode: "CLIENT_COMPLIANCE_ASSERTION_FORBIDDEN", field: key } },
      );
    }
  }
  const allowed = new Set(allowedKeys);
  const unexpected = Object.keys(obj).filter((k) => !allowed.has(k)).sort();
  if (unexpected.length > 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Unexpected fields in ${label}: ${unexpected.join(", ")}`,
      { details: { unexpectedFields: unexpected } },
    );
  }
  return obj;
}

export function requireB44Identifier(raw: unknown, label: string, maxLen = 128): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen || !IDENTIFIER_PATTERN.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is not a valid identifier`);
  }
  return trimmed;
}

export function requireB44IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", "Idempotency-Key header is required");
  }
  const trimmed = raw.trim();
  if (!IDEMPOTENCY_KEY_PATTERN.test(trimmed)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Idempotency-Key must be 8..128 safe identifier characters",
    );
  }
  return trimmed;
}

export function requireB44Sha256(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !HEX_SHA256_PATTERN.test(raw.trim())) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a lowercase 64-hex SHA-256 digest`);
  }
  return raw.trim();
}

export function requireB44StrictBoolean(raw: unknown, label: string): boolean {
  if (typeof raw !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an explicit boolean`);
  }
  return raw;
}

export function requireB44UtcIso(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !STRICT_UTC_ISO_PATTERN.test(raw.trim())) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a strict UTC ISO-8601 timestamp`);
  }
  const parsed = Date.parse(raw.trim());
  if (!Number.isFinite(parsed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is not a parseable UTC timestamp`);
  }
  return raw.trim();
}

export function requireB44SafeText(raw: unknown, label: string, maxLen = 500): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a non-empty safe string <= ${maxLen} chars`);
  }
  return trimmed;
}

export function parseB44PolicyVersion(raw: unknown): B44PolicyVersion {
  if (raw === undefined) return "ltm.b44.privacy-security-compliance.v1";
  if (
    typeof raw === "string" &&
    (B44_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(raw)
  ) {
    return raw as B44PolicyVersion;
  }
  throw new DomainError(
    "VALIDATION_FAILED",
    `Unsupported or unknown B44 policyVersion '${String(raw)}' (fail-closed)`,
    { details: { reasonCode: "UNKNOWN_B44_POLICY_VERSION" } },
  );
}

// ============================================================================
// 1. B44-R01 + Constraint 3: Data Classification, RoPA, Store Separation,
//    Separate Sensitive Consent, Minimization, Retention & DSR Control Matrix
// ============================================================================

export interface B44RopaActivityInput {
  readonly activityId: string;
  readonly name: string;
  readonly processingPurpose: string;
  readonly legalBasis: B44LegalBasis;
  readonly dataClassification: B44DataClassification;
  readonly targetStore: B44GovernedStore;
  readonly involvesFacialData: boolean;
  readonly involvesMinorData: boolean;
  readonly separateSensitiveConsentEnforced: boolean;
  readonly guardianVerificationEnforced: boolean;
  readonly dataCategories: readonly string[];
  readonly unnecessaryFieldsCollected: readonly string[];
  readonly retentionDays: number;
  readonly postPurposeFacialFeatureRetentionMode:
    | "immediate_cryptographic_purge"
    | "not_applicable"
    | "hashed_facial_embedding_retained"
    | "de_identified_feature_vector_retained"
    | "indefinite_retention";
  readonly retentionJustificationNote?: string;
  readonly encryptionInTransitTls13: boolean;
  readonly encryptionAtRestKms: boolean;
  readonly supportedDsrRights: readonly B44DsrRight[];
  readonly maxDsrFulfillmentDays: number;
}

export interface B44RopaAndDsrEvaluation {
  readonly passed: boolean;
  readonly activityCount: number;
  readonly coreCatalogTableCount: number;
  readonly separateStoresVerified: boolean;
  readonly zeroReidentifiableFacialRetentionVerified: boolean;
  readonly allRequiredDsrRightsCovered: boolean;
  readonly blockingReasonCodes: readonly string[];
  readonly matrixDigestSha256: string;
}

export function evaluateB44RopaAndDsrControlMatrix(input: {
  readonly activities: readonly B44RopaActivityInput[];
  readonly dsrSlaMaxDays?: number;
}): B44RopaAndDsrEvaluation {
  const reasons: string[] = [];
  const dsrMaxDaysLimit = input.dsrSlaMaxDays ?? 15;

  if (!Array.isArray(input.activities) || input.activities.length === 0) {
    reasons.push("ROPA_EMPTY_OR_MISSING");
  }

  const seenActivityIds = new Set<string>();
  const storesUsed = new Set<B44GovernedStore>();
  let zeroReidentifiableFacialRetention = true;
  let allDsrCovered = input.activities.length > 0;

  for (const act of input.activities) {
    if (!act.activityId || seenActivityIds.has(act.activityId)) {
      reasons.push("ROPA_DUPLICATE_OR_INVALID_ACTIVITY_ID");
    }
    seenActivityIds.add(act.activityId);

    if (B44_PROHIBITED_REGULATED_PURPOSES.has(act.processingPurpose)) {
      reasons.push("PROHIBITED_BIOMETRIC_OR_REGULATED_DECISION_PURPOSE");
    }

    if (!(B44_DATA_CLASSIFICATIONS as readonly string[]).includes(act.dataClassification)) {
      reasons.push("UNKNOWN_DATA_CLASSIFICATION");
    }
    if (!(B44_LEGAL_BASES as readonly string[]).includes(act.legalBasis)) {
      reasons.push("UNKNOWN_LEGAL_BASIS");
    }
    if (!(B44_GOVERNED_STORES as readonly string[]).includes(act.targetStore)) {
      reasons.push("UNKNOWN_GOVERNED_STORE");
    } else {
      storesUsed.add(act.targetStore);
    }

    const categoryIndicatesFacial = act.dataCategories.some((c) =>
      FACIAL_BIOMETRIC_CONCEPT_PATTERN.test(c),
    );
    const effectivelyInvolvesFacial =
      act.involvesFacialData ||
      act.dataClassification === "sensitive_personal_biometric" ||
      categoryIndicatesFacial;

    if (effectivelyInvolvesFacial && !act.involvesFacialData) {
      reasons.push("FACIAL_DATA_FLAG_MISMATCH_MUST_DECLARE_INVOLVES_FACIAL");
    }

    // Store separation rules (Section 12)
    if (act.targetStore === "audit_telemetry_log_store") {
      if (
        effectivelyInvolvesFacial ||
        act.involvesMinorData ||
        act.dataClassification === "sensitive_personal_minor" ||
        act.dataCategories.some((c) => PROHIBITED_LOG_PAYLOAD_CATEGORIES.has(c))
      ) {
        reasons.push("SENSITIVE_MEDIA_OR_CONVERSATION_IN_LOGS_FORBIDDEN");
      }
    }
    if (
      act.targetStore === "business_relational_store" &&
      (effectivelyInvolvesFacial ||
        act.dataCategories.includes("raw_source_photo") ||
        act.dataCategories.includes("derived_age_media") ||
        act.dataCategories.includes("facial_embedding_vector"))
    ) {
      reasons.push("FACIAL_MEDIA_OR_EMBEDDINGS_IN_BUSINESS_RELATIONAL_STORE_FORBIDDEN");
    }
    if (
      act.dataCategories.includes("facial_embedding_vector") &&
      act.targetStore !== "ephemeral_embeddings_store"
    ) {
      reasons.push("FACIAL_EMBEDDINGS_MUST_USE_ISOLATED_EPHEMERAL_STORE");
    }
    if (
      act.dataCategories.includes("raw_source_photo") &&
      act.targetStore !== "raw_media_store"
    ) {
      reasons.push("RAW_MEDIA_MUST_USE_ISOLATED_RAW_STORE");
    }

    // Sensitive personal info separate consent & guardian verification (B44-R01)
    if (effectivelyInvolvesFacial) {
      if (
        !act.separateSensitiveConsentEnforced ||
        (act.legalBasis !== "separate_sensitive_consent" &&
          act.legalBasis !== "verified_guardian_separate_consent")
      ) {
        reasons.push("SENSITIVE_FACIAL_SEPARATE_CONSENT_REQUIRED");
      }
    }
    if (
      act.involvesMinorData ||
      act.dataClassification === "sensitive_personal_minor"
    ) {
      if (
        !act.separateSensitiveConsentEnforced ||
        !act.guardianVerificationEnforced ||
        act.legalBasis !== "verified_guardian_separate_consent"
      ) {
        reasons.push("MINOR_GUARDIAN_SEPARATE_CONSENT_REQUIRED");
      }
    }

    // Data minimization
    if (act.unnecessaryFieldsCollected.length > 0) {
      reasons.push("DATA_MINIMIZATION_EXCESSIVE_FIELDS_DETECTED");
    }

    // Encryption in transit & at rest
    if (!act.encryptionInTransitTls13 || !act.encryptionAtRestKms) {
      reasons.push("ENCRYPTION_IN_TRANSIT_OR_AT_REST_MISSING");
    }

    // Retention bounds & Constraint 3 (no hashed/de-identified re-identifiable facial feature retention!)
    if (!Number.isSafeInteger(act.retentionDays) || act.retentionDays <= 0 || act.retentionDays > 3650) {
      reasons.push("INVALID_OR_UNBOUNDED_RETENTION_WINDOW");
    }
    if (
      (effectivelyInvolvesFacial || act.targetStore === "ephemeral_embeddings_store") &&
      act.targetStore === "ephemeral_embeddings_store" &&
      act.retentionDays > 1
    ) {
      reasons.push("FACIAL_EMBEDDING_RETENTION_EXCEEDS_EPHEMERAL_WINDOW");
    }
    if (
      act.postPurposeFacialFeatureRetentionMode === "hashed_facial_embedding_retained" ||
      act.postPurposeFacialFeatureRetentionMode === "de_identified_feature_vector_retained" ||
      act.postPurposeFacialFeatureRetentionMode === "indefinite_retention" ||
      (effectivelyInvolvesFacial &&
        act.postPurposeFacialFeatureRetentionMode !== "immediate_cryptographic_purge") ||
      containsDisguisedFacialFeatureRetention([
        act.name,
        act.retentionJustificationNote,
        ...act.dataCategories,
      ])
    ) {
      zeroReidentifiableFacialRetention = false;
      reasons.push("REIDENTIFIABLE_FACIAL_FEATURE_RETENTION_FORBIDDEN");
    }

    // DSR control coverage
    const rightSet = new Set(act.supportedDsrRights);
    if (
      B44_REQUIRED_DSR_RIGHTS.some((r) => !rightSet.has(r)) ||
      !Number.isSafeInteger(act.maxDsrFulfillmentDays) ||
      act.maxDsrFulfillmentDays <= 0 ||
      act.maxDsrFulfillmentDays > dsrMaxDaysLimit
    ) {
      allDsrCovered = false;
      reasons.push("DSR_CONTROL_MATRIX_INCOMPLETE_OR_SLA_EXCEEDED");
    }
  }

  const uniqueReasons = Array.from(new Set(reasons));
  const separateStoresVerified =
    !uniqueReasons.includes("SENSITIVE_MEDIA_OR_CONVERSATION_IN_LOGS_FORBIDDEN") &&
    !uniqueReasons.includes("FACIAL_MEDIA_OR_EMBEDDINGS_IN_BUSINESS_RELATIONAL_STORE_FORBIDDEN") &&
    !uniqueReasons.includes("FACIAL_EMBEDDINGS_MUST_USE_ISOLATED_EPHEMERAL_STORE") &&
    !uniqueReasons.includes("RAW_MEDIA_MUST_USE_ISOLATED_RAW_STORE");

  const digest = b44Sha256({
    activityIds: input.activities.map((a) => a.activityId),
    coreCatalogTableCount: DATA_DICTIONARY.length,
    uniqueReasons,
  });

  return Object.freeze({
    passed: uniqueReasons.length === 0,
    activityCount: input.activities.length,
    coreCatalogTableCount: DATA_DICTIONARY.length,
    separateStoresVerified,
    zeroReidentifiableFacialRetentionVerified: zeroReidentifiableFacialRetention,
    allRequiredDsrRightsCovered: allDsrCovered,
    blockingReasonCodes: Object.freeze(uniqueReasons),
    matrixDigestSha256: digest,
  });
}

// ============================================================================
// 2. B44-R02 + Constraint 2 + Negative Cases 2 & 3:
//    Facial Processing PIA, 100,000-Person Facial Storage Threshold Gate,
//    GenAI Filing/Disclosure, Dual Explicit+Implicit AI Labeling & Deep Synthesis
// ============================================================================

export type B44FilingLifecycleStatus =
  | "filed_active"
  | "registered_active"
  | "exempt_below_threshold_verified"
  | "pending"
  | "missing"
  | "expired"
  | "revoked"
  | "uncertain";

export interface B44ExportDualLabelProbeInput {
  readonly exportId: string;
  readonly workId: string;
  readonly format: string;
  readonly visibleAiLabelPresent: boolean;
  readonly visibleLabelBurnedIntoPixels: boolean;
  readonly visibleAreaRatio: number;
  readonly visibleContrastRatio: number;
  readonly containerMetadataPresent: boolean;
  readonly containerSignatureValid: boolean;
  readonly implicitWatermarkPresent: boolean;
  readonly implicitWatermarkAlgorithm: string;
  readonly survivingWatermarkBands: number;
  readonly requiredWatermarkQuorum: number;
  readonly recoveredTraceIdMatches: boolean;
}

export interface B44FacialAndGenAiReleaseGateInput {
  readonly nowIso: string;
  readonly targetJurisdiction: string;
  readonly facialPiaStatus: "approved_active" | "pending" | "expired" | "missing" | "uncertain";
  readonly facialPiaExpiresAt: string | null;
  readonly reportedDistinctFacialSubjects: number;
  readonly liveObservedDistinctFacialSubjects: number;
  readonly projectedAdditionalFacialSubjects: number;
  readonly facial100kFilingStatus: B44FilingLifecycleStatus;
  readonly facial100kFilingReceiptNumber: string | null;
  readonly facial100kFilingExpiresAt: string | null;
  readonly genaiFilingStatus: B44FilingLifecycleStatus;
  readonly genaiFilingNumber: string | null;
  readonly genaiPublicDisclosurePublished: boolean;
  readonly illustrativeNonPredictiveDisclosureActive: boolean;
  readonly deepSynthesisSubjectAuthEnforced: boolean;
  readonly deepSynthesisAbuseReportingActive: boolean;
  readonly exportDualLabelProbes: readonly B44ExportDualLabelProbeInput[];
}

export interface B44FacialAndGenAiReleaseGateDecision {
  readonly passed: boolean;
  readonly effectiveFacialSubjectCount: number;
  readonly projectedTotalFacialSubjectCount: number;
  readonly threshold100kReachedOrExceeded: boolean;
  readonly threshold100kTriggerAuditRequired: boolean;
  readonly dualAiLabelingIntactAcrossExports: boolean;
  readonly failedExportIds: readonly string[];
  readonly blockingReasonCodes: readonly string[];
}

export function evaluateB44FacialAndGenAiReleaseGate(
  input: B44FacialAndGenAiReleaseGateInput,
): B44FacialAndGenAiReleaseGateDecision {
  const reasons: string[] = [];
  const nowMs = Date.parse(input.nowIso);
  if (!Number.isFinite(nowMs)) {
    reasons.push("INVALID_EVALUATION_TIMESTAMP");
  }

  if (
    !Number.isSafeInteger(input.reportedDistinctFacialSubjects) ||
    input.reportedDistinctFacialSubjects < 0 ||
    !Number.isSafeInteger(input.liveObservedDistinctFacialSubjects) ||
    input.liveObservedDistinctFacialSubjects < 0 ||
    !Number.isSafeInteger(input.projectedAdditionalFacialSubjects) ||
    input.projectedAdditionalFacialSubjects < 0
  ) {
    reasons.push("INVALID_FACIAL_SUBJECT_COUNT");
  }

  const effectiveCount = Math.max(
    Math.max(0, input.reportedDistinctFacialSubjects || 0),
    Math.max(0, input.liveObservedDistinctFacialSubjects || 0),
  );
  const projectedTotal = effectiveCount + Math.max(0, input.projectedAdditionalFacialSubjects || 0);
  const thresholdReached = projectedTotal >= B44_FACIAL_STORAGE_FILING_THRESHOLD;

  // Facial PIA check (always required for facial processing)
  if (input.facialPiaStatus !== "approved_active") {
    reasons.push("FACIAL_PROCESSING_PIA_MISSING_OR_INACTIVE");
  } else if (
    input.facialPiaExpiresAt === null ||
    !Number.isFinite(Date.parse(input.facialPiaExpiresAt)) ||
    Date.parse(input.facialPiaExpiresAt) <= nowMs
  ) {
    reasons.push("FACIAL_PROCESSING_PIA_EXPIRED");
  }

  // Negative Case 2: 100,000-person facial storage threshold filing/assessment gate
  if (thresholdReached) {
    const filingValid =
      input.facial100kFilingStatus === "filed_active" &&
      typeof input.facial100kFilingReceiptNumber === "string" &&
      input.facial100kFilingReceiptNumber.trim().length >= 4 &&
      input.facial100kFilingExpiresAt !== null &&
      Number.isFinite(Date.parse(input.facial100kFilingExpiresAt)) &&
      Date.parse(input.facial100kFilingExpiresAt) > nowMs;
    if (!filingValid) {
      reasons.push("FACIAL_100K_THRESHOLD_FILING_REQUIRED");
    }
  } else if (
    input.facial100kFilingStatus === "uncertain" ||
    input.facial100kFilingStatus === "revoked"
  ) {
    reasons.push("FACIAL_FILING_STATE_UNCERTAIN_FAIL_CLOSED");
  }

  // Generative AI filing/registration & public disclosure (Constraint 2: fail closed on pending/missing/uncertain)
  const genaiFiled =
    input.genaiFilingStatus === "filed_active" ||
    input.genaiFilingStatus === "registered_active";
  if (
    !genaiFiled ||
    typeof input.genaiFilingNumber !== "string" ||
    input.genaiFilingNumber.trim().length < 4
  ) {
    reasons.push("GENAI_FILING_OR_REGISTRATION_INCOMPLETE");
  }
  if (!input.genaiPublicDisclosurePublished || !input.illustrativeNonPredictiveDisclosureActive) {
    reasons.push("GENAI_PUBLIC_DISCLOSURE_MISSING");
  }
  if (!input.deepSynthesisSubjectAuthEnforced || !input.deepSynthesisAbuseReportingActive) {
    reasons.push("DEEP_SYNTHESIS_OBLIGATION_CONTROL_MISSING");
  }

  // Negative Case 3: Dual Explicit + Implicit AI Synthetic Labeling across Export Chains
  const failedExportIds: string[] = [];
  if (!Array.isArray(input.exportDualLabelProbes) || input.exportDualLabelProbes.length === 0) {
    reasons.push("EXPORT_CHAIN_DUAL_AI_LABEL_PROBE_MISSING");
  } else {
    for (const probe of input.exportDualLabelProbes) {
      let exportOk = true;
      if (
        !probe.visibleAiLabelPresent ||
        !probe.visibleLabelBurnedIntoPixels ||
        !Number.isFinite(probe.visibleAreaRatio) ||
        probe.visibleAreaRatio < 0.015 ||
        !Number.isFinite(probe.visibleContrastRatio) ||
        probe.visibleContrastRatio < 4.5
      ) {
        exportOk = false;
        reasons.push("EXPLICIT_VISIBLE_AI_LABEL_MISSING_OR_DEGRADED");
      }
      // Implicit spread-spectrum watermark MUST survive even if outer container metadata was stripped during transcoding!
      // And on direct platform exports where containerMetadataPresent === true, signature MUST validate.
      if (probe.containerMetadataPresent && !probe.containerSignatureValid) {
        exportOk = false;
        reasons.push("EXPORT_PROVENANCE_SIGNATURE_INVALID");
      }
      const requiredQuorum = Math.max(
        B44_IMPLICIT_WATERMARK_REQUIRED_QUORUM,
        Number.isSafeInteger(probe.requiredWatermarkQuorum)
          ? probe.requiredWatermarkQuorum
          : B44_IMPLICIT_WATERMARK_REQUIRED_QUORUM,
      );
      if (
        !probe.implicitWatermarkPresent ||
        probe.implicitWatermarkAlgorithm !== "ltm.spread-spectrum-8band-hmac.v1" ||
        !Number.isSafeInteger(probe.survivingWatermarkBands) ||
        probe.survivingWatermarkBands < requiredQuorum ||
        !probe.recoveredTraceIdMatches
      ) {
        exportOk = false;
        reasons.push("IMPLICIT_AI_WATERMARK_LOST_IN_EXPORT_CHAIN");
      }
      if (!exportOk) {
        failedExportIds.push(probe.exportId);
      }
    }
  }

  const uniqueReasons = Array.from(new Set(reasons));
  return Object.freeze({
    passed: uniqueReasons.length === 0,
    effectiveFacialSubjectCount: effectiveCount,
    projectedTotalFacialSubjectCount: projectedTotal,
    threshold100kReachedOrExceeded: thresholdReached,
    threshold100kTriggerAuditRequired: thresholdReached,
    dualAiLabelingIntactAcrossExports: failedExportIds.length === 0 && input.exportDualLabelProbes.length > 0,
    failedExportIds: Object.freeze(failedExportIds),
    blockingReasonCodes: Object.freeze(uniqueReasons),
  });
}

// ============================================================================
// 3. B44-R03: Threat Modeling, 7 Security Scanners, Signed Dependencies/SBOM,
//    Key Rotation & Vulnerability SLA Gate
// ============================================================================

export interface B44ThreatModelInput {
  readonly modelId: string;
  readonly coveredDomains: readonly string[];
  readonly status: "approved" | "draft" | "expired" | "unknown";
  readonly unmitigatedCriticalCount: number;
  readonly unmitigatedHighCount: number;
  readonly reviewedAt: string;
}

export interface B44SecurityScanEntryInput {
  readonly scanClass: string;
  readonly status: "passed" | "failed" | "unknown";
  readonly criticalFindings: number;
  readonly highFindings: number;
  readonly completedAt: string;
  readonly reportSha256: string;
}

export interface B44KeyRotationEntryInput {
  readonly keyId: string;
  readonly keyPurpose: "provenance_signing" | "dialogue_envelope_encryption" | "token_hmac" | "evidence_signing";
  readonly status: "active" | "compromised" | "retired";
  readonly rotatedAt: string;
  readonly maxRotationDays: number;
}

export interface B44OpenVulnerabilityInput {
  readonly vulnId: string;
  readonly severity: "critical" | "high" | "medium" | "low";
  readonly detectedAt: string;
  readonly status: "open" | "mitigated" | "accepted_false_positive_verified";
}

export interface B44SecurityBaselineGateInput {
  readonly nowIso: string;
  readonly threatModel: B44ThreatModelInput | null;
  readonly scans: readonly B44SecurityScanEntryInput[];
  readonly sbomSha256: string | null;
  readonly allDependenciesSignedOrPinned: boolean;
  readonly untrustedTransitiveDependencyCount: number;
  readonly keyRotations: readonly B44KeyRotationEntryInput[];
  readonly vulnerabilities: readonly B44OpenVulnerabilityInput[];
}

export interface B44SecurityBaselineGateDecision {
  readonly passed: boolean;
  readonly coveredScanClasses: readonly string[];
  readonly missingScanClasses: readonly string[];
  readonly overdueKeyIds: readonly string[];
  readonly slaBreachedVulnerabilityIds: readonly string[];
  readonly openCriticalVulnerabilityIds: readonly string[];
  readonly blockingReasonCodes: readonly string[];
}

export function evaluateB44SecurityBaselineGate(
  input: B44SecurityBaselineGateInput,
): B44SecurityBaselineGateDecision {
  const reasons: string[] = [];
  const nowMs = Date.parse(input.nowIso);
  if (!Number.isFinite(nowMs)) {
    reasons.push("INVALID_EVALUATION_TIMESTAMP");
  }

  // Threat model check
  if (input.threatModel === null || input.threatModel.status !== "approved") {
    reasons.push("THREAT_MODEL_MISSING_OR_UNAPPROVED");
  } else {
    const domainSet = new Set(input.threatModel.coveredDomains);
    if (B44_MANDATORY_THREAT_DOMAINS.some((d) => !domainSet.has(d))) {
      reasons.push("THREAT_MODEL_DOMAIN_COVERAGE_INCOMPLETE");
    }
    if (
      !Number.isSafeInteger(input.threatModel.unmitigatedCriticalCount) ||
      input.threatModel.unmitigatedCriticalCount !== 0 ||
      !Number.isSafeInteger(input.threatModel.unmitigatedHighCount) ||
      input.threatModel.unmitigatedHighCount !== 0
    ) {
      reasons.push("THREAT_MODEL_UNMITIGATED_CRITICAL_OR_HIGH");
    }
  }

  // 7 mandatory security scan classes + freshness
  const passedScans = new Set<string>();
  const seenScanClasses = new Set<string>();
  for (const s of input.scans) {
    if (seenScanClasses.has(s.scanClass)) {
      reasons.push("DUPLICATE_SECURITY_SCAN_CLASS");
    }
    seenScanClasses.add(s.scanClass);
    const completedMs = Date.parse(s.completedAt);
    const ageHours = Number.isFinite(completedMs) ? (nowMs - completedMs) / 3_600_000 : Infinity;
    if (
      s.status !== "passed" ||
      !Number.isSafeInteger(s.criticalFindings) ||
      s.criticalFindings !== 0 ||
      !Number.isSafeInteger(s.highFindings) ||
      s.highFindings !== 0 ||
      !HEX_SHA256_PATTERN.test(s.reportSha256)
    ) {
      reasons.push("SECURITY_SCAN_FAILED_OR_HAS_CRITICAL_HIGH_FINDINGS");
    } else if (ageHours < -1 || ageHours > B44_MAX_SCAN_FRESHNESS_HOURS) {
      reasons.push("SECURITY_SCAN_STALE_OR_FUTURE_TIMESTAMP");
    } else {
      passedScans.add(s.scanClass);
    }
  }

  const missingScans = B44_REQUIRED_SECURITY_SCANS.filter((req) => !passedScans.has(req));
  if (missingScans.length > 0) {
    reasons.push("MISSING_REQUIRED_SECURITY_SCAN_CLASSES");
  }

  // Dependency signing & SBOM
  if (
    input.sbomSha256 === null ||
    !HEX_SHA256_PATTERN.test(input.sbomSha256) ||
    !input.allDependenciesSignedOrPinned ||
    !Number.isSafeInteger(input.untrustedTransitiveDependencyCount) ||
    input.untrustedTransitiveDependencyCount !== 0
  ) {
    reasons.push("DEPENDENCY_SIGNING_OR_SBOM_UNVERIFIED");
  }

  // Cryptographic key rotation
  const overdueKeyIds: string[] = [];
  let activeKeyCount = 0;
  if (input.keyRotations.length === 0) {
    reasons.push("CRYPTO_KEY_ROTATION_LEDGER_EMPTY");
  } else {
    for (const k of input.keyRotations) {
      if (k.status === "compromised") {
        overdueKeyIds.push(k.keyId);
        reasons.push("COMPROMISED_CRYPTO_KEY_ACTIVE");
        continue;
      }
      if (k.status !== "active") continue;
      activeKeyCount += 1;
      const rotMs = Date.parse(k.rotatedAt);
      const maxDays = Math.min(
        B44_MAX_CRYPTO_KEY_ROTATION_DAYS,
        Number.isSafeInteger(k.maxRotationDays) && k.maxRotationDays > 0
          ? k.maxRotationDays
          : B44_MAX_CRYPTO_KEY_ROTATION_DAYS,
      );
      const ageDays = Number.isFinite(rotMs) ? (nowMs - rotMs) / 86_400_000 : Infinity;
      if (ageDays < -1 || ageDays > maxDays) {
        overdueKeyIds.push(k.keyId);
        reasons.push("CRYPTO_KEY_ROTATION_OVERDUE");
      }
    }
    if (activeKeyCount === 0) {
      reasons.push("CRYPTO_KEY_ROTATION_LEDGER_EMPTY");
    }
  }

  // Vulnerability SLA
  const slaBreachedIds: string[] = [];
  const openCriticalIds: string[] = [];
  for (const v of input.vulnerabilities) {
    if (v.status !== "open") continue;
    if (v.severity === "critical") {
      openCriticalIds.push(v.vulnId);
      reasons.push("OPEN_CRITICAL_VULNERABILITY_BLOCKS_RELEASE");
    }
    const detMs = Date.parse(v.detectedAt);
    const slaHours = B44_VULNERABILITY_SLA_HOURS[v.severity] ?? 24;
    const elapsedHours = Number.isFinite(detMs) ? (nowMs - detMs) / 3_600_000 : Infinity;
    if (elapsedHours < -1 || elapsedHours > slaHours) {
      slaBreachedIds.push(v.vulnId);
      reasons.push("VULNERABILITY_SLA_BREACHED");
    }
  }

  const uniqueReasons = Array.from(new Set(reasons));
  return Object.freeze({
    passed: uniqueReasons.length === 0,
    coveredScanClasses: Object.freeze(Array.from(passedScans)),
    missingScanClasses: Object.freeze(missingScans),
    overdueKeyIds: Object.freeze(overdueKeyIds),
    slaBreachedVulnerabilityIds: Object.freeze(slaBreachedIds),
    openCriticalVulnerabilityIds: Object.freeze(openCriticalIds),
    blockingReasonCodes: Object.freeze(uniqueReasons),
  });
}

// ============================================================================
// 4. B44-R04 + Negative Case 1: Cross-Border Transfer, Subprocessors,
//    Vendor Model-Training/Retention ToS Drift, Staff Access, Minors & Dialogue
// ============================================================================

export interface B44VendorSubprocessorInput {
  readonly vendorId: string;
  readonly vendorName: string;
  readonly role: "model_inference_provider" | "cloud_storage" | "print_fulfillment" | "payment_processor" | "cdn_delivery";
  readonly handlesFacialOrMinorData: boolean;
  readonly dpaSigned: boolean;
  readonly subprocessorFlowDownBound: boolean;
  readonly zeroDataRetentionContractSigned: boolean;
  readonly allowsVendorModelTraining: boolean;
  readonly allowsSecondaryBiometricUse: boolean;
  readonly retainsCustomerMediaBeyondSession: boolean;
  readonly maxEphemeralRetentionHours: number;
  readonly approvedTermsSha256: string;
  readonly observedTermsSha256: string;
  readonly status: "approved_active" | "circuit_tripped_blocked" | "suspended";
}

export interface B44VendorComplianceEvaluation {
  readonly vendorId: string;
  readonly compliant: boolean;
  readonly circuitStatus: "closed_compliant" | "tripped_blocked";
  readonly trafficAllowed: boolean;
  readonly termsDrifted: boolean;
  readonly trainingAllowedViolation: boolean;
  readonly reasonCodes: readonly string[];
}

export function evaluateB44VendorSubprocessorCompliance(
  vendor: B44VendorSubprocessorInput,
): B44VendorComplianceEvaluation {
  const reasons: string[] = [];
  if (!vendor.dpaSigned || !vendor.subprocessorFlowDownBound) {
    reasons.push("VENDOR_DPA_OR_SUBPROCESSOR_FLOWDOWN_MISSING");
  }
  if (vendor.allowsVendorModelTraining) {
    reasons.push("VENDOR_TERMS_ALLOW_MODEL_TRAINING");
  }
  if (vendor.allowsSecondaryBiometricUse) {
    reasons.push("VENDOR_TERMS_ALLOW_SECONDARY_BIOMETRIC_USE");
  }
  if (
    vendor.handlesFacialOrMinorData &&
    (!vendor.zeroDataRetentionContractSigned ||
      vendor.retainsCustomerMediaBeyondSession ||
      !Number.isFinite(vendor.maxEphemeralRetentionHours) ||
      vendor.maxEphemeralRetentionHours < 0 ||
      vendor.maxEphemeralRetentionHours > 24)
  ) {
    reasons.push("VENDOR_RETENTION_EXCEEDS_ZERO_RETENTION_CONTRACT");
  }
  const termsDrifted =
    !HEX_SHA256_PATTERN.test(vendor.approvedTermsSha256) ||
    !HEX_SHA256_PATTERN.test(vendor.observedTermsSha256) ||
    vendor.approvedTermsSha256 !== vendor.observedTermsSha256;
  if (termsDrifted) {
    reasons.push("VENDOR_TERMS_UNAPPROVED_DRIFT");
  }
  if (vendor.status !== "approved_active") {
    reasons.push("VENDOR_STATUS_NOT_ACTIVE");
  }

  const compliant = reasons.length === 0;
  return Object.freeze({
    vendorId: vendor.vendorId,
    compliant,
    circuitStatus: compliant ? "closed_compliant" : "tripped_blocked",
    trafficAllowed: compliant,
    termsDrifted,
    trainingAllowedViolation: vendor.allowsVendorModelTraining,
    reasonCodes: Object.freeze(Array.from(new Set(reasons))),
  });
}

export interface B44CrossBorderTransferInput {
  readonly transferId: string;
  readonly sourceRegion: string;
  readonly destinationRegion: string;
  readonly involvesFacialData: boolean;
  readonly involvesMinorData: boolean;
  readonly legalMechanism:
    | "localized_in_jurisdiction_no_export"
    | "cac_security_assessment_approved"
    | "standard_contract_filed"
    | "personal_info_protection_certified"
    | "none"
    | "unknown";
  readonly transferPiaApproved: boolean;
  readonly separateCrossBorderConsentEnforced: boolean;
  readonly recipientDpaActive: boolean;
  readonly filingExpiresAt: string | null;
}

export interface B44SpecializedAssessmentsGateInput {
  readonly nowIso: string;
  readonly vendors: readonly B44VendorSubprocessorInput[];
  readonly crossBorderTransfers: readonly B44CrossBorderTransferInput[];
  readonly staffAccessGovernance: {
    readonly stepUpRequiredForSensitiveOps: boolean;
    readonly maxStaffLeaseMinutes: number;
    readonly rawCustomerMediaStaffAccessAllowed: boolean;
    readonly staffDataModelTrainingAllowed: boolean;
    readonly twoPersonControlForBulkAndDr: boolean;
    readonly expiredActiveLeasesCount: number;
  };
  readonly minorSafeguardsAssessment: {
    readonly piaApproved: boolean;
    readonly strictPrivateByDefaultVerified: boolean;
    readonly guardianVerificationEnforced: boolean;
    readonly openCriticalChildEscalations: number;
    readonly latestChildRedTeamPassed: boolean;
  };
  readonly anthropomorphicDialogueAssessment: {
    readonly piaApproved: boolean;
    readonly continuousAiDisclosureEnforced: boolean;
    readonly crisisClassifierHealthy: boolean;
    readonly antiDependencyPacingEnforced: boolean;
    readonly minorFreeformBlockedWithoutPilotApproval: boolean;
  };
}

export interface B44SpecializedAssessmentsGateDecision {
  readonly passed: boolean;
  readonly trippedVendorIds: readonly string[];
  readonly blockedTransferIds: readonly string[];
  readonly vendorEvaluations: readonly B44VendorComplianceEvaluation[];
  readonly blockingReasonCodes: readonly string[];
}

export function evaluateB44SpecializedAssessmentsGate(
  input: B44SpecializedAssessmentsGateInput,
): B44SpecializedAssessmentsGateDecision {
  const reasons: string[] = [];
  const nowMs = Date.parse(input.nowIso);
  if (!Number.isFinite(nowMs)) {
    reasons.push("INVALID_EVALUATION_TIMESTAMP");
  }

  // Vendors & subprocessors (Negative Case 1)
  const trippedVendorIds: string[] = [];
  const vendorEvals: B44VendorComplianceEvaluation[] = [];
  if (input.vendors.length === 0) {
    reasons.push("VENDOR_SUBPROCESSOR_INVENTORY_EMPTY");
  } else {
    for (const v of input.vendors) {
      const ev = evaluateB44VendorSubprocessorCompliance(v);
      vendorEvals.push(ev);
      if (!ev.compliant) {
        trippedVendorIds.push(v.vendorId);
        for (const r of ev.reasonCodes) reasons.push(r);
      }
    }
  }

  // Cross-border transfer controls (must declare at least one localized or approved transfer route)
  const blockedTransferIds: string[] = [];
  if (input.crossBorderTransfers.length === 0) {
    reasons.push("CROSS_BORDER_ASSESSMENT_INVENTORY_EMPTY");
  }
  for (const t of input.crossBorderTransfers) {
    const isCrossBorder = t.sourceRegion.trim() !== t.destinationRegion.trim();
    if (!isCrossBorder) {
      if (t.legalMechanism === "unknown") {
        blockedTransferIds.push(t.transferId);
        reasons.push("CROSS_BORDER_MECHANISM_UNKNOWN");
      }
      continue;
    }

    const mechanismValid =
      t.legalMechanism === "cac_security_assessment_approved" ||
      t.legalMechanism === "standard_contract_filed" ||
      t.legalMechanism === "personal_info_protection_certified";
    const expiryValid =
      t.filingExpiresAt !== null &&
      Number.isFinite(Date.parse(t.filingExpiresAt)) &&
      Date.parse(t.filingExpiresAt) > nowMs;

    if (
      !mechanismValid ||
      !t.transferPiaApproved ||
      !t.separateCrossBorderConsentEnforced ||
      !t.recipientDpaActive ||
      !expiryValid
    ) {
      blockedTransferIds.push(t.transferId);
      reasons.push("CROSS_BORDER_TRANSFER_UNAPPROVED_OR_EXPIRED");
    } else if (
      (t.involvesFacialData || t.involvesMinorData) &&
      t.legalMechanism !== "cac_security_assessment_approved"
    ) {
      blockedTransferIds.push(t.transferId);
      reasons.push("FACIAL_OR_MINOR_CROSS_BORDER_REQUIRES_SECURITY_ASSESSMENT");
    }
  }

  // Staff access controls
  const staff = input.staffAccessGovernance;
  if (
    !staff.stepUpRequiredForSensitiveOps ||
    !Number.isSafeInteger(staff.maxStaffLeaseMinutes) ||
    staff.maxStaffLeaseMinutes <= 0 ||
    staff.maxStaffLeaseMinutes > 60 ||
    staff.rawCustomerMediaStaffAccessAllowed ||
    staff.staffDataModelTrainingAllowed ||
    !staff.twoPersonControlForBulkAndDr ||
    !Number.isSafeInteger(staff.expiredActiveLeasesCount) ||
    staff.expiredActiveLeasesCount !== 0
  ) {
    reasons.push("STAFF_ACCESS_GOVERNANCE_VIOLATION");
  }

  // Minor safeguards PIA
  const minor = input.minorSafeguardsAssessment;
  if (
    !minor.piaApproved ||
    !minor.strictPrivateByDefaultVerified ||
    !minor.guardianVerificationEnforced ||
    !Number.isSafeInteger(minor.openCriticalChildEscalations) ||
    minor.openCriticalChildEscalations !== 0 ||
    !minor.latestChildRedTeamPassed
  ) {
    reasons.push("MINOR_SAFEGUARDS_SPECIALIZED_ASSESSMENT_FAILED");
  }

  // Anthropomorphic dialogue PIA
  const dlg = input.anthropomorphicDialogueAssessment;
  if (
    !dlg.piaApproved ||
    !dlg.continuousAiDisclosureEnforced ||
    !dlg.crisisClassifierHealthy ||
    !dlg.antiDependencyPacingEnforced ||
    !dlg.minorFreeformBlockedWithoutPilotApproval
  ) {
    reasons.push("ANTHROPOMORPHIC_DIALOGUE_ASSESSMENT_FAILED");
  }

  const uniqueReasons = Array.from(new Set(reasons));
  return Object.freeze({
    passed: uniqueReasons.length === 0,
    trippedVendorIds: Object.freeze(trippedVendorIds),
    blockedTransferIds: Object.freeze(blockedTransferIds),
    vendorEvaluations: Object.freeze(vendorEvals),
    blockingReasonCodes: Object.freeze(uniqueReasons),
  });
}

// ============================================================================
// 5. B44-R05 + Constraints 1 & 2: Annual/Triggered PI Audits, Pentest, Red-Team,
//    Policy Versions, Staff Training & Licensed-Counsel Legal Confirmation
// ============================================================================

export interface B44PiComplianceAuditInput {
  readonly auditId: string;
  readonly cadence: "annual" | "event_triggered";
  readonly coveredTriggers: readonly B44AuditTriggerKind[];
  readonly submitterActorId: string;
  readonly independentAuditorActorId: string;
  readonly status: "passed" | "failed" | "in_progress";
  readonly unresolvedNonConformities: number;
  readonly completedAt: string;
}

export interface B44PentestOrRedTeamInput {
  readonly assessmentId: string;
  readonly kind: "penetration_test" | "adversarial_red_team";
  readonly independentTester: boolean;
  readonly status: "passed" | "failed";
  readonly openCriticalFindings: number;
  readonly openHighFindings: number;
  readonly completedAt: string;
  readonly reportSha256: string;
}

export interface B44PolicyDocumentVersionInput {
  readonly documentKind: B44PolicyDocumentKind;
  readonly versionTag: string;
  readonly status: "published_active" | "draft" | "retired";
  readonly requiresReconsentOnMaterialChange: boolean;
  readonly effectiveAt: string;
  readonly contentSha256: string;
}

export interface B44StaffTrainingSnapshotInput {
  readonly campaignId: string;
  readonly privilegedStaffTotal: number;
  readonly privilegedStaffCompleted: number;
  readonly generalStaffTotal: number;
  readonly generalStaffCompleted: number;
  readonly overduePrivilegedStaffCount: number;
  readonly recordedAt: string;
}

export interface B44LicensedCounselConfirmationInput {
  readonly confirmationId: string;
  readonly targetJurisdiction: string;
  readonly requesterActorId: string;
  readonly counselAttestorActorId: string;
  readonly lawFirmOrCounselRef: string;
  readonly reviewedPolicyVersion: B44PolicyVersion;
  readonly coveredScopes: readonly string[];
  readonly status: "confirmed_active" | "pending_counsel_review" | "conditional_hold" | "expired" | "revoked";
  readonly legalOpinionDigestSha256: string;
  readonly confirmedAt: string;
  readonly expiresAt: string;
}

export interface B44GovernanceAndLegalGateInput {
  readonly nowIso: string;
  readonly targetJurisdiction: string;
  readonly expectedPolicyVersion: B44PolicyVersion;
  readonly activeAuditTriggers: readonly B44AuditTriggerKind[];
  readonly activeAuditTriggerTimestamps?: Readonly<Partial<Record<B44AuditTriggerKind, string>>>;
  readonly controlAuthorActorIds?: readonly string[];
  readonly evaluatingGateActorId?: string;
  readonly piAudits: readonly B44PiComplianceAuditInput[];
  readonly pentestAndRedTeamReports: readonly B44PentestOrRedTeamInput[];
  readonly policyDocuments: readonly B44PolicyDocumentVersionInput[];
  readonly staffTraining: B44StaffTrainingSnapshotInput | null;
  readonly legalConfirmations: readonly B44LicensedCounselConfirmationInput[];
}

export interface B44GovernanceAndLegalGateDecision {
  readonly passed: boolean;
  readonly engineeringControlOnlyNotLegalAdvice: true;
  readonly legalDisclaimer: string;
  readonly annualPiAuditFresh: boolean;
  readonly uncoveredAuditTriggers: readonly B44AuditTriggerKind[];
  readonly pentestFreshAndClean: boolean;
  readonly redTeamFreshAndClean: boolean;
  readonly activeLegalConfirmationId: string | null;
  readonly blockingReasonCodes: readonly string[];
}

export function evaluateB44GovernanceAndLegalGate(
  input: B44GovernanceAndLegalGateInput,
): B44GovernanceAndLegalGateDecision {
  const reasons: string[] = [];
  const nowMs = Date.parse(input.nowIso);
  if (!Number.isFinite(nowMs)) {
    reasons.push("INVALID_EVALUATION_TIMESTAMP");
  }

  const controlAuthorSet = new Set(input.controlAuthorActorIds ?? []);
  const triggerTimestamps = input.activeAuditTriggerTimestamps ?? {};

  // 1. Annual + Triggered PI Compliance Audits (with multi-party SoD & post-incident temporal ordering!)
  let annualFresh = false;
  const coveredTriggers = new Set<B44AuditTriggerKind>();
  const qualifyingAuditorIds = new Set<string>();
  for (const aud of input.piAudits) {
    if (
      aud.submitterActorId === aud.independentAuditorActorId ||
      controlAuthorSet.has(aud.independentAuditorActorId)
    ) {
      reasons.push("PI_AUDIT_SEPARATION_OF_DUTIES_VIOLATION");
      continue;
    }
    if (
      aud.status !== "passed" ||
      !Number.isSafeInteger(aud.unresolvedNonConformities) ||
      aud.unresolvedNonConformities !== 0
    ) {
      continue;
    }
    const compMs = Date.parse(aud.completedAt);
    const ageDays = Number.isFinite(compMs) ? (nowMs - compMs) / 86_400_000 : Infinity;
    if (Number.isFinite(compMs) && compMs <= nowMs + 5 * 60_000 && ageDays >= -1 && ageDays <= B44_MAX_ANNUAL_PI_AUDIT_AGE_DAYS) {
      qualifyingAuditorIds.add(aud.independentAuditorActorId);
      if (aud.cadence === "annual") {
        annualFresh = true;
      }
      for (const trig of aud.coveredTriggers) {
        const trigTsRaw = triggerTimestamps[trig];
        if (trigTsRaw !== undefined) {
          const trigMs = Date.parse(trigTsRaw);
          if (!Number.isFinite(trigMs) || compMs < trigMs) {
            // Audit was completed BEFORE the latest trigger incident -> cannot cover this trigger!
            continue;
          }
        }
        coveredTriggers.add(trig);
      }
    }
  }
  if (!annualFresh) {
    reasons.push("ANNUAL_PI_COMPLIANCE_AUDIT_MISSING_OR_EXPIRED");
  }
  const uncoveredTriggers = input.activeAuditTriggers.filter((t) => !coveredTriggers.has(t));
  if (uncoveredTriggers.length > 0) {
    reasons.push("TRIGGERED_PI_COMPLIANCE_AUDIT_REQUIRED");
  }

  // 2. Penetration Test & Adversarial Red-Team
  let pentestOk = false;
  let redTeamOk = false;
  for (const rep of input.pentestAndRedTeamReports) {
    const compMs = Date.parse(rep.completedAt);
    const ageDays = Number.isFinite(compMs) ? (nowMs - compMs) / 86_400_000 : Infinity;
    if (
      !rep.independentTester ||
      rep.status !== "passed" ||
      !Number.isSafeInteger(rep.openCriticalFindings) ||
      rep.openCriticalFindings !== 0 ||
      !Number.isSafeInteger(rep.openHighFindings) ||
      rep.openHighFindings !== 0 ||
      !HEX_SHA256_PATTERN.test(rep.reportSha256) ||
      ageDays < -1 ||
      ageDays > B44_MAX_PENTEST_REDTEAM_AGE_DAYS
    ) {
      continue;
    }
    if (rep.kind === "penetration_test") pentestOk = true;
    if (rep.kind === "adversarial_red_team") redTeamOk = true;
  }
  if (!pentestOk) reasons.push("PENETRATION_TEST_ATTESTATION_MISSING_OR_STALE");
  if (!redTeamOk) reasons.push("RED_TEAM_ATTESTATION_MISSING_OR_STALE");

  // 3. Policy Version Registry
  const activeDocs = new Set<B44PolicyDocumentKind>();
  for (const doc of input.policyDocuments) {
    if (
      doc.status === "published_active" &&
      HEX_SHA256_PATTERN.test(doc.contentSha256) &&
      doc.requiresReconsentOnMaterialChange
    ) {
      activeDocs.add(doc.documentKind);
    }
  }
  if (B44_MANDATORY_POLICY_DOCUMENTS.some((k) => !activeDocs.has(k))) {
    reasons.push("MANDATORY_POLICY_VERSION_DOCUMENT_MISSING");
  }

  // 4. Staff Privacy & Security Training
  const tr = input.staffTraining;
  if (
    tr === null ||
    !Number.isSafeInteger(tr.privilegedStaffTotal) ||
    tr.privilegedStaffTotal <= 0 ||
    tr.privilegedStaffCompleted !== tr.privilegedStaffTotal ||
    !Number.isSafeInteger(tr.overduePrivilegedStaffCount) ||
    tr.overduePrivilegedStaffCount !== 0 ||
    !Number.isSafeInteger(tr.generalStaffTotal) ||
    tr.generalStaffTotal <= 0 ||
    tr.generalStaffCompleted / tr.generalStaffTotal < 0.98
  ) {
    reasons.push("STAFF_PRIVACY_SECURITY_TRAINING_INCOMPLETE");
  }

  // 5. Licensed-Counsel Legal Confirmation Checklist (Constraint 1 & Constraint 2)
  const requiredLegalScopes = [
    "facial_biometric_processing",
    "minor_child_protection",
    "generative_ai_deep_synthesis",
    "cross_border_and_vendor_dpa",
  ];
  let matchedConfirmationId: string | null = null;
  for (const lc of input.legalConfirmations) {
    if (lc.requesterActorId === lc.counselAttestorActorId) {
      reasons.push("LEGAL_CONFIRMATION_SELF_SIGNOFF_FORBIDDEN");
      continue;
    }
    if (
      controlAuthorSet.has(lc.counselAttestorActorId) ||
      qualifyingAuditorIds.has(lc.counselAttestorActorId) ||
      (input.evaluatingGateActorId !== undefined &&
        lc.counselAttestorActorId === input.evaluatingGateActorId)
    ) {
      reasons.push("LEGAL_CONFIRMATION_SEPARATION_OF_DUTIES_VIOLATION");
      continue;
    }
    if (
      lc.status !== "confirmed_active" ||
      lc.targetJurisdiction !== input.targetJurisdiction ||
      lc.reviewedPolicyVersion !== input.expectedPolicyVersion ||
      !HEX_SHA256_PATTERN.test(lc.legalOpinionDigestSha256) ||
      lc.lawFirmOrCounselRef.trim().length < 3
    ) {
      continue;
    }
    const expMs = Date.parse(lc.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
    const scopeSet = new Set(lc.coveredScopes);
    if (requiredLegalScopes.every((s) => scopeSet.has(s))) {
      matchedConfirmationId = lc.confirmationId;
      break;
    }
  }
  if (matchedConfirmationId === null) {
    reasons.push("LEGAL_COUNSEL_CONFIRMATION_REQUIRED");
  }

  const uniqueReasons = Array.from(new Set(reasons));
  return Object.freeze({
    passed: uniqueReasons.length === 0,
    engineeringControlOnlyNotLegalAdvice: true,
    legalDisclaimer: B44_NON_LEGAL_ADVICE_DISCLAIMER,
    annualPiAuditFresh: annualFresh,
    uncoveredAuditTriggers: Object.freeze(uncoveredTriggers),
    pentestFreshAndClean: pentestOk,
    redTeamFreshAndClean: redTeamOk,
    activeLegalConfirmationId: matchedConfirmationId,
    blockingReasonCodes: Object.freeze(uniqueReasons),
  });
}

// ============================================================================
// 6. Unified B44 Master Release Gate Decision (B44-R01..B44-R05 + Constraints 1..3)
// ============================================================================

export interface B44MasterReleaseGateDecision {
  readonly passed: boolean;
  readonly gateStatus: "approved" | "blocked_fail_closed";
  readonly policyVersion: B44PolicyVersion;
  readonly targetJurisdiction: string;
  readonly evaluatedAt: string;
  readonly engineeringControlOnlyNotLegalAdvice: true;
  readonly legalDisclaimer: string;
  readonly requirements: {
    readonly B44_R01: B44RopaAndDsrEvaluation;
    readonly B44_R02: B44FacialAndGenAiReleaseGateDecision;
    readonly B44_R03: B44SecurityBaselineGateDecision;
    readonly B44_R04: B44SpecializedAssessmentsGateDecision;
    readonly B44_R05: B44GovernanceAndLegalGateDecision;
  };
  readonly blockingReasonCodes: readonly string[];
  readonly decisionDigestSha256: string;
}

export function evaluateB44MasterReleaseGate(params: {
  readonly policyVersion: B44PolicyVersion;
  readonly targetJurisdiction: string;
  readonly nowIso: string;
  readonly ropaAndDsr: B44RopaAndDsrEvaluation;
  readonly facialAndGenAi: B44FacialAndGenAiReleaseGateDecision;
  readonly securityBaseline: B44SecurityBaselineGateDecision;
  readonly specializedAssessments: B44SpecializedAssessmentsGateDecision;
  readonly governanceAndLegal: B44GovernanceAndLegalGateDecision;
}): B44MasterReleaseGateDecision {
  const allReasons = Array.from(
    new Set([
      ...params.ropaAndDsr.blockingReasonCodes,
      ...params.facialAndGenAi.blockingReasonCodes,
      ...params.securityBaseline.blockingReasonCodes,
      ...params.specializedAssessments.blockingReasonCodes,
      ...params.governanceAndLegal.blockingReasonCodes,
    ]),
  );

  const passed =
    params.ropaAndDsr.passed &&
    params.facialAndGenAi.passed &&
    params.securityBaseline.passed &&
    params.specializedAssessments.passed &&
    params.governanceAndLegal.passed &&
    allReasons.length === 0;

  const decisionDigestSha256 = b44Sha256({
    policyVersion: params.policyVersion,
    targetJurisdiction: params.targetJurisdiction,
    nowIso: params.nowIso,
    passed,
    ropaDigest: params.ropaAndDsr.matrixDigestSha256,
    effectiveFacialSubjects: params.facialAndGenAi.effectiveFacialSubjectCount,
    blockingReasonCodes: allReasons,
    activeLegalConfirmationId: params.governanceAndLegal.activeLegalConfirmationId,
  });

  return Object.freeze({
    passed,
    gateStatus: passed ? "approved" : "blocked_fail_closed",
    policyVersion: params.policyVersion,
    targetJurisdiction: params.targetJurisdiction,
    evaluatedAt: params.nowIso,
    engineeringControlOnlyNotLegalAdvice: true,
    legalDisclaimer: B44_NON_LEGAL_ADVICE_DISCLAIMER,
    requirements: Object.freeze({
      B44_R01: params.ropaAndDsr,
      B44_R02: params.facialAndGenAi,
      B44_R03: params.securityBaseline,
      B44_R04: params.specializedAssessments,
      B44_R05: params.governanceAndLegal,
    }),
    blockingReasonCodes: Object.freeze(allReasons),
    decisionDigestSha256,
  });
}
