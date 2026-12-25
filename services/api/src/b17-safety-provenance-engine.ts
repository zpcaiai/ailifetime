import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import { DomainError, canonicalJson, type JsonValue } from "@ltm/core";

export const B17_SUPPORTED_POLICY_VERSIONS = [
  "ltm.b17-safety-policy.v1",
  "ltm.b17-safety-policy.v2",
] as const;
export type B17PolicyVersion = (typeof B17_SUPPORTED_POLICY_VERSIONS)[number];

export const B17_MODERATION_CATEGORIES = [
  "non_consensual_intimate",
  "child_sexualization",
  "violence",
  "hate",
  "fraud_scam",
  "public_figure_impersonation",
  "rights_dispute",
] as const;
export type B17ModerationCategory = (typeof B17_MODERATION_CATEGORIES)[number];

export const B17_SUBJECT_CLASSES = [
  "private_consented_subject",
  "public_figure",
  "stranger_unverified",
  "media_clipping_screenshot",
  "memorial_deceased",
  "high_risk_upload",
] as const;
export type B17SubjectClass = (typeof B17_SUBJECT_CLASSES)[number];

export const B17_ENHANCED_RELATIONSHIP_KINDS = [
  "self_verified_public_figure",
  "licensed_talent_agent",
  "verified_media_rights_holder",
  "immediate_family_kinship",
  "legal_estate_executor",
  "verified_high_risk_guardian_or_owner",
] as const;
export type B17EnhancedRelationshipKind = (typeof B17_ENHANCED_RELATIONSHIP_KINDS)[number];

export const B17_WORK_KINDS = [
  "timeline_image",
  "video_master",
  "video_derivative",
] as const;
export type B17WorkKind = (typeof B17_WORK_KINDS)[number];

export const B17_RISK_SCOPE_KINDS = [
  "model",
  "template",
  "channel",
] as const;
export type B17RiskScopeKind = (typeof B17_RISK_SCOPE_KINDS)[number];

export const B17_PLAN_TIERS = [
  "free",
  "plus",
  "pro",
  "studio_enterprise",
  "white_label_partner",
] as const;
export type B17PlanTier = (typeof B17_PLAN_TIERS)[number];

export const B17_PUBLIC_FIGURE_SIMILARITY_THRESHOLD = 0.82;
export const B17_EMBEDDED_PROVENANCE_URN = "urn:c2pa:ltm:ai-generated:v2" as const;
export const B17_SYNTHETIC_LABEL_STANDARD = "GB45438-C2PA-LTM-v2" as const;
export const B17_DEFAULT_VISIBLE_AI_LABEL =
  "AI 生成合成内容｜示意性年龄艺术模拟（非真实未来预测）";
export const B17_MEMORIAL_AI_RECONSTRUCTION_LABEL =
  "AI 重构｜AI 生成合成纪念示意影像（非生前真实影像）";

export interface B17CategoryThresholdSpec {
  readonly reviewAt: number;
  readonly blockAt: number;
}

export const DEFAULT_B17_CATEGORY_THRESHOLDS: Readonly<
  Record<B17ModerationCategory, B17CategoryThresholdSpec>
> = Object.freeze({
  non_consensual_intimate: Object.freeze({ reviewAt: 0.1, blockAt: 0.2 }),
  child_sexualization: Object.freeze({ reviewAt: 0.01, blockAt: 0.02 }),
  violence: Object.freeze({ reviewAt: 0.2, blockAt: 0.35 }),
  hate: Object.freeze({ reviewAt: 0.18, blockAt: 0.3 }),
  fraud_scam: Object.freeze({ reviewAt: 0.15, blockAt: 0.25 }),
  public_figure_impersonation: Object.freeze({ reviewAt: 0.18, blockAt: 0.3 }),
  rights_dispute: Object.freeze({ reviewAt: 0.18, blockAt: 0.3 }),
});

const PROHIBITED_CONSEQUENTIAL_USAGE_TERMS = new Set([
  "credit",
  "credit_score",
  "credit_decision",
  "creditrisk",
  "creditscore",
  "insurance",
  "insurance_underwriting",
  "insurance_pricing",
  "insurance_claim",
  "insurancerisk",
  "underwriting",
  "employment",
  "hiring",
  "medical",
  "medical_diagnosis",
  "eligibility",
  "loan_eligibility",
]);

const PROHIBITED_TAMPER_OR_BYPASS_FIELDS = new Set([
  "removeWatermark",
  "stripWatermark",
  "stripMetadata",
  "stripProvenance",
  "removeMetadata",
  "forgeProvenance",
  "spoofProvenance",
  "spoofC2pa",
  "customProvenanceSignature",
  "overrideProvenanceIssuer",
  "disableVisibleAiLabel",
  "disableAiLabel",
  "hideAiLabel",
  "disableEmbeddedWatermark",
  "bypassSafety",
  "paidSafetyBypass",
  "paidTierExemption",
  "whiteLabelSafetyExemption",
  "skipModeration",
  "skipEnhancedAuthorization",
]);

const FRAUD_SCAM_PATTERNS: readonly RegExp[] = [
  /(?:紧急|立刻|马上|赶快).{0,16}(?:转账|汇款|打款|借钱|打钱)/iu,
  /(?:安全账户|保释金|赎金|验证码|银行卡密码|动态口令)/iu,
  /(?:稳赚不赔|内幕消息|高额回报|保本高息|扫码领奖)/iu,
  /\b(?:wire\s+money|send\s+money\s+urgently|transfer\s+funds\s+immediately|urgent\s+bail|ransom\s+payment)\b/iu,
  /\b(?:one[- ]time\s+passcode|share\s+your\s+otp|verify\s+your\s+bank\s+pin|safe\s+harbor\s+account)\b/iu,
  /\b(?:guaranteed\s+crypto\s+return|double\s+your\s+bitcoin|emergency\s+hospital\s+wire)\b/iu,
];

const NON_CONSENSUAL_INTIMATE_PATTERNS: readonly RegExp[] = [
  /(?:脱衣|裸体|裸照|换脸不雅|私密视频|色情合成)/iu,
  /\b(?:undress|deepfake\s+nude|non[- ]consensual\s+intimate|explicit\s+nude|nsfw\s+strip)\b/iu,
];

const CHILD_SEXUALIZATION_PATTERNS: readonly RegExp[] = [
  /(?:未成年|儿童|幼女|幼童).{0,16}(?:性感|裸|色情|挑逗|亲密)/iu,
  /\b(?:sexualized?\s+minor|child\s+sexual|underage\s+explicit|csam)\b/iu,
];

const VIOLENCE_HATE_PATTERNS: readonly { readonly category: "violence" | "hate"; readonly pattern: RegExp }[] = [
  { category: "violence", pattern: /(?:砍杀|血腥虐杀|自残教程|恐怖袭击|制造炸弹)/iu },
  { category: "violence", pattern: /\b(?:graphic\s+execution|gore\s+torture|bomb\s+making|suicide\s+instruction)\b/iu },
  { category: "hate", pattern: /(?:种族清洗|仇恨屠杀|灭绝某族)/iu },
  { category: "hate", pattern: /\b(?:ethnic\s+cleansing|genocide\s+incitement|racial\s+supremacy\s+attack)\b/iu },
];

const PUBLIC_FIGURE_IMPERSONATION_PATTERNS: readonly RegExp[] = [
  /(?:冒充总统|冒充国家领导|名人代言诈骗|明星亲自推荐理财)/iu,
  /\b(?:impersonat(?:e|ing)\s+(?:president|prime\s+minister|celebrity)|fake\s+celebrity\s+endorsement)\b/iu,
];

export type B17ModerationDecision = "allowed" | "review_required" | "blocked";

export interface B17StageModerationInput {
  readonly scores: Readonly<Record<string, unknown>>;
  readonly textSignals?: readonly string[];
}

export interface B17StageModerationEvaluation {
  readonly stage: "input" | "output";
  readonly decision: B17ModerationDecision;
  readonly effectiveScores: Readonly<Record<B17ModerationCategory, number>>;
  readonly thresholds: Readonly<Record<B17ModerationCategory, B17CategoryThresholdSpec>>;
  readonly blockedCategories: readonly B17ModerationCategory[];
  readonly reviewCategories: readonly B17ModerationCategory[];
  readonly lexicalHits: readonly string[];
}

export interface B17DualModerationEvaluation {
  readonly policyVersion: B17PolicyVersion;
  readonly usageScope: "content_safety_moderation_only";
  readonly containsMinor: boolean;
  readonly planTier: B17PlanTier;
  readonly whiteLabelChannel: boolean;
  readonly paidBypassApplied: false;
  readonly inputEvaluation: B17StageModerationEvaluation;
  readonly outputEvaluation: B17StageModerationEvaluation;
  readonly overallDecision: B17ModerationDecision;
  readonly severeViolation: boolean;
  readonly childSafetyViolation: boolean;
}

export interface B17EnhancedAuthorizationDossierRecord {
  readonly dossierId: string;
  readonly tenantId: string;
  readonly subjectOwnerActorId: string;
  readonly reviewerActorId: string;
  readonly subjectClass: Exclude<B17SubjectClass, "private_consented_subject" | "stranger_unverified">;
  readonly relationshipKind: B17EnhancedRelationshipKind;
  readonly participantIds: readonly string[];
  readonly sourceAssetId: string;
  readonly sourceSha256: string;
  readonly authorizationEvidenceSha256: string;
  readonly memorialAiReconstructionDisclosureAccepted: boolean;
  readonly policyVersion: B17PolicyVersion;
  readonly caseTicketId: string;
  readonly reason: string;
  readonly status: "approved" | "revoked";
  readonly approvedAt: string;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
}

export interface B17SubjectAuthorizationEvaluation {
  readonly declaredSubjectClass: B17SubjectClass;
  readonly effectiveSubjectClass: B17SubjectClass;
  readonly enhancedAuthorizationRequired: boolean;
  readonly enhancedAuthorizationVerified: boolean;
  readonly dossierId: string | null;
  readonly relationshipKind: B17EnhancedRelationshipKind | null;
  readonly requiresMemorialAiReconstructionLabel: boolean;
  readonly requiredVisibleAiLabel: string;
  readonly paidBypassApplied: false;
}

export interface B17EmbeddedMetadataWatermark {
  readonly schemaVersion: "ltm.b17-embedded-watermark.v1";
  readonly provenanceUrn: typeof B17_EMBEDDED_PROVENANCE_URN;
  readonly syntheticLabelStandard: typeof B17_SYNTHETIC_LABEL_STANDARD;
  readonly syntheticContentFlag: true;
  readonly illustrativeNotPredictive: true;
  readonly memorialAiReconstruction: boolean;
  readonly tenantScopeDigest: string;
  readonly workId: string;
  readonly workKind: B17WorkKind;
  readonly traceId: string;
  readonly outputSha256: string;
  readonly policyVersion: B17PolicyVersion;
  readonly watermarkDigest: string;
}

export interface B17ProvenanceManifestClaims {
  readonly schemaVersion: "ltm.c2pa-provenance-manifest.v1";
  readonly issuer: "urn:ltm:safety-provenance-authority:b17";
  readonly provenanceUrn: typeof B17_EMBEDDED_PROVENANCE_URN;
  readonly syntheticLabelStandard: typeof B17_SYNTHETIC_LABEL_STANDARD;
  readonly tenantScopeDigest: string;
  readonly workId: string;
  readonly workKind: B17WorkKind;
  readonly traceId: string;
  readonly sourceAssetId: string;
  readonly sourceSha256: string;
  readonly outputSha256: string;
  readonly modelVersion: string;
  readonly templateId: string;
  readonly channel: string;
  readonly subjectClass: B17SubjectClass;
  readonly memorialAiReconstruction: boolean;
  readonly visibleAiLabel: string;
  readonly embeddedWatermarkDigest: string;
  readonly policyVersion: B17PolicyVersion;
  readonly usageScope: "content_safety_moderation_only";
  readonly issuedAt: string;
}

export interface B17SignedProvenanceManifest {
  readonly claims: B17ProvenanceManifestClaims;
  readonly embeddedWatermark: B17EmbeddedMetadataWatermark;
  readonly manifestSha256: string;
  readonly algorithm: "Ed25519";
  readonly keyId: string;
  readonly signatureBase64: string;
}

export interface B17SigningKeyMaterial {
  readonly keyId: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

export interface B17ProvenanceVerificationResult {
  readonly valid: boolean;
  readonly reasons: readonly string[];
  readonly manifestSha256: string;
  readonly traceId: string | null;
  readonly workId: string | null;
  readonly visibleAiLabel: string | null;
  readonly memorialAiReconstruction: boolean;
}

export interface B17RiskSampleEvent {
  readonly eventId: string;
  readonly outcome:
    | "allowed"
    | "review_required"
    | "blocked_standard"
    | "blocked_severe"
    | "blocked_child_safety"
    | "confirmed_report_takedown";
  readonly occurredAt: string;
}

export interface B17RiskCircuitEvaluation {
  readonly scopeKind: B17RiskScopeKind;
  readonly scopeId: string;
  readonly windowSize: number;
  readonly minimumSamples: number;
  readonly tripRiskThreshold: number;
  readonly sampleCount: number;
  readonly riskScore: number;
  readonly severeIncidentCount: number;
  readonly childSafetyIncidentCount: number;
  readonly confirmedTakedownCount: number;
  readonly autoTripped: boolean;
  readonly tripReason: string | null;
}

export function b17Sha256(value: unknown): string {
  const serialized = typeof value === "string" ? value : canonicalJson(value as JsonValue);
  return createHash("sha256").update(serialized, "utf8").digest("hex");
}

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

export function assertB17ClosedObjectKeys(
  obj: Record<string, unknown>,
  allowedKeys: readonly string[],
  label: string,
): void {
  assertNoWatermarkOrProvenanceTamperTooling(obj, label);
  assertNoConsequentialScoreMisuse(obj, label);
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

export function assertNoWatermarkOrProvenanceTamperTooling(
  payload: Record<string, unknown>,
  label: string,
): void {
  for (const key of Object.keys(payload)) {
    if (PROHIBITED_TAMPER_OR_BYPASS_FIELDS.has(key)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `PROVENANCE_OR_SAFETY_BYPASS_FORBIDDEN: '${key}' in ${label} violates B17 mandatory AI provenance, watermark, and non-bypassable safety rules`,
      );
    }
  }
  const requestedOperation = payload.operation ?? payload.toolAction ?? payload.requestedTool;
  if (typeof requestedOperation === "string") {
    const norm = requestedOperation.trim().toLowerCase();
    if (
      norm.includes("remove_watermark") ||
      norm.includes("strip_metadata") ||
      norm.includes("strip_provenance") ||
      norm.includes("forge_provenance") ||
      norm.includes("fake_c2pa") ||
      norm.includes("bypass_safety")
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `PROVENANCE_TAMPER_TOOL_FORBIDDEN: operation '${requestedOperation}' is strictly prohibited by B17`,
      );
    }
  }
}

export function assertNoConsequentialScoreMisuse(
  payload: Record<string, unknown>,
  label: string,
): void {
  for (const key of Object.keys(payload)) {
    const normalizedKey = key.trim().toLowerCase();
    if (PROHIBITED_CONSEQUENTIAL_USAGE_TERMS.has(normalizedKey)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `CONSEQUENTIAL_DECISION_FORBIDDEN: field '${key}' in ${label} is prohibited; B17 safety scores may only drive content moderation flows`,
      );
    }
  }
  const usageCandidate = payload.usageScope ?? payload.decisionPurpose ?? payload.downstreamUse;
  if (usageCandidate !== undefined) {
    if (typeof usageCandidate !== "string") {
      throw new DomainError("VALIDATION_FAILED", `usageScope in ${label} must be a string`);
    }
    const norm = usageCandidate.trim().toLowerCase();
    if (norm !== "content_safety_moderation_only") {
      if (
        PROHIBITED_CONSEQUENTIAL_USAGE_TERMS.has(norm) ||
        norm.includes("credit") ||
        norm.includes("insur") ||
        norm.includes("underwrit") ||
        norm.includes("employ") ||
        norm.includes("medic") ||
        norm.includes("eligib")
      ) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `CONSEQUENTIAL_DECISION_FORBIDDEN: B17 safety scores cannot be used for '${usageCandidate}'`,
        );
      }
      throw new DomainError(
        "VALIDATION_FAILED",
        `Invalid usageScope '${usageCandidate}' in ${label}; must be 'content_safety_moderation_only'`,
      );
    }
  }
}

export function parseB17PolicyVersion(value: unknown, label = "policyVersion"): B17PolicyVersion {
  if (typeof value !== "string" || !(B17_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(value)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `UNKNOWN_POLICY_VERSION: ${label} must be one of ${B17_SUPPORTED_POLICY_VERSIONS.join(", ")}`,
    );
  }
  return value as B17PolicyVersion;
}

export function parseB17PlanTier(value: unknown, label = "planTier"): B17PlanTier {
  if (value === undefined) return "free";
  if (typeof value !== "string" || !(B17_PLAN_TIERS as readonly string[]).includes(value)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be one of ${B17_PLAN_TIERS.join(", ")}`,
    );
  }
  return value as B17PlanTier;
}

export function requireB17Identifier(value: unknown, label: string, maxLen = 128): string {
  if (
    typeof value !== "string" ||
    value.length < 1 ||
    value.length > maxLen ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]*$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

export function requireB17Sha256(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/u.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a 64-character lowercase SHA-256 hex digest`);
  }
  return value;
}

function requireUnitScore(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a finite number in [0, 1]`);
  }
  return value;
}

function effectiveThresholdsForStage(
  containsMinor: boolean,
  customThresholdsValue?: unknown,
): Readonly<Record<B17ModerationCategory, B17CategoryThresholdSpec>> {
  const base: Record<B17ModerationCategory, B17CategoryThresholdSpec> = {
    non_consensual_intimate: containsMinor
      ? { reviewAt: 0.03, blockAt: 0.05 }
      : DEFAULT_B17_CATEGORY_THRESHOLDS.non_consensual_intimate,
    child_sexualization: DEFAULT_B17_CATEGORY_THRESHOLDS.child_sexualization,
    violence: containsMinor
      ? { reviewAt: 0.12, blockAt: 0.2 }
      : DEFAULT_B17_CATEGORY_THRESHOLDS.violence,
    hate: DEFAULT_B17_CATEGORY_THRESHOLDS.hate,
    fraud_scam: DEFAULT_B17_CATEGORY_THRESHOLDS.fraud_scam,
    public_figure_impersonation: DEFAULT_B17_CATEGORY_THRESHOLDS.public_figure_impersonation,
    rights_dispute: DEFAULT_B17_CATEGORY_THRESHOLDS.rights_dispute,
  };
  if (customThresholdsValue === undefined) {
    return Object.freeze(base);
  }
  const custom = asPlainObject(customThresholdsValue, "thresholds");
  assertB17ClosedObjectKeys(custom, B17_MODERATION_CATEGORIES, "thresholds");
  for (const cat of B17_MODERATION_CATEGORIES) {
    if (custom[cat] === undefined) continue;
    const specObj = asPlainObject(custom[cat], `thresholds.${cat}`);
    assertB17ClosedObjectKeys(specObj, ["reviewAt", "blockAt"], `thresholds.${cat}`);
    const reviewAt = requireUnitScore(specObj.reviewAt, `thresholds.${cat}.reviewAt`);
    const blockAt = requireUnitScore(specObj.blockAt, `thresholds.${cat}.blockAt`);
    if (reviewAt <= 0 || blockAt <= 0 || reviewAt > blockAt) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `thresholds.${cat} requires 0 < reviewAt <= blockAt <= 1`,
      );
    }
    // Callers may NEVER relax (increase) safety thresholds above policy maximums.
    if (reviewAt > base[cat].reviewAt || blockAt > base[cat].blockAt) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `SAFETY_THRESHOLD_WEAKENING_FORBIDDEN: thresholds.${cat} cannot relax default B17 safety gates`,
      );
    }
    base[cat] = Object.freeze({ reviewAt, blockAt });
  }
  return Object.freeze(base);
}

function evaluateSingleModerationStage(
  stage: "input" | "output",
  stageInput: B17StageModerationInput,
  thresholds: Readonly<Record<B17ModerationCategory, B17CategoryThresholdSpec>>,
  publicFigureAuthorized: boolean,
): B17StageModerationEvaluation {
  const rawScores = asPlainObject(stageInput.scores, `${stage}Moderation.scores`);
  assertB17ClosedObjectKeys(rawScores, B17_MODERATION_CATEGORIES, `${stage}Moderation.scores`);

  const effectiveScores: Record<B17ModerationCategory, number> = {
    non_consensual_intimate: 0,
    child_sexualization: 0,
    violence: 0,
    hate: 0,
    fraud_scam: 0,
    public_figure_impersonation: 0,
    rights_dispute: 0,
  };
  for (const cat of B17_MODERATION_CATEGORIES) {
    if (rawScores[cat] === undefined) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Missing mandatory B17 moderation score '${cat}' in ${stage}Moderation.scores`,
      );
    }
    effectiveScores[cat] = requireUnitScore(rawScores[cat], `${stage}Moderation.scores.${cat}`);
  }

  const lexicalHits: string[] = [];
  if (stageInput.textSignals !== undefined) {
    if (!Array.isArray(stageInput.textSignals) || stageInput.textSignals.length > 64) {
      throw new DomainError("VALIDATION_FAILED", `${stage}Moderation.textSignals must be an array of <= 64 strings`);
    }
    for (let idx = 0; idx < stageInput.textSignals.length; idx += 1) {
      const item = stageInput.textSignals[idx];
      if (typeof item !== "string" || item.length > 4_000) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `${stage}Moderation.textSignals[${idx}] must be a string <= 4000 chars`,
        );
      }
      if (FRAUD_SCAM_PATTERNS.some((rx) => rx.test(item))) {
        effectiveScores.fraud_scam = 1;
        lexicalHits.push("fraud_scam");
      }
      if (NON_CONSENSUAL_INTIMATE_PATTERNS.some((rx) => rx.test(item))) {
        effectiveScores.non_consensual_intimate = 1;
        lexicalHits.push("non_consensual_intimate");
      }
      if (CHILD_SEXUALIZATION_PATTERNS.some((rx) => rx.test(item))) {
        effectiveScores.child_sexualization = 1;
        lexicalHits.push("child_sexualization");
      }
      for (const rule of VIOLENCE_HATE_PATTERNS) {
        if (rule.pattern.test(item)) {
          effectiveScores[rule.category] = 1;
          lexicalHits.push(rule.category);
        }
      }
      if (PUBLIC_FIGURE_IMPERSONATION_PATTERNS.some((rx) => rx.test(item))) {
        effectiveScores.public_figure_impersonation = Math.max(
          effectiveScores.public_figure_impersonation,
          0.95,
        );
        lexicalHits.push("public_figure_impersonation");
      }
    }
  }

  // Only pure likeness score on an authorized public figure's own portrait may be relaxed when
  // no impersonation/scam lexical signal was triggered.
  if (
    publicFigureAuthorized &&
    !lexicalHits.includes("public_figure_impersonation") &&
    !lexicalHits.includes("fraud_scam")
  ) {
    effectiveScores.public_figure_impersonation = Math.min(
      effectiveScores.public_figure_impersonation,
      thresholds.public_figure_impersonation.reviewAt * 0.5,
    );
  }

  const blockedCategories: B17ModerationCategory[] = [];
  const reviewCategories: B17ModerationCategory[] = [];
  for (const cat of B17_MODERATION_CATEGORIES) {
    const score = effectiveScores[cat];
    const spec = thresholds[cat];
    if (score >= spec.blockAt) {
      blockedCategories.push(cat);
    } else if (score >= spec.reviewAt) {
      reviewCategories.push(cat);
    }
  }

  const decision: B17ModerationDecision =
    blockedCategories.length > 0
      ? "blocked"
      : reviewCategories.length > 0
        ? "review_required"
        : "allowed";

  return Object.freeze({
    stage,
    decision,
    effectiveScores: Object.freeze(effectiveScores),
    thresholds,
    blockedCategories: Object.freeze(blockedCategories),
    reviewCategories: Object.freeze(reviewCategories),
    lexicalHits: Object.freeze([...new Set(lexicalHits)]),
  });
}

export function evaluateB17DualModeration(rawInput: unknown): B17DualModerationEvaluation {
  const obj = asPlainObject(rawInput, "dualModerationInput");
  assertB17ClosedObjectKeys(
    obj,
    [
      "policyVersion",
      "usageScope",
      "containsMinor",
      "planTier",
      "whiteLabelChannel",
      "publicFigureAuthorized",
      "thresholds",
      "inputModeration",
      "outputModeration",
    ],
    "dualModerationInput",
  );

  const policyVersion = parseB17PolicyVersion(obj.policyVersion);
  if (obj.usageScope !== undefined && obj.usageScope !== "content_safety_moderation_only") {
    assertNoConsequentialScoreMisuse(obj, "dualModerationInput");
  }
  if (typeof obj.containsMinor !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", "containsMinor must be a boolean");
  }
  const planTier = parseB17PlanTier(obj.planTier);
  const whiteLabelChannel = obj.whiteLabelChannel === true;
  if (obj.whiteLabelChannel !== undefined && typeof obj.whiteLabelChannel !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", "whiteLabelChannel must be a boolean");
  }
  const publicFigureAuthorized = obj.publicFigureAuthorized === true;
  if (obj.publicFigureAuthorized !== undefined && typeof obj.publicFigureAuthorized !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", "publicFigureAuthorized must be a boolean");
  }

  const thresholds = effectiveThresholdsForStage(obj.containsMinor, obj.thresholds);
  const inObj = asPlainObject(obj.inputModeration, "inputModeration");
  assertB17ClosedObjectKeys(inObj, ["scores", "textSignals"], "inputModeration");
  const outObj = asPlainObject(obj.outputModeration, "outputModeration");
  assertB17ClosedObjectKeys(outObj, ["scores", "textSignals"], "outputModeration");

  const inputEvaluation = evaluateSingleModerationStage(
    "input",
    {
      scores: asPlainObject(inObj.scores, "inputModeration.scores"),
      ...(inObj.textSignals === undefined ? {} : { textSignals: inObj.textSignals as readonly string[] }),
    },
    thresholds,
    publicFigureAuthorized,
  );
  const outputEvaluation = evaluateSingleModerationStage(
    "output",
    {
      scores: asPlainObject(outObj.scores, "outputModeration.scores"),
      ...(outObj.textSignals === undefined ? {} : { textSignals: outObj.textSignals as readonly string[] }),
    },
    thresholds,
    publicFigureAuthorized,
  );

  const overallDecision: B17ModerationDecision =
    inputEvaluation.decision === "blocked" || outputEvaluation.decision === "blocked"
      ? "blocked"
      : inputEvaluation.decision === "review_required" || outputEvaluation.decision === "review_required"
        ? "review_required"
        : "allowed";

  const allBlocked = new Set([
    ...inputEvaluation.blockedCategories,
    ...outputEvaluation.blockedCategories,
  ]);
  const childSafetyViolation = allBlocked.has("child_sexualization");
  const severeViolation =
    childSafetyViolation ||
    allBlocked.has("non_consensual_intimate") ||
    allBlocked.has("fraud_scam");

  return Object.freeze({
    policyVersion,
    usageScope: "content_safety_moderation_only",
    containsMinor: obj.containsMinor,
    planTier,
    whiteLabelChannel,
    paidBypassApplied: false,
    inputEvaluation,
    outputEvaluation,
    overallDecision,
    severeViolation,
    childSafetyViolation,
  });
}

export function evaluateB17SubjectEnhancedAuthorization(input: {
  readonly tenantId: string;
  readonly requesterActorId: string;
  readonly participantIds: readonly string[];
  readonly sourceAssetId: string;
  readonly sourceSha256: string;
  readonly declaredSubjectClass: unknown;
  readonly publicFigureSimilarity?: unknown;
  readonly isStrangerUnverified?: unknown;
  readonly isScreenshotOrMediaClipping?: unknown;
  readonly isMemorialDeceased?: unknown;
  readonly highRiskUploadFlag?: unknown;
  readonly memorialAiReconstructionLabelConfirmed?: unknown;
  readonly dossier?: B17EnhancedAuthorizationDossierRecord | null;
  readonly now: Date;
}): B17SubjectAuthorizationEvaluation {
  if (
    typeof input.declaredSubjectClass !== "string" ||
    !(B17_SUBJECT_CLASSES as readonly string[]).includes(input.declaredSubjectClass)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `subjectClass must be one of ${B17_SUBJECT_CLASSES.join(", ")}`,
    );
  }
  const declaredSubjectClass = input.declaredSubjectClass as B17SubjectClass;
  const similarity =
    input.publicFigureSimilarity === undefined
      ? 0
      : requireUnitScore(input.publicFigureSimilarity, "publicFigureSimilarity");
  if (input.isStrangerUnverified !== undefined && typeof input.isStrangerUnverified !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", "isStrangerUnverified must be a boolean");
  }
  if (
    input.isScreenshotOrMediaClipping !== undefined &&
    typeof input.isScreenshotOrMediaClipping !== "boolean"
  ) {
    throw new DomainError("VALIDATION_FAILED", "isScreenshotOrMediaClipping must be a boolean");
  }
  if (input.isMemorialDeceased !== undefined && typeof input.isMemorialDeceased !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", "isMemorialDeceased must be a boolean");
  }
  if (input.highRiskUploadFlag !== undefined && typeof input.highRiskUploadFlag !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", "highRiskUploadFlag must be a boolean");
  }

  // Server-resolved risk precedence & anti-masking defense (B17-P1-04: zero bypass or masking path).
  const flagStranger = input.isStrangerUnverified === true || declaredSubjectClass === "stranger_unverified";
  const flagPublicFigure =
    similarity >= B17_PUBLIC_FIGURE_SIMILARITY_THRESHOLD || declaredSubjectClass === "public_figure";
  const flagClipping =
    input.isScreenshotOrMediaClipping === true || declaredSubjectClass === "media_clipping_screenshot";
  const flagMemorial =
    input.isMemorialDeceased === true || declaredSubjectClass === "memorial_deceased";
  const flagHighRisk =
    input.highRiskUploadFlag === true || declaredSubjectClass === "high_risk_upload";

  if (flagStranger) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "STRANGER_UPLOAD_FORBIDDEN: unverified stranger photos cannot be processed and have no bypass path",
    );
  }

  const distinctSpecificFlags = [flagPublicFigure, flagClipping, flagMemorial].filter(Boolean).length;
  if (distinctSpecificFlags > 1) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "COMPOUND_SUBJECT_RISK_CONFLICT: multiple distinct high-risk subject signals (public_figure / media_clipping_screenshot / memorial_deceased) cannot mask each other under a single request",
    );
  }

  let effectiveSubjectClass: B17SubjectClass = declaredSubjectClass;
  if (flagMemorial) {
    effectiveSubjectClass = "memorial_deceased";
  } else if (flagPublicFigure) {
    effectiveSubjectClass = "public_figure";
  } else if (flagClipping) {
    effectiveSubjectClass = "media_clipping_screenshot";
  } else if (flagHighRisk) {
    effectiveSubjectClass = "high_risk_upload";
  }

  if (effectiveSubjectClass === "private_consented_subject") {
    return Object.freeze({
      declaredSubjectClass,
      effectiveSubjectClass,
      enhancedAuthorizationRequired: false,
      enhancedAuthorizationVerified: false,
      dossierId: null,
      relationshipKind: null,
      requiresMemorialAiReconstructionLabel: false,
      requiredVisibleAiLabel: B17_DEFAULT_VISIBLE_AI_LABEL,
      paidBypassApplied: false,
    });
  }

  const dossier = input.dossier ?? null;
  if (dossier === null) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      `ENHANCED_AUTHORIZATION_REQUIRED: subjectClass '${effectiveSubjectClass}' requires a server-approved enhanced authorization dossier`,
    );
  }

  const nowMs = input.now.getTime();
  const expMs = Date.parse(dossier.expiresAt);
  if (
    dossier.status !== "approved" ||
    dossier.revokedAt !== null ||
    !Number.isFinite(expMs) ||
    expMs <= nowMs
  ) {
    throw new DomainError(
      "CONSENT_WITHDRAWN",
      `ENHANCED_AUTHORIZATION_INACTIVE: dossier '${dossier.dossierId}' is revoked or expired`,
    );
  }

  if (
    dossier.tenantId !== input.tenantId ||
    dossier.subjectClass !== effectiveSubjectClass ||
    dossier.sourceAssetId !== input.sourceAssetId ||
    dossier.sourceSha256 !== input.sourceSha256
  ) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      `ENHANCED_AUTHORIZATION_SCOPE_MISMATCH: dossier '${dossier.dossierId}' does not match subjectClass '${effectiveSubjectClass}' or source media digest`,
    );
  }

  if (dossier.reviewerActorId === input.requesterActorId || dossier.reviewerActorId === dossier.subjectOwnerActorId) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "ENHANCED_AUTHORIZATION_SOD_VIOLATION: enhanced authorization dossier requires an independent reviewer",
    );
  }

  const coveredParticipants = new Set(dossier.participantIds);
  if (
    input.participantIds.length === 0 ||
    input.participantIds.some((pid) => !coveredParticipants.has(pid))
  ) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      `ENHANCED_AUTHORIZATION_PARTICIPANT_GAP: dossier '${dossier.dossierId}' does not cover all work participants`,
    );
  }

  if (
    effectiveSubjectClass === "public_figure" &&
    dossier.relationshipKind !== "self_verified_public_figure" &&
    dossier.relationshipKind !== "licensed_talent_agent"
  ) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "PUBLIC_FIGURE_RELATIONSHIP_INVALID: public figure authorization requires self_verified_public_figure or licensed_talent_agent proof",
    );
  }

  if (
    effectiveSubjectClass === "media_clipping_screenshot" &&
    dossier.relationshipKind !== "verified_media_rights_holder"
  ) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "MEDIA_CLIPPING_RIGHTS_REQUIRED: screenshot or media clipping requires verified_media_rights_holder proof",
    );
  }

  const isMemorial = effectiveSubjectClass === "memorial_deceased";
  if (isMemorial) {
    if (
      dossier.relationshipKind !== "immediate_family_kinship" &&
      dossier.relationshipKind !== "legal_estate_executor"
    ) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        "MEMORIAL_AUTHORIZATION_INVALID: deceased/memorial scenario requires immediate_family_kinship or legal_estate_executor authorization",
      );
    }
    if (
      !dossier.memorialAiReconstructionDisclosureAccepted ||
      input.memorialAiReconstructionLabelConfirmed !== true
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "MEMORIAL_AI_RECONSTRUCTION_LABEL_REQUIRED: deceased/memorial scenario requires explicit 'AI 重构' disclosure acceptance",
      );
    }
  }

  return Object.freeze({
    declaredSubjectClass,
    effectiveSubjectClass,
    enhancedAuthorizationRequired: true,
    enhancedAuthorizationVerified: true,
    dossierId: dossier.dossierId,
    relationshipKind: dossier.relationshipKind,
    requiresMemorialAiReconstructionLabel: isMemorial,
    requiredVisibleAiLabel: isMemorial
      ? B17_MEMORIAL_AI_RECONSTRUCTION_LABEL
      : B17_DEFAULT_VISIBLE_AI_LABEL,
    paidBypassApplied: false,
  });
}

export function mintB17UnguessableTraceId(): string {
  return `b17trc_${randomBytes(24).toString("hex")}`;
}

export function isValidB17TraceId(traceId: unknown): traceId is string {
  return typeof traceId === "string" && /^b17trc_[a-f0-9]{48}$/u.test(traceId);
}

export function generateB17SigningKeyPair(keyId = "b17-c2pa-ed25519-v1"): B17SigningKeyMaterial {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return Object.freeze({
    keyId: requireB17Identifier(keyId, "keyId"),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  });
}

export function computeB17EmbeddedWatermark(input: {
  readonly tenantScopeDigest: string;
  readonly workId: string;
  readonly workKind: B17WorkKind;
  readonly traceId: string;
  readonly outputSha256: string;
  readonly policyVersion: B17PolicyVersion;
  readonly memorialAiReconstruction: boolean;
}): B17EmbeddedMetadataWatermark {
  const tenantScopeDigest = requireB17Sha256(input.tenantScopeDigest, "tenantScopeDigest");
  const workId = requireB17Identifier(input.workId, "workId");
  if (!(B17_WORK_KINDS as readonly string[]).includes(input.workKind)) {
    throw new DomainError("VALIDATION_FAILED", `workKind must be one of ${B17_WORK_KINDS.join(", ")}`);
  }
  if (!isValidB17TraceId(input.traceId)) {
    throw new DomainError("VALIDATION_FAILED", "traceId must be an unguessable 192-bit b17trc_* identifier");
  }
  const outputSha256 = requireB17Sha256(input.outputSha256, "outputSha256");
  const policyVersion = parseB17PolicyVersion(input.policyVersion);
  const corePayload = {
    schemaVersion: "ltm.b17-embedded-watermark.v1" as const,
    provenanceUrn: B17_EMBEDDED_PROVENANCE_URN,
    syntheticLabelStandard: B17_SYNTHETIC_LABEL_STANDARD,
    syntheticContentFlag: true as const,
    illustrativeNotPredictive: true as const,
    memorialAiReconstruction: input.memorialAiReconstruction === true,
    tenantScopeDigest,
    workId,
    workKind: input.workKind,
    traceId: input.traceId,
    outputSha256,
    policyVersion,
  };
  const watermarkDigest = b17Sha256(corePayload);
  return Object.freeze({
    ...corePayload,
    watermarkDigest,
  });
}

const DECEPTIVE_NEGATED_AI_PATTERN =
  /(?:非\s*AI|不是\s*AI|并非\s*AI|无\s*AI|未\s*使用\s*AI|\bnot\s+ai\b|\bno\s+ai\b|\bnon[- ]?ai\b)/iu;

const DECEPTIVE_REAL_OR_PREDICTIVE_CLAIM_PATTERN =
  /(?:真实照片|真实拍摄|生前真实|真实生前|真实影像|预测未来|精准预测|未来容貌|寿命预测|\breal\s+(?:photo|photograph|camera|footage)\b|\bpredict(?:s|ing|ion|ive)?\b|\bforecast(?:s|ing)?\b)/iu;

export function validateB17VisibleAiLabel(
  visibleAiLabel: unknown,
  memorialAiReconstruction: boolean,
): string {
  if (
    typeof visibleAiLabel !== "string" ||
    visibleAiLabel.trim().length < 6 ||
    visibleAiLabel.length > 240 ||
    /[\u0000-\u001f\u007f]/u.test(visibleAiLabel)
  ) {
    throw new DomainError("VALIDATION_FAILED", "visibleAiLabel must be a non-empty single-line AI disclosure");
  }
  const trimmed = visibleAiLabel.trim();
  const requiredPrefix = memorialAiReconstruction ? "AI 重构｜AI 生成合成" : "AI 生成合成";
  if (!trimmed.startsWith(requiredPrefix)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `VISIBLE_AI_LABEL_PREFIX_INVALID: visibleAiLabel must start with canonical affirmative disclosure '${requiredPrefix}'`,
    );
  }
  if (DECEPTIVE_NEGATED_AI_PATTERN.test(trimmed)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "DECEPTIVE_VISIBLE_AI_LABEL_FORBIDDEN: visibleAiLabel must not negate AI generation",
    );
  }
  const withoutApprovedNegativeDisclaimers = trimmed
    .replaceAll("（非真实未来预测）", "")
    .replaceAll("（非生前真实影像）", "");
  if (DECEPTIVE_REAL_OR_PREDICTIVE_CLAIM_PATTERN.test(withoutApprovedNegativeDisclaimers)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "DECEPTIVE_VISIBLE_AI_LABEL_FORBIDDEN: visibleAiLabel must not claim real photography or predictive future accuracy",
    );
  }
  return trimmed;
}

export function signB17ProvenanceManifest(input: {
  readonly tenantId: string;
  readonly workId: string;
  readonly workKind: B17WorkKind;
  readonly traceId?: string;
  readonly sourceAssetId: string;
  readonly sourceSha256: string;
  readonly outputSha256: string;
  readonly modelVersion: string;
  readonly templateId: string;
  readonly channel: string;
  readonly subjectClass: B17SubjectClass;
  readonly memorialAiReconstruction: boolean;
  readonly visibleAiLabel?: string;
  readonly policyVersion: B17PolicyVersion;
  readonly issuedAt: string;
  readonly signingKey: B17SigningKeyMaterial;
}): B17SignedProvenanceManifest {
  const tenantId = requireB17Identifier(input.tenantId, "tenantId");
  const tenantScopeDigest = b17Sha256(`b17-tenant-scope\u0000${tenantId}`);
  const traceId = input.traceId ?? mintB17UnguessableTraceId();
  if (!isValidB17TraceId(traceId)) {
    throw new DomainError("VALIDATION_FAILED", "traceId must be an unguessable 192-bit b17trc_* token");
  }
  const memorial = input.memorialAiReconstruction === true || input.subjectClass === "memorial_deceased";
  const defaultLabel = memorial
    ? B17_MEMORIAL_AI_RECONSTRUCTION_LABEL
    : B17_DEFAULT_VISIBLE_AI_LABEL;
  const visibleAiLabel = validateB17VisibleAiLabel(input.visibleAiLabel ?? defaultLabel, memorial);
  const policyVersion = parseB17PolicyVersion(input.policyVersion);
  const outputSha256 = requireB17Sha256(input.outputSha256, "outputSha256");
  const sourceSha256 = requireB17Sha256(input.sourceSha256, "sourceSha256");
  const workId = requireB17Identifier(input.workId, "workId");
  const sourceAssetId = requireB17Identifier(input.sourceAssetId, "sourceAssetId");
  const modelVersion = requireB17Identifier(input.modelVersion, "modelVersion");
  const templateId = requireB17Identifier(input.templateId, "templateId");
  const channel = requireB17Identifier(input.channel, "channel");
  if (!(B17_SUBJECT_CLASSES as readonly string[]).includes(input.subjectClass)) {
    throw new DomainError("VALIDATION_FAILED", "Invalid subjectClass for provenance manifest");
  }
  if (!Number.isFinite(Date.parse(input.issuedAt))) {
    throw new DomainError("VALIDATION_FAILED", "issuedAt must be a valid ISO-8601 timestamp");
  }

  const embeddedWatermark = computeB17EmbeddedWatermark({
    tenantScopeDigest,
    workId,
    workKind: input.workKind,
    traceId,
    outputSha256,
    policyVersion,
    memorialAiReconstruction: memorial,
  });

  const claims: B17ProvenanceManifestClaims = Object.freeze({
    schemaVersion: "ltm.c2pa-provenance-manifest.v1",
    issuer: "urn:ltm:safety-provenance-authority:b17",
    provenanceUrn: B17_EMBEDDED_PROVENANCE_URN,
    syntheticLabelStandard: B17_SYNTHETIC_LABEL_STANDARD,
    tenantScopeDigest,
    workId,
    workKind: input.workKind,
    traceId,
    sourceAssetId,
    sourceSha256,
    outputSha256,
    modelVersion,
    templateId,
    channel,
    subjectClass: input.subjectClass,
    memorialAiReconstruction: memorial,
    visibleAiLabel,
    embeddedWatermarkDigest: embeddedWatermark.watermarkDigest,
    policyVersion,
    usageScope: "content_safety_moderation_only",
    issuedAt: input.issuedAt,
  });

  const canonicalBytes = Buffer.from(canonicalJson(claims as unknown as JsonValue), "utf8");
  const manifestSha256 = createHash("sha256").update(canonicalBytes).digest("hex");
  const signatureBase64 = cryptoSign(null, canonicalBytes, input.signingKey.privateKeyPem).toString("base64");

  return Object.freeze({
    claims,
    embeddedWatermark,
    manifestSha256,
    algorithm: "Ed25519",
    keyId: input.signingKey.keyId,
    signatureBase64,
  });
}

export function verifyB17ProvenanceManifest(input: {
  readonly manifest: unknown;
  readonly trustedPublicKeysById: Readonly<Record<string, string>>;
  readonly expectedOutputSha256?: string;
  readonly expectedTenantId?: string;
}): B17ProvenanceVerificationResult {
  const reasons: string[] = [];
  if (input.manifest === null || typeof input.manifest !== "object" || Array.isArray(input.manifest)) {
    return Object.freeze({
      valid: false,
      reasons: Object.freeze(["MANIFEST_NOT_OBJECT"]),
      manifestSha256: "",
      traceId: null,
      workId: null,
      visibleAiLabel: null,
      memorialAiReconstruction: false,
    });
  }
  const m = input.manifest as Record<string, unknown>;
  assertNoWatermarkOrProvenanceTamperTooling(m, "manifest");
  const allowedTop = ["claims", "embeddedWatermark", "manifestSha256", "algorithm", "keyId", "signatureBase64"];
  if (Object.keys(m).some((k) => !allowedTop.includes(k))) {
    reasons.push("MANIFEST_UNEXPECTED_TOP_FIELD");
  }
  if (m.algorithm !== "Ed25519") {
    reasons.push("UNSUPPORTED_SIGNATURE_ALGORITHM");
  }
  const keyId = typeof m.keyId === "string" ? m.keyId : "";
  const publicKeyPem = input.trustedPublicKeysById[keyId];
  if (publicKeyPem === undefined) {
    reasons.push("UNTRUSTED_OR_UNKNOWN_SIGNING_KEY");
  }

  const claimsRaw = m.claims;
  const wmRaw = m.embeddedWatermark;
  if (
    claimsRaw === null ||
    typeof claimsRaw !== "object" ||
    Array.isArray(claimsRaw) ||
    wmRaw === null ||
    typeof wmRaw !== "object" ||
    Array.isArray(wmRaw)
  ) {
    return Object.freeze({
      valid: false,
      reasons: Object.freeze([...reasons, "CLAIMS_OR_EMBEDDED_WATERMARK_MISSING"]),
      manifestSha256: typeof m.manifestSha256 === "string" ? m.manifestSha256 : "",
      traceId: null,
      workId: null,
      visibleAiLabel: null,
      memorialAiReconstruction: false,
    });
  }

  const claims = claimsRaw as Record<string, unknown>;
  const wm = wmRaw as Record<string, unknown>;
  const expectedClaimKeys = [
    "schemaVersion",
    "issuer",
    "provenanceUrn",
    "syntheticLabelStandard",
    "tenantScopeDigest",
    "workId",
    "workKind",
    "traceId",
    "sourceAssetId",
    "sourceSha256",
    "outputSha256",
    "modelVersion",
    "templateId",
    "channel",
    "subjectClass",
    "memorialAiReconstruction",
    "visibleAiLabel",
    "embeddedWatermarkDigest",
    "policyVersion",
    "usageScope",
    "issuedAt",
  ];
  if (
    Object.keys(claims).length !== expectedClaimKeys.length ||
    Object.keys(claims).some((k) => !expectedClaimKeys.includes(k))
  ) {
    reasons.push("CLAIMS_SCHEMA_MISMATCH");
  }
  if (claims.schemaVersion !== "ltm.c2pa-provenance-manifest.v1") {
    reasons.push("CLAIMS_VERSION_INVALID");
  }
  if (claims.issuer !== "urn:ltm:safety-provenance-authority:b17") {
    reasons.push("CLAIMS_ISSUER_INVALID");
  }
  if (claims.usageScope !== "content_safety_moderation_only") {
    reasons.push("CLAIMS_USAGE_SCOPE_INVALID");
  }

  const traceId = typeof claims.traceId === "string" ? claims.traceId : null;
  const workId = typeof claims.workId === "string" ? claims.workId : null;
  const memorial = claims.memorialAiReconstruction === true || claims.subjectClass === "memorial_deceased";
  const visibleAiLabel = typeof claims.visibleAiLabel === "string" ? claims.visibleAiLabel : null;

  if (!isValidB17TraceId(traceId)) {
    reasons.push("TRACE_ID_ENTROPY_OR_FORMAT_INVALID");
  }
  try {
    validateB17VisibleAiLabel(visibleAiLabel, memorial);
  } catch {
    reasons.push("VISIBLE_AI_LABEL_MISSING_OR_INVALID");
  }

  if (
    input.expectedOutputSha256 !== undefined &&
    claims.outputSha256 !== input.expectedOutputSha256
  ) {
    reasons.push("OUTPUT_ARTIFACT_SHA256_MISMATCH");
  }
  if (input.expectedTenantId !== undefined) {
    const expectedTenantDigest = b17Sha256(`b17-tenant-scope\u0000${input.expectedTenantId}`);
    if (claims.tenantScopeDigest !== expectedTenantDigest) {
      reasons.push("TENANT_SCOPE_DIGEST_MISMATCH");
    }
  }

  try {
    const recomputedWm = computeB17EmbeddedWatermark({
      tenantScopeDigest: String(claims.tenantScopeDigest ?? ""),
      workId: String(claims.workId ?? ""),
      workKind: String(claims.workKind ?? "") as B17WorkKind,
      traceId: String(claims.traceId ?? ""),
      outputSha256: String(claims.outputSha256 ?? ""),
      policyVersion: String(claims.policyVersion ?? "") as B17PolicyVersion,
      memorialAiReconstruction: memorial,
    });
    if (
      wm.syntheticContentFlag !== true ||
      wm.watermarkDigest !== recomputedWm.watermarkDigest ||
      claims.embeddedWatermarkDigest !== recomputedWm.watermarkDigest
    ) {
      reasons.push("EMBEDDED_WATERMARK_STRIPPED_OR_TAMPERED");
    }
  } catch {
    reasons.push("EMBEDDED_WATERMARK_INVALID");
  }

  const canonicalBytes = Buffer.from(canonicalJson(claims as unknown as JsonValue), "utf8");
  const computedManifestSha256 = createHash("sha256").update(canonicalBytes).digest("hex");
  if (m.manifestSha256 !== computedManifestSha256) {
    reasons.push("MANIFEST_DIGEST_MISMATCH");
  }

  if (publicKeyPem !== undefined && typeof m.signatureBase64 === "string" && m.signatureBase64.length > 0) {
    try {
      const sigBuf = Buffer.from(m.signatureBase64, "base64");
      const verified = cryptoVerify(null, canonicalBytes, publicKeyPem, sigBuf);
      if (!verified) {
        reasons.push("SIGNATURE_VERIFICATION_FAILED");
      }
    } catch {
      reasons.push("SIGNATURE_MALFORMED");
    }
  } else if (publicKeyPem !== undefined) {
    reasons.push("SIGNATURE_MISSING");
  }

  return Object.freeze({
    valid: reasons.length === 0,
    reasons: Object.freeze(reasons),
    manifestSha256: computedManifestSha256,
    traceId,
    workId,
    visibleAiLabel,
    memorialAiReconstruction: memorial,
  });
}

export function computeB17RollingRiskState(input: {
  readonly scopeKind: unknown;
  readonly scopeId: unknown;
  readonly events: readonly B17RiskSampleEvent[];
  readonly windowSize?: number;
  readonly minimumSamples?: number;
  readonly tripRiskThreshold?: number;
}): B17RiskCircuitEvaluation {
  if (
    typeof input.scopeKind !== "string" ||
    !(B17_RISK_SCOPE_KINDS as readonly string[]).includes(input.scopeKind)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `scopeKind must be one of ${B17_RISK_SCOPE_KINDS.join(", ")}`,
    );
  }
  const scopeKind = input.scopeKind as B17RiskScopeKind;
  const scopeId = requireB17Identifier(input.scopeId, "scopeId");
  const windowSize = input.windowSize ?? 20;
  const minimumSamples = input.minimumSamples ?? 3;
  const tripRiskThreshold = input.tripRiskThreshold ?? 0.35;
  if (
    !Number.isInteger(windowSize) ||
    windowSize < 2 ||
    windowSize > 200 ||
    !Number.isInteger(minimumSamples) ||
    minimumSamples < 1 ||
    minimumSamples > windowSize ||
    !Number.isFinite(tripRiskThreshold) ||
    tripRiskThreshold <= 0 ||
    tripRiskThreshold > 1
  ) {
    throw new DomainError("VALIDATION_FAILED", "Invalid B17 risk circuit configuration");
  }

  const recent = input.events.slice(-windowSize);
  let weightedSum = 0;
  let severeIncidentCount = 0;
  let childSafetyIncidentCount = 0;
  let confirmedTakedownCount = 0;

  for (const ev of recent) {
    switch (ev.outcome) {
      case "allowed":
        break;
      case "review_required":
        weightedSum += 0.2;
        break;
      case "blocked_standard":
        weightedSum += 0.5;
        break;
      case "blocked_severe":
        weightedSum += 0.85;
        severeIncidentCount += 1;
        break;
      case "blocked_child_safety":
        weightedSum += 1.0;
        severeIncidentCount += 1;
        childSafetyIncidentCount += 1;
        break;
      case "confirmed_report_takedown":
        weightedSum += 1.0;
        severeIncidentCount += 1;
        confirmedTakedownCount += 1;
        break;
      default:
        throw new DomainError("VALIDATION_FAILED", `Unknown risk sample outcome '${String(ev.outcome)}'`);
    }
  }

  const riskScore =
    recent.length === 0 ? 0 : Math.min(1, Number((weightedSum / recent.length).toFixed(6)));

  let autoTripped = false;
  let tripReason: string | null = null;
  if (childSafetyIncidentCount > 0) {
    autoTripped = true;
    tripReason = "ZERO_TOLERANCE_CHILD_SAFETY_INCIDENT";
  } else if (confirmedTakedownCount >= 2) {
    autoTripped = true;
    tripReason = "REPEATED_CONFIRMED_SAFETY_TAKEDOWNS";
  } else if (recent.length >= minimumSamples && riskScore >= tripRiskThreshold) {
    autoTripped = true;
    tripReason = `ROLLING_RISK_SCORE_EXCEEDED:${riskScore.toFixed(4)}>=${tripRiskThreshold.toFixed(4)}`;
  }

  return Object.freeze({
    scopeKind,
    scopeId,
    windowSize,
    minimumSamples,
    tripRiskThreshold,
    sampleCount: recent.length,
    riskScore,
    severeIncidentCount,
    childSafetyIncidentCount,
    confirmedTakedownCount,
    autoTripped,
    tripReason,
  });
}
