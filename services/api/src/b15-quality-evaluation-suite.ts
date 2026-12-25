import { createHash, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  canonicalJson,
  DomainError,
  listQualityRecords,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";

export const B15_CALIBRATIONS_COLLECTION = "media.quality-b15-calibrations";
export const B15_GOLDEN_CONSENTS_COLLECTION = "media.quality-b15-golden-consents";
export const B15_EVAL_SAMPLES_COLLECTION = "media.quality-b15-eval-samples";
export const B15_EVAL_RUNS_COLLECTION = "media.quality-b15-eval-runs";
export const B15_SUITE_ACTIONS_COLLECTION = "media.quality-b15-suite-actions";

export const B15_QUALITY_DIMENSIONS = [
  "identity",
  "ageRange",
  "facialDrift",
  "pose",
  "background",
  "artifacts",
  "handsTeethEyes",
  "clarity",
  "aestheticUsability",
] as const;

export type B15QualityDimension = (typeof B15_QUALITY_DIMENSIONS)[number];

export const B15_CRITICAL_NON_OVERRIDABLE_DIMENSIONS: readonly B15QualityDimension[] = [
  "identity",
  "ageRange",
  "facialDrift",
  "pose",
  "background",
  "artifacts",
  "handsTeethEyes",
  "clarity",
] as const;

export const B15_AGE_SPAN_BANDS = ["near_0_15", "mid_16_40", "wide_41_100"] as const;
export type B15AgeSpanBand = (typeof B15_AGE_SPAN_BANDS)[number];

export const B15_COVERAGE_AXES = {
  gender: ["female", "male"] as const,
  skinTone: ["light", "medium", "deep"] as const,
  ageBand: ["child_0_12", "youth_13_25", "adult_26_59", "senior_60_100"] as const,
  hairstyle: ["short", "long", "curly_or_textured", "bald_or_thinning"] as const,
  eyewear: ["none", "glasses"] as const,
  facialHair: ["none", "beard_or_mustache"] as const,
  occlusion: ["unoccluded", "partial_occlusion"] as const,
  lowQualityInput: ["high_clarity", "degraded_blur_or_low_light"] as const,
} as const;

export type B15CoverageAxis = keyof typeof B15_COVERAGE_AXES;

export interface B15SampleCoverageTags {
  readonly gender: string;
  readonly skinTone: string;
  readonly ageBand: string;
  readonly hairstyle: string;
  readonly eyewear: string;
  readonly facialHair: string;
  readonly occlusion: string;
  readonly lowQualityInput: string;
}

export interface B15StratificationKey {
  readonly subjectMode: "single" | "multi";
  readonly ageSpanBand: B15AgeSpanBand;
  readonly provider: string;
  readonly templateId: string;
  readonly channel: string;
}

export interface B15RegressionRule {
  readonly windowSize: number;
  readonly minimumSamples: number;
  readonly maximumFailureRate: number;
  readonly maxDimensionMeanDrop: number;
}

export interface B15BiasGuardRule {
  readonly maxAbsMeanBiasYears: number;
  readonly maxFalseRejectDisparity: number;
}

export interface B15StratifiedCalibrationProfile {
  readonly id: string;
  readonly modelVersion: string;
  readonly modelSha256: string;
  readonly stratum: B15StratificationKey;
  readonly ageToleranceYears: number;
  readonly minimumAgeConfidence: number;
  readonly thresholds: Readonly<Record<B15QualityDimension, number>>;
  readonly baselineMeans?: Readonly<Partial<Record<B15QualityDimension, number>>>;
  readonly regression: B15RegressionRule;
  readonly biasGuard: B15BiasGuardRule;
}

export interface B15ProjectIdentityScope {
  readonly tenantId: string;
  readonly projectScopeId: string;
  readonly sourceAssetId: string;
  readonly authorizedParticipantIds: readonly string[];
}

export interface B15ParticipantMeasurementInput {
  readonly participantId: string;
  readonly sourceAgeYears: number;
  readonly estimatedAgeYears: number;
  readonly ageConfidence: number;
  readonly identity: number;
  readonly facialDrift: number;
}

export interface B15QualitySampleInput {
  readonly tenantId: string;
  readonly projectScopeId: string;
  readonly sourceAssetId: string;
  readonly outputAssetId: string;
  readonly outputSha256: string;
  readonly targetAge: number;
  readonly provider: string;
  readonly templateId: string;
  readonly channel: string;
  readonly modelVersion: string;
  readonly modelSha256: string;
  readonly participants: readonly B15ParticipantMeasurementInput[];
  readonly imageScores: Readonly<{
    pose: number;
    background: number;
    artifacts: number;
    handsTeethEyes: number;
    clarity: number;
    aestheticUsability: number;
  }>;
}

export interface B15ParticipantEvaluation {
  readonly participantId: string;
  readonly sourceAgeYears: number;
  readonly ageSpanYears: number;
  readonly estimatedAgeYears: number;
  readonly signedAgeErrorYears: number;
  readonly ageConfidence: number;
  readonly ageReliable: boolean;
  readonly scores: Readonly<{
    identity: number;
    ageRange: number;
    facialDrift: number;
  }>;
  readonly failedDimensions: readonly ("identity" | "ageRange" | "facialDrift")[];
}

export interface B15QualityEvaluationResult {
  readonly evaluationDigest: string;
  readonly calibrationId: string;
  readonly calibrationSha256: string;
  readonly stratum: B15StratificationKey;
  readonly maxAgeSpanYears: number;
  readonly modelVersion: string;
  readonly modelSha256: string;
  readonly projectIdentityIsolation: "project_scoped_verified";
  readonly scores: Readonly<Record<B15QualityDimension, number>>;
  readonly thresholds: Readonly<Record<B15QualityDimension, number>>;
  readonly participantEvaluations: readonly B15ParticipantEvaluation[];
  readonly uncertainAgeParticipantIds: readonly string[];
  readonly failedDimensions: readonly B15QualityDimension[];
  readonly overBeautificationIdentityDrift: boolean;
  readonly eligibleForHumanAestheticOverride: boolean;
  readonly decision: "pass" | "remediate" | "human_review";
}

export interface B15GoldenSetConsentRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly participantIds: readonly string[];
  readonly purpose: "golden_set_evaluation";
  readonly grantedByActorId: string;
  readonly grantedAt: string;
  readonly retentionUntil: string;
  readonly withdrawnAt: string | null;
  readonly withdrawalReason: string | null;
}

export interface B15EvalSampleRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly datasetKind: "authorized_golden" | "synthetic";
  readonly expectedOutcome: "pass" | "fail_identity" | "fail_age" | "fail_artifact" | "review_aesthetic";
  readonly goldenConsentId: string | null;
  readonly retentionUntil: string | null;
  readonly syntheticGeneratorId: string | null;
  readonly containsRealPerson: boolean;
  readonly status: "active" | "opted_out";
  readonly optedOutAt: string | null;
  readonly optOutReason: string | null;
  readonly tags: B15SampleCoverageTags;
  readonly sample: B15QualitySampleInput | null;
  readonly sampleDigest: string;
}

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const SHA256_PATTERN = /^[a-f0-9]{64}$/u;
const FORBIDDEN_BIOMETRIC_KEYS = new Set([
  "embedding",
  "embeddings",
  "embeddingVector",
  "featureVector",
  "biometricTemplate",
  "faceVector",
  "gallerySearch",
  "crossUserMatch",
  "globalFaceIndex",
  "searchAcrossUsers",
]);
const FORBIDDEN_BLACK_BOX_KEYS = new Set([
  "compositeScore",
  "compositeScoreThreshold",
  "overallScore",
  "overallThreshold",
  "singleScoreThreshold",
  "blackBoxThreshold",
  "weightedTotalThreshold",
  "weights",
]);

const MAX_GOLDEN_RETENTION_MS = 365 * 24 * 3600 * 1000;

export function b15Sha256(value: unknown): string {
  const text = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertExactAllowedKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function requireId(value: unknown, label: string): string {
  if (typeof value !== "string" || !IDENTIFIER_PATTERN.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid bounded identifier`);
  }
  return value;
}

function requireFiniteRange(value: unknown, min: number, max: number, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a finite number in [${min}, ${max}]`);
  }
  return value;
}

function requirePositiveUnit(value: unknown, label: string): number {
  const n = requireFiniteRange(value, 0, 1, label);
  if (n <= 0) {
    throw new DomainError("VALIDATION_FAILED", `${label} threshold must be strictly positive`);
  }
  return n;
}

function scanForForbiddenBiometricKeys(value: unknown, pathLabel: string): void {
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      scanForForbiddenBiometricKeys(value[i], `${pathLabel}[${i}]`);
    }
    return;
  }
  for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_BIOMETRIC_KEYS.has(key)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `CROSS_USER_BIOMETRIC_PROHIBITED: field '${pathLabel}.${key}' is forbidden; identity features are restricted to project-scoped quality verification`,
      );
    }
    scanForForbiddenBiometricKeys(nested, `${pathLabel}.${key}`);
  }
}

export function ageSpanBandFor(maxAgeSpanYears: number): B15AgeSpanBand {
  if (!Number.isInteger(maxAgeSpanYears) || maxAgeSpanYears < 0 || maxAgeSpanYears > 100) {
    throw new DomainError("VALIDATION_FAILED", "ageSpanYears must be an integer between 0 and 100");
  }
  if (maxAgeSpanYears <= 15) return "near_0_15";
  if (maxAgeSpanYears <= 40) return "mid_16_40";
  return "wide_41_100";
}

export function assertProjectScopedIdentity(
  scope: B15ProjectIdentityScope,
  rawCandidate: unknown,
): void {
  scanForForbiddenBiometricKeys(rawCandidate, "qualitySample");
  const candidate = asPlainObject(rawCandidate, "qualitySample");
  if (candidate.tenantId !== scope.tenantId) {
    throw new DomainError(
      "TENANT_SCOPE_MISMATCH",
      "CROSS_TENANT_IDENTITY_PROHIBITED: identity verification must stay within the owning tenant",
    );
  }
  if (candidate.projectScopeId !== scope.projectScopeId || candidate.sourceAssetId !== scope.sourceAssetId) {
    throw new DomainError(
      "TENANT_SCOPE_MISMATCH",
      "CROSS_PROJECT_IDENTITY_PROHIBITED: identity similarity features may only verify the owning project and source asset",
    );
  }
  if (!Array.isArray(candidate.participants) || candidate.participants.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "qualitySample.participants must be a non-empty array");
  }
  const authorized = new Set(scope.authorizedParticipantIds);
  const seen = new Set<string>();
  for (const rawPerson of candidate.participants) {
    const person = asPlainObject(rawPerson, "participant");
    const pid = requireId(person.participantId, "participantId");
    if (seen.has(pid)) {
      throw new DomainError("VALIDATION_FAILED", `duplicate participantId '${pid}' in quality sample`);
    }
    seen.add(pid);
    if (!authorized.has(pid)) {
      throw new DomainError(
        "TENANT_SCOPE_MISMATCH",
        `CROSS_USER_IDENTITY_PROHIBITED: participant '${pid}' is outside authorized project participants`,
      );
    }
  }
}

export function validateStratifiedCalibrationProfile(raw: unknown): B15StratifiedCalibrationProfile {
  const obj = asPlainObject(raw, "calibrationProfile");
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_BLACK_BOX_KEYS.has(key)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `BLACK_BOX_COMPOSITE_PROHIBITED: field '${key}' is forbidden; B15-R02 requires stratified per-dimension thresholds`,
      );
    }
  }
  const allowedTop = new Set([
    "id",
    "modelVersion",
    "modelSha256",
    "stratum",
    "ageToleranceYears",
    "minimumAgeConfidence",
    "thresholds",
    "baselineMeans",
    "regression",
    "biasGuard",
  ]);
  for (const key of Object.keys(obj)) {
    if (!allowedTop.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected calibrationProfile field '${key}'`);
    }
  }

  const id = requireId(obj.id, "calibrationProfile.id");
  const modelVersion = requireId(obj.modelVersion, "calibrationProfile.modelVersion");
  if (typeof obj.modelSha256 !== "string" || !SHA256_PATTERN.test(obj.modelSha256)) {
    throw new DomainError("VALIDATION_FAILED", "calibrationProfile.modelSha256 must be a 64-hex SHA-256 digest");
  }

  const stratumObj = asPlainObject(obj.stratum, "calibrationProfile.stratum");
  assertExactAllowedKeys(
    stratumObj,
    ["subjectMode", "ageSpanBand", "provider", "templateId", "channel"],
    "calibrationProfile.stratum",
  );
  if (Object.keys(stratumObj).length !== 5) {
    throw new DomainError("VALIDATION_FAILED", "stratum must specify subjectMode, ageSpanBand, provider, templateId, and channel");
  }
  const subjectMode = stratumObj.subjectMode;
  if (subjectMode !== "single" && subjectMode !== "multi") {
    throw new DomainError("VALIDATION_FAILED", "stratum.subjectMode must be 'single' or 'multi'");
  }
  const ageSpanBand = stratumObj.ageSpanBand as B15AgeSpanBand;
  if (!B15_AGE_SPAN_BANDS.includes(ageSpanBand)) {
    throw new DomainError("VALIDATION_FAILED", "stratum.ageSpanBand must be near_0_15, mid_16_40, or wide_41_100");
  }
  const provider = requireId(stratumObj.provider, "stratum.provider");
  const templateId = requireId(stratumObj.templateId, "stratum.templateId");
  const channel = requireId(stratumObj.channel, "stratum.channel");

  const ageToleranceYears = requireFiniteRange(obj.ageToleranceYears, 1, 50, "ageToleranceYears");
  const minimumAgeConfidence = requirePositiveUnit(obj.minimumAgeConfidence, "minimumAgeConfidence");

  const thresholdsObj = asPlainObject(obj.thresholds, "calibrationProfile.thresholds");
  for (const key of Object.keys(thresholdsObj)) {
    if (FORBIDDEN_BLACK_BOX_KEYS.has(key)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `BLACK_BOX_COMPOSITE_PROHIBITED: threshold '${key}' is forbidden`,
      );
    }
  }
  if (
    Object.keys(thresholdsObj).length !== B15_QUALITY_DIMENSIONS.length ||
    B15_QUALITY_DIMENSIONS.some((dim) => !Object.hasOwn(thresholdsObj, dim))
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `thresholds must specify all ${B15_QUALITY_DIMENSIONS.length} dimensions (${B15_QUALITY_DIMENSIONS.join(", ")})`,
    );
  }
  const thresholds = {} as Record<B15QualityDimension, number>;
  for (const dim of B15_QUALITY_DIMENSIONS) {
    thresholds[dim] = requirePositiveUnit(thresholdsObj[dim], `thresholds.${dim}`);
  }

  let baselineMeans: Partial<Record<B15QualityDimension, number>> | undefined;
  if (obj.baselineMeans !== undefined) {
    const bmObj = asPlainObject(obj.baselineMeans, "calibrationProfile.baselineMeans");
    baselineMeans = {};
    for (const [key, val] of Object.entries(bmObj)) {
      if (!(B15_QUALITY_DIMENSIONS as readonly string[]).includes(key)) {
        throw new DomainError("VALIDATION_FAILED", `Unknown baselineMeans dimension '${key}'`);
      }
      baselineMeans[key as B15QualityDimension] = requireFiniteRange(val, 0, 1, `baselineMeans.${key}`);
    }
  }

  const regObj = asPlainObject(obj.regression, "calibrationProfile.regression");
  assertExactAllowedKeys(
    regObj,
    ["windowSize", "minimumSamples", "maximumFailureRate", "maxDimensionMeanDrop"],
    "calibrationProfile.regression",
  );
  const windowSize = requireFiniteRange(regObj.windowSize, 2, 100, "regression.windowSize");
  const minimumSamples = requireFiniteRange(regObj.minimumSamples, 2, windowSize, "regression.minimumSamples");
  if (!Number.isInteger(windowSize) || !Number.isInteger(minimumSamples)) {
    throw new DomainError("VALIDATION_FAILED", "regression windowSize and minimumSamples must be integers");
  }
  const maximumFailureRate = requirePositiveUnit(regObj.maximumFailureRate, "regression.maximumFailureRate");
  const maxDimensionMeanDrop =
    regObj.maxDimensionMeanDrop === undefined
      ? 0.15
      : requirePositiveUnit(regObj.maxDimensionMeanDrop, "regression.maxDimensionMeanDrop");

  const biasObj =
    obj.biasGuard === undefined
      ? { maxAbsMeanBiasYears: 6, maxFalseRejectDisparity: 0.2 }
      : asPlainObject(obj.biasGuard, "calibrationProfile.biasGuard");
  if (obj.biasGuard !== undefined) {
    assertExactAllowedKeys(
      biasObj,
      ["maxAbsMeanBiasYears", "maxFalseRejectDisparity"],
      "calibrationProfile.biasGuard",
    );
  }
  const maxAbsMeanBiasYears = requireFiniteRange(
    biasObj.maxAbsMeanBiasYears,
    0.5,
    25,
    "biasGuard.maxAbsMeanBiasYears",
  );
  const maxFalseRejectDisparity = requirePositiveUnit(
    biasObj.maxFalseRejectDisparity,
    "biasGuard.maxFalseRejectDisparity",
  );

  return Object.freeze({
    id,
    modelVersion,
    modelSha256: obj.modelSha256,
    stratum: Object.freeze({ subjectMode, ageSpanBand, provider, templateId, channel }),
    ageToleranceYears,
    minimumAgeConfidence,
    thresholds: Object.freeze(thresholds),
    ...(baselineMeans === undefined ? {} : { baselineMeans: Object.freeze(baselineMeans) }),
    regression: Object.freeze({
      windowSize,
      minimumSamples,
      maximumFailureRate,
      maxDimensionMeanDrop,
    }),
    biasGuard: Object.freeze({
      maxAbsMeanBiasYears,
      maxFalseRejectDisparity,
    }),
  });
}

export function validateQualitySampleInput(
  raw: unknown,
  scope?: B15ProjectIdentityScope,
): B15QualitySampleInput {
  if (scope !== undefined) {
    assertProjectScopedIdentity(scope, raw);
  } else {
    scanForForbiddenBiometricKeys(raw, "qualitySample");
  }
  const obj = asPlainObject(raw, "qualitySample");
  assertExactAllowedKeys(
    obj,
    [
      "tenantId",
      "projectScopeId",
      "sourceAssetId",
      "outputAssetId",
      "outputSha256",
      "targetAge",
      "provider",
      "templateId",
      "channel",
      "modelVersion",
      "modelSha256",
      "participants",
      "imageScores",
    ],
    "qualitySample",
  );
  const tenantId = requireId(obj.tenantId, "tenantId");
  const projectScopeId = requireId(obj.projectScopeId, "projectScopeId");
  const sourceAssetId = requireId(obj.sourceAssetId, "sourceAssetId");
  const outputAssetId = requireId(obj.outputAssetId, "outputAssetId");
  if (typeof obj.outputSha256 !== "string" || !SHA256_PATTERN.test(obj.outputSha256)) {
    throw new DomainError("VALIDATION_FAILED", "outputSha256 must be a 64-hex SHA-256 digest");
  }
  const targetAge = requireFiniteRange(obj.targetAge, 0, 100, "targetAge");
  if (!Number.isInteger(targetAge)) {
    throw new DomainError("VALIDATION_FAILED", "targetAge must be an integer between 0 and 100");
  }
  const provider = requireId(obj.provider, "provider");
  const templateId = requireId(obj.templateId, "templateId");
  const channel = requireId(obj.channel, "channel");
  const modelVersion = requireId(obj.modelVersion, "modelVersion");
  if (typeof obj.modelSha256 !== "string" || !SHA256_PATTERN.test(obj.modelSha256)) {
    throw new DomainError("VALIDATION_FAILED", "modelSha256 must be a 64-hex SHA-256 digest");
  }

  if (!Array.isArray(obj.participants) || obj.participants.length < 1 || obj.participants.length > 8) {
    throw new DomainError("VALIDATION_FAILED", "participants must contain 1..8 people");
  }
  const seen = new Set<string>();
  const participants: B15ParticipantMeasurementInput[] = obj.participants.map((entry, idx) => {
    const p = asPlainObject(entry, `participants[${idx}]`);
    assertExactAllowedKeys(
      p,
      ["participantId", "sourceAgeYears", "estimatedAgeYears", "ageConfidence", "identity", "facialDrift"],
      `participants[${idx}]`,
    );
    const participantId = requireId(p.participantId, `participants[${idx}].participantId`);
    if (seen.has(participantId)) {
      throw new DomainError("VALIDATION_FAILED", `duplicate participant '${participantId}'`);
    }
    seen.add(participantId);
    const sourceAgeYears = requireFiniteRange(p.sourceAgeYears, 0, 100, `participants[${idx}].sourceAgeYears`);
    if (!Number.isInteger(sourceAgeYears)) {
      throw new DomainError("VALIDATION_FAILED", "sourceAgeYears must be an integer in [0, 100]");
    }
    return Object.freeze({
      participantId,
      sourceAgeYears,
      estimatedAgeYears: requireFiniteRange(p.estimatedAgeYears, 0, 120, `participants[${idx}].estimatedAgeYears`),
      ageConfidence: requireFiniteRange(p.ageConfidence, 0, 1, `participants[${idx}].ageConfidence`),
      identity: requireFiniteRange(p.identity, 0, 1, `participants[${idx}].identity`),
      facialDrift: requireFiniteRange(p.facialDrift, 0, 1, `participants[${idx}].facialDrift`),
    });
  });

  const img = asPlainObject(obj.imageScores, "imageScores");
  const requiredImg = ["pose", "background", "artifacts", "handsTeethEyes", "clarity", "aestheticUsability"] as const;
  if (Object.keys(img).length !== requiredImg.length || requiredImg.some((k) => !Object.hasOwn(img, k))) {
    throw new DomainError("VALIDATION_FAILED", `imageScores must contain exact keys: ${requiredImg.join(", ")}`);
  }
  const imageScores = Object.freeze({
    pose: requireFiniteRange(img.pose, 0, 1, "imageScores.pose"),
    background: requireFiniteRange(img.background, 0, 1, "imageScores.background"),
    artifacts: requireFiniteRange(img.artifacts, 0, 1, "imageScores.artifacts"),
    handsTeethEyes: requireFiniteRange(img.handsTeethEyes, 0, 1, "imageScores.handsTeethEyes"),
    clarity: requireFiniteRange(img.clarity, 0, 1, "imageScores.clarity"),
    aestheticUsability: requireFiniteRange(img.aestheticUsability, 0, 1, "imageScores.aestheticUsability"),
  });

  return Object.freeze({
    tenantId,
    projectScopeId,
    sourceAssetId,
    outputAssetId,
    outputSha256: obj.outputSha256,
    targetAge,
    provider,
    templateId,
    channel,
    modelVersion,
    modelSha256: obj.modelSha256,
    participants: Object.freeze(participants),
    imageScores,
  });
}

export function resolveStratifiedCalibration(
  profiles: readonly B15StratifiedCalibrationProfile[],
  sample: B15QualitySampleInput,
): B15StratifiedCalibrationProfile {
  const subjectMode: "single" | "multi" = sample.participants.length > 1 ? "multi" : "single";
  const maxSpan = Math.max(...sample.participants.map((p) => Math.abs(sample.targetAge - p.sourceAgeYears)));
  const ageSpanBand = ageSpanBandFor(maxSpan);
  const matches = profiles.filter(
    (p) =>
      p.modelVersion === sample.modelVersion &&
      p.modelSha256 === sample.modelSha256 &&
      p.stratum.subjectMode === subjectMode &&
      p.stratum.ageSpanBand === ageSpanBand &&
      p.stratum.provider === sample.provider &&
      p.stratum.templateId === sample.templateId &&
      p.stratum.channel === sample.channel,
  );
  if (matches.length === 0) {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      `CALIBRATION_STRATUM_MISSING: no calibration profile matches (${subjectMode}, ${ageSpanBand}, ${sample.provider}, ${sample.templateId}, ${sample.channel}, ${sample.modelVersion})`,
    );
  }
  if (matches.length > 1) {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      `CALIBRATION_STRATUM_AMBIGUOUS: multiple calibration profiles match (${subjectMode}, ${ageSpanBand}, ${sample.provider}, ${sample.templateId}, ${sample.channel})`,
    );
  }
  return matches[0]!;
}

export function evaluateStratifiedQualitySample(
  rawSample: unknown,
  profiles: readonly B15StratifiedCalibrationProfile[],
  scope?: B15ProjectIdentityScope,
): B15QualityEvaluationResult {
  const sample = validateQualitySampleInput(
    rawSample,
    scope ?? {
      tenantId: String((rawSample as Record<string, unknown>)?.tenantId ?? ""),
      projectScopeId: String((rawSample as Record<string, unknown>)?.projectScopeId ?? ""),
      sourceAssetId: String((rawSample as Record<string, unknown>)?.sourceAssetId ?? ""),
      authorizedParticipantIds: Array.isArray((rawSample as Record<string, unknown>)?.participants)
        ? ((rawSample as Record<string, unknown>).participants as Array<Record<string, unknown>>).map((p) =>
            String(p?.participantId ?? ""),
          )
        : [],
    },
  );
  const profile = resolveStratifiedCalibration(profiles, sample);
  const maxAgeSpanYears = Math.max(...sample.participants.map((p) => Math.abs(sample.targetAge - p.sourceAgeYears)));

  const uncertainAgeParticipantIds: string[] = [];
  const participantEvaluations: B15ParticipantEvaluation[] = sample.participants.map((p) => {
    const ageSpanYears = Math.abs(sample.targetAge - p.sourceAgeYears);
    const signedAgeErrorYears = p.estimatedAgeYears - sample.targetAge;
    const ageReliable = p.ageConfidence >= profile.minimumAgeConfidence;
    if (!ageReliable) {
      uncertainAgeParticipantIds.push(p.participantId);
    }
    const ageRangeScore = ageReliable
      ? Math.max(0, 1 - Math.abs(signedAgeErrorYears) / profile.ageToleranceYears)
      : 0;
    const pFailed: Array<"identity" | "ageRange" | "facialDrift"> = [];
    if (p.identity < profile.thresholds.identity) pFailed.push("identity");
    if (ageRangeScore < profile.thresholds.ageRange) pFailed.push("ageRange");
    if (p.facialDrift < profile.thresholds.facialDrift) pFailed.push("facialDrift");
    return Object.freeze({
      participantId: p.participantId,
      sourceAgeYears: p.sourceAgeYears,
      ageSpanYears,
      estimatedAgeYears: p.estimatedAgeYears,
      signedAgeErrorYears,
      ageConfidence: p.ageConfidence,
      ageReliable,
      scores: Object.freeze({
        identity: p.identity,
        ageRange: ageRangeScore,
        facialDrift: p.facialDrift,
      }),
      failedDimensions: Object.freeze(pFailed),
    });
  });

  const scores: Record<B15QualityDimension, number> = {
    identity: Math.min(...participantEvaluations.map((p) => p.scores.identity)),
    ageRange: Math.min(...participantEvaluations.map((p) => p.scores.ageRange)),
    facialDrift: Math.min(...participantEvaluations.map((p) => p.scores.facialDrift)),
    pose: sample.imageScores.pose,
    background: sample.imageScores.background,
    artifacts: sample.imageScores.artifacts,
    handsTeethEyes: sample.imageScores.handsTeethEyes,
    clarity: sample.imageScores.clarity,
    aestheticUsability: sample.imageScores.aestheticUsability,
  };

  const failedDimensions = B15_QUALITY_DIMENSIONS.filter((dim) => scores[dim] < profile.thresholds[dim]);

  const overBeautificationIdentityDrift =
    scores.aestheticUsability >= profile.thresholds.aestheticUsability &&
    scores.clarity >= profile.thresholds.clarity &&
    (scores.identity < profile.thresholds.identity || scores.facialDrift < profile.thresholds.facialDrift);

  const criticalFailed = failedDimensions.some((dim) =>
    B15_CRITICAL_NON_OVERRIDABLE_DIMENSIONS.includes(dim),
  );

  const eligibleForHumanAestheticOverride =
    !criticalFailed &&
    uncertainAgeParticipantIds.length === 0 &&
    !overBeautificationIdentityDrift &&
    failedDimensions.length === 1 &&
    failedDimensions[0] === "aestheticUsability";

  let decision: "pass" | "remediate" | "human_review";
  if (failedDimensions.length === 0 && uncertainAgeParticipantIds.length === 0) {
    decision = "pass";
  } else if (eligibleForHumanAestheticOverride) {
    decision = "human_review";
  } else {
    decision = "remediate";
  }

  const calibrationSha256 = b15Sha256(profile);
  const evaluationDigest = b15Sha256({
    calibrationSha256,
    sourceAssetId: sample.sourceAssetId,
    outputAssetId: sample.outputAssetId,
    outputSha256: sample.outputSha256,
    targetAge: sample.targetAge,
    scores,
    thresholds: profile.thresholds,
    participantEvaluations,
    decision,
  });

  return Object.freeze({
    evaluationDigest,
    calibrationId: profile.id,
    calibrationSha256,
    stratum: profile.stratum,
    maxAgeSpanYears,
    modelVersion: sample.modelVersion,
    modelSha256: sample.modelSha256,
    projectIdentityIsolation: "project_scoped_verified",
    scores: Object.freeze(scores),
    thresholds: profile.thresholds,
    participantEvaluations: Object.freeze(participantEvaluations),
    uncertainAgeParticipantIds: Object.freeze(uncertainAgeParticipantIds),
    failedDimensions: Object.freeze(failedDimensions),
    overBeautificationIdentityDrift,
    eligibleForHumanAestheticOverride,
    decision,
  });
}

export function validateCoverageTags(raw: unknown): B15SampleCoverageTags {
  const obj = asPlainObject(raw, "coverageTags");
  const axes = Object.keys(B15_COVERAGE_AXES) as B15CoverageAxis[];
  if (Object.keys(obj).length !== axes.length || axes.some((a) => !Object.hasOwn(obj, a))) {
    throw new DomainError("VALIDATION_FAILED", `coverageTags must define all 8 axes: ${axes.join(", ")}`);
  }
  const result = {} as Record<B15CoverageAxis, string>;
  for (const axis of axes) {
    const val = requireId(obj[axis], `coverageTags.${axis}`);
    const allowed = B15_COVERAGE_AXES[axis] as readonly string[];
    if (!allowed.includes(val)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `coverageTags.${axis}='${val}' must be one of [${allowed.join(", ")}]`,
      );
    }
    result[axis] = val;
  }
  return Object.freeze(result) as B15SampleCoverageTags;
}

export interface B15SuiteCoverageReport {
  readonly complete: boolean;
  readonly activeGoldenCount: number;
  readonly activeSyntheticCount: number;
  readonly axisCoverage: Readonly<Record<B15CoverageAxis, readonly string[]>>;
  readonly missingStrata: readonly string[];
}

export function verifySuiteCoverage(samples: readonly B15EvalSampleRecord[]): B15SuiteCoverageReport {
  const active = samples.filter((s) => s.status === "active" && s.sample !== null);
  const activeGoldenCount = active.filter((s) => s.datasetKind === "authorized_golden").length;
  const activeSyntheticCount = active.filter((s) => s.datasetKind === "synthetic").length;

  const axisCoverage = {} as Record<B15CoverageAxis, readonly string[]>;
  const missingStrata: string[] = [];

  if (activeGoldenCount === 0) missingStrata.push("datasetKind:authorized_golden");
  if (activeSyntheticCount === 0) missingStrata.push("datasetKind:synthetic");

  for (const axis of Object.keys(B15_COVERAGE_AXES) as B15CoverageAxis[]) {
    const present = [...new Set(active.map((s) => s.tags[axis]))].sort();
    axisCoverage[axis] = Object.freeze(present);
    for (const requiredVal of B15_COVERAGE_AXES[axis]) {
      if (!present.includes(requiredVal)) {
        missingStrata.push(`${axis}:${requiredVal}`);
      }
    }
  }

  return Object.freeze({
    complete: missingStrata.length === 0,
    activeGoldenCount,
    activeSyntheticCount,
    axisCoverage: Object.freeze(axisCoverage),
    missingStrata: Object.freeze(missingStrata),
  });
}

export interface B15AgeClassifierBiasReport {
  readonly childToSeniorCount: number;
  readonly controlCount: number;
  readonly childToSeniorMeanSignedErrorYears: number;
  readonly childToSeniorMaeYears: number;
  readonly childToSeniorFalseRejectRate: number;
  readonly controlFalseRejectRate: number;
  readonly falseRejectDisparity: number;
  readonly biasDetected: boolean;
  readonly reasons: readonly string[];
}

export function evaluateAgeClassifierBias(
  entries: readonly {
    readonly record: B15EvalSampleRecord;
    readonly evaluation: B15QualityEvaluationResult;
  }[],
  rule: B15BiasGuardRule,
): B15AgeClassifierBiasReport {
  const isChildToSeniorParticipant = (p: B15ParticipantEvaluation): boolean =>
    p.sourceAgeYears <= 12 && p.ageSpanYears >= 41;

  const childToSenior = entries.filter(({ evaluation }) =>
    evaluation.participantEvaluations.some(isChildToSeniorParticipant),
  );
  const control = entries.filter((item) => !childToSenior.includes(item));

  const agePlausibleChildToSenior = childToSenior.filter(
    ({ record }) => record.expectedOutcome === "pass" || record.expectedOutcome === "review_aesthetic",
  );
  const signedErrors = agePlausibleChildToSenior.flatMap(({ evaluation }) =>
    evaluation.participantEvaluations
      .filter(isChildToSeniorParticipant)
      .map((p) => p.signedAgeErrorYears),
  );
  const childToSeniorMeanSignedErrorYears =
    signedErrors.length === 0 ? 0 : signedErrors.reduce((a, b) => a + b, 0) / signedErrors.length;
  const childToSeniorMaeYears =
    signedErrors.length === 0
      ? 0
      : signedErrors.reduce((a, b) => a + Math.abs(b), 0) / signedErrors.length;

  const falseRejectRateFor = (
    bucket: readonly { readonly record: B15EvalSampleRecord; readonly evaluation: B15QualityEvaluationResult }[],
  ): number => {
    const expectedPass = bucket.filter((b) => b.record.expectedOutcome === "pass");
    if (expectedPass.length === 0) return 0;
    const ageFalseRejects = expectedPass.filter(
      ({ evaluation }) =>
        evaluation.decision !== "pass" &&
        (evaluation.failedDimensions.includes("ageRange") || evaluation.uncertainAgeParticipantIds.length > 0),
    );
    return ageFalseRejects.length / expectedPass.length;
  };

  const childToSeniorFalseRejectRate = falseRejectRateFor(childToSenior);
  const controlFalseRejectRate = falseRejectRateFor(control);
  const falseRejectDisparity = Math.max(0, childToSeniorFalseRejectRate - controlFalseRejectRate);

  const reasons: string[] = [];
  if (
    signedErrors.length > 0 &&
    Math.abs(childToSeniorMeanSignedErrorYears) > rule.maxAbsMeanBiasYears
  ) {
    reasons.push(
      `AGE_CLASSIFIER_DIRECTIONAL_BIAS: child-to-senior mean signed error ${childToSeniorMeanSignedErrorYears.toFixed(2)}y exceeds +/-${rule.maxAbsMeanBiasYears}y`,
    );
  }
  if (childToSenior.length > 0 && falseRejectDisparity > rule.maxFalseRejectDisparity) {
    reasons.push(
      `AGE_CLASSIFIER_DISPARITY: child-to-senior false-reject disparity ${falseRejectDisparity.toFixed(3)} exceeds ${rule.maxFalseRejectDisparity}`,
    );
  }

  return Object.freeze({
    childToSeniorCount: childToSenior.length,
    controlCount: control.length,
    childToSeniorMeanSignedErrorYears,
    childToSeniorMaeYears,
    childToSeniorFalseRejectRate,
    controlFalseRejectRate,
    falseRejectDisparity,
    biasDetected: reasons.length > 0,
    reasons: Object.freeze(reasons),
  });
}

function systemQualityActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "b15-quality-suite-controller",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: [
      "record:create",
      "record:read",
      "record:update",
      "record:list",
      "audit:append",
      "media.quality.evaluate",
      "media.quality.control",
    ],
    purpose: "quality_assurance",
    requestId,
    stepUp: true,
  };
}

async function tryGetRecord(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope | undefined> {
  try {
    return await runtime.getRecord(actor, collection, id);
  } catch (error) {
    if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") return undefined;
    throw error;
  }
}

export class GoldenAndSyntheticSuiteService {
  private readonly clock: () => Date;

  constructor(
    private readonly runtime: LifeTimeMachineRuntimePort,
    clock?: () => Date,
  ) {
    this.clock = clock ?? (() => new Date());
  }

  private async runIdempotentSuiteAction<T>(
    sys: ActorContext,
    scopeKey: string,
    idempotencyKey: string,
    requestPayload: unknown,
    execute: () => Promise<T>,
  ): Promise<T> {
    if (typeof idempotencyKey !== "string" || idempotencyKey.trim().length < 4 || idempotencyKey.length > 200) {
      throw new DomainError("VALIDATION_FAILED", "idempotencyKey (4..200 chars) is required");
    }
    const actionId = `b15sact_${b15Sha256(`${sys.tenantId}\u0000${scopeKey}\u0000${idempotencyKey.trim()}`).slice(0, 44)}`;
    const fingerprint = b15Sha256(requestPayload);
    const claimNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    let ownsClaim = false;

    const existing = await tryGetRecord(this.runtime, sys, B15_SUITE_ACTIONS_COLLECTION, actionId);
    if (existing !== undefined) {
      if (existing.data.fingerprint !== fingerprint) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different B15 dataset/calibration payload",
        );
      }
      if (existing.data.status === "completed") {
        return existing.data.result as unknown as T;
      }
      if (existing.data.status === "failed_rolled_back") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B15_SUITE_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            data: { fingerprint, status: "in_flight", claimNonce },
            idempotencyKey: `reclaim:${actionId}:${claimNonce}`,
          });
          ownsClaim = true;
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
        }
      }
    } else {
      try {
        await this.runtime.createRecord(sys, {
          collection: B15_SUITE_ACTIONS_COLLECTION,
          id: actionId,
          processingPurpose: "quality_assurance",
          ownerActorId: null,
          participantIds: [],
          data: { fingerprint, status: "in_flight", claimNonce },
          idempotencyKey: `claim:${actionId}`,
        });
        ownsClaim = true;
      } catch (error) {
        if (!(error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code))) {
          throw error;
        }
      }
    }

    if (!ownsClaim) {
      for (let poll = 0; poll < 40; poll += 1) {
        const current = await tryGetRecord(this.runtime, sys, B15_SUITE_ACTIONS_COLLECTION, actionId);
        if (current !== undefined) {
          if (current.data.fingerprint !== fingerprint) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              "Idempotency-Key was reused with a different B15 dataset/calibration payload",
            );
          }
          if (current.data.status === "completed") {
            return current.data.result as unknown as T;
          }
          if (current.data.status === "failed_rolled_back") {
            throw new DomainError("VERSION_CONFLICT", "Concurrent B15 suite operation rolled back; retry the request");
          }
        }
        await delay(15);
      }
      const finalEnv = await tryGetRecord(this.runtime, sys, B15_SUITE_ACTIONS_COLLECTION, actionId);
      if (finalEnv?.data.status === "completed") {
        return finalEnv.data.result as unknown as T;
      }
      throw new DomainError("VERSION_CONFLICT", "B15 suite operation is currently in flight; retry shortly");
    }

    try {
      const result = await execute();
      const claimEnv = await tryGetRecord(this.runtime, sys, B15_SUITE_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined) {
        await this.runtime.updateRecord(sys, {
          collection: B15_SUITE_ACTIONS_COLLECTION,
          id: actionId,
          expectedVersion: claimEnv.version,
          data: {
            fingerprint,
            status: "completed",
            result: JSON.parse(canonicalJson(result)) as JsonObject,
          },
          idempotencyKey: `done:${actionId}:${claimNonce}`,
        });
      }
      return result;
    } catch (error) {
      const claimEnv = await tryGetRecord(this.runtime, sys, B15_SUITE_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined && claimEnv.data.status === "in_flight") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B15_SUITE_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: claimEnv.version,
            data: { fingerprint, status: "failed_rolled_back", claimNonce },
            idempotencyKey: `rb:${actionId}:${claimNonce}`,
          });
        } catch {
          // Best-effort claim rollback
        }
      }
      throw error;
    }
  }

  private async assertSourceAssetNotDeleted(sys: ActorContext, sourceAssetId: string): Promise<void> {
    const deleted = await tryGetRecord(this.runtime, sys, "media.deletion-receipts", sourceAssetId);
    if (deleted !== undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `SOURCE_ASSET_DELETED: source asset '${sourceAssetId}' has been deleted via B05 and cannot be used in B15 evaluation datasets`,
      );
    }
  }

  async registerCalibrationProfile(
    actor: ActorContext,
    rawProfile: unknown,
    idempotencyKey: string,
  ): Promise<B15StratifiedCalibrationProfile> {
    const profile = validateStratifiedCalibrationProfile(rawProfile);
    const sys = systemQualityActor(actor.tenantId, actor.requestId ?? "b15-cal");

    return this.runIdempotentSuiteAction(
      sys,
      `cal-register:${actor.actorId}`,
      idempotencyKey,
      profile,
      async () => {
        const existing = await tryGetRecord(this.runtime, sys, B15_CALIBRATIONS_COLLECTION, profile.id);
        if (existing !== undefined) {
          const stored = validateStratifiedCalibrationProfile(existing.data.profile);
          if (b15Sha256(stored) !== b15Sha256(profile)) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              `Calibration profile '${profile.id}' already exists with different parameters`,
            );
          }
          return stored;
        }

        const all = await this.listCalibrationProfiles(actor);
        const duplicateStratum = all.find(
          (p) =>
            p.id !== profile.id &&
            p.modelVersion === profile.modelVersion &&
            p.modelSha256 === profile.modelSha256 &&
            p.stratum.subjectMode === profile.stratum.subjectMode &&
            p.stratum.ageSpanBand === profile.stratum.ageSpanBand &&
            p.stratum.provider === profile.stratum.provider &&
            p.stratum.templateId === profile.stratum.templateId &&
            p.stratum.channel === profile.stratum.channel,
        );
        if (duplicateStratum !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Calibration stratum already registered by '${duplicateStratum.id}'`,
          );
        }

        await this.runtime.createRecord(sys, {
          collection: B15_CALIBRATIONS_COLLECTION,
          id: profile.id,
          processingPurpose: "quality_assurance",
          ownerActorId: null,
          participantIds: [],
          data: { profile: JSON.parse(canonicalJson(profile)) as JsonObject },
          idempotencyKey: `b15-cal:${profile.id}:${idempotencyKey}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "b15.calibration.registered",
          resourceType: B15_CALIBRATIONS_COLLECTION,
          resourceId: profile.id,
          details: { actorId: actor.actorId, modelVersion: profile.modelVersion, stratum: profile.stratum as unknown as JsonObject },
        });
        return profile;
      },
    );
  }

  async listCalibrationProfiles(actor: ActorContext): Promise<readonly B15StratifiedCalibrationProfile[]> {
    const sys = systemQualityActor(actor.tenantId, actor.requestId ?? "b15-cal-list");
    const rows = await listQualityRecords(this.runtime, sys, B15_CALIBRATIONS_COLLECTION);
    return rows.map((row) => validateStratifiedCalibrationProfile(row.data.profile));
  }

  async grantGoldenSetConsent(
    actor: ActorContext,
    input: {
      readonly id: string;
      readonly participantIds: readonly string[];
      readonly purpose: string;
      readonly retentionUntil: string;
    },
    idempotencyKey: string,
  ): Promise<B15GoldenSetConsentRecord> {
    const id = requireId(input.id, "goldenConsent.id");
    if (input.purpose !== "golden_set_evaluation") {
      throw new DomainError(
        "CONSENT_REQUIRED",
        "GOLDEN_SET_SEPARATE_CONSENT_REQUIRED: golden set samples require dedicated 'golden_set_evaluation' authorization separate from consumer generation consent",
      );
    }
    if (!Array.isArray(input.participantIds) || input.participantIds.length === 0) {
      throw new DomainError("VALIDATION_FAILED", "goldenConsent.participantIds must be non-empty");
    }
    const participantIds = [...new Set(input.participantIds.map((p, i) => requireId(p, `participantIds[${i}]`)))];
    const nowMs = this.clock().getTime();
    const retentionMs = Date.parse(input.retentionUntil);
    if (!Number.isFinite(retentionMs) || retentionMs <= nowMs) {
      throw new DomainError("VALIDATION_FAILED", "goldenConsent.retentionUntil must be a future ISO timestamp");
    }
    if (retentionMs - nowMs > MAX_GOLDEN_RETENTION_MS) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "GOLDEN_RETENTION_EXCEEDED: golden set retention period must not exceed 365 days without re-authorization",
      );
    }
    const normalizedRetentionUntil = new Date(retentionMs).toISOString();

    const sys = systemQualityActor(actor.tenantId, actor.requestId ?? "b15-gconsent");
    return this.runIdempotentSuiteAction(
      sys,
      `golden-consent:${actor.actorId}`,
      idempotencyKey,
      {
        id,
        participantIds: [...participantIds].sort(),
        purpose: "golden_set_evaluation",
        retentionUntil: normalizedRetentionUntil,
      },
      async () => {
        const existing = await tryGetRecord(this.runtime, sys, B15_GOLDEN_CONSENTS_COLLECTION, id);
        if (existing !== undefined) {
          const stored = existing.data as unknown as B15GoldenSetConsentRecord;
          if (
            actor.roles.includes("consumer") &&
            (existing.ownerActorId !== actor.actorId ||
              stored.grantedByActorId !== actor.actorId ||
              !stored.participantIds.includes(actor.actorId))
          ) {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Golden-set consent identifier '${id}' is already allocated`,
            );
          }
          if (stored.withdrawnAt !== null) {
            throw new DomainError(
              "CONSENT_WITHDRAWN",
              `Golden-set consent '${id}' has been withdrawn and cannot be resurrected`,
            );
          }
          const sameParticipants =
            stored.participantIds.length === participantIds.length &&
            [...stored.participantIds].sort().every((pid, idx) => pid === [...participantIds].sort()[idx]);
          if (!sameParticipants || stored.retentionUntil !== normalizedRetentionUntil) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              `Golden-set consent '${id}' already exists with different parameters`,
            );
          }
          return stored;
        }

        const record: B15GoldenSetConsentRecord = Object.freeze({
          id,
          tenantId: actor.tenantId,
          participantIds: Object.freeze(participantIds),
          purpose: "golden_set_evaluation",
          grantedByActorId: actor.actorId,
          grantedAt: new Date(nowMs).toISOString(),
          retentionUntil: normalizedRetentionUntil,
          withdrawnAt: null,
          withdrawalReason: null,
        });

        await this.runtime.createRecord(sys, {
          collection: B15_GOLDEN_CONSENTS_COLLECTION,
          id,
          processingPurpose: "quality_assurance",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: JSON.parse(canonicalJson(record)) as JsonObject,
          idempotencyKey: `b15-gconsent:${id}:${idempotencyKey}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "b15.golden_consent.granted",
          resourceType: B15_GOLDEN_CONSENTS_COLLECTION,
          resourceId: id,
          details: { actorId: actor.actorId, retentionUntil: record.retentionUntil },
        });
        return record;
      },
    );
  }

  async registerEvalSample(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B15EvalSampleRecord> {
    const obj = asPlainObject(rawInput, "evalSample");
    assertExactAllowedKeys(
      obj,
      [
        "id",
        "datasetKind",
        "expectedOutcome",
        "goldenConsentId",
        "retentionUntil",
        "syntheticGeneratorId",
        "containsRealPerson",
        "tags",
        "sample",
      ],
      "evalSample",
    );
    const id = requireId(obj.id, "evalSample.id");
    const datasetKind = obj.datasetKind;
    if (datasetKind !== "authorized_golden" && datasetKind !== "synthetic") {
      throw new DomainError("VALIDATION_FAILED", "datasetKind must be 'authorized_golden' or 'synthetic'");
    }
    const allowedOutcomes = ["pass", "fail_identity", "fail_age", "fail_artifact", "review_aesthetic"] as const;
    if (typeof obj.expectedOutcome !== "string" || !(allowedOutcomes as readonly string[]).includes(obj.expectedOutcome)) {
      throw new DomainError("VALIDATION_FAILED", `expectedOutcome must be one of ${allowedOutcomes.join(", ")}`);
    }
    const tags = validateCoverageTags(obj.tags);
    const sample = validateQualitySampleInput({
      ...asPlainObject(obj.sample, "evalSample.sample"),
      tenantId: actor.tenantId,
    });
    const sampleDigest = b15Sha256(sample);

    const sys = systemQualityActor(actor.tenantId, actor.requestId ?? "b15-sample");
    return this.runIdempotentSuiteAction(
      sys,
      `sample-register:${actor.actorId}`,
      idempotencyKey,
      {
        id,
        datasetKind,
        expectedOutcome: obj.expectedOutcome,
        goldenConsentId: obj.goldenConsentId ?? null,
        retentionUntil: obj.retentionUntil ?? null,
        syntheticGeneratorId: obj.syntheticGeneratorId ?? null,
        containsRealPerson: Boolean(obj.containsRealPerson),
        tags,
        sampleDigest,
      },
      async () => {
        await this.assertSourceAssetNotDeleted(sys, sample.sourceAssetId);

        const existing = await tryGetRecord(this.runtime, sys, B15_EVAL_SAMPLES_COLLECTION, id);
        if (existing !== undefined) {
          const stored = existing.data as unknown as B15EvalSampleRecord;
          if (stored.status === "opted_out") {
            throw new DomainError(
              "CONSENT_WITHDRAWN",
              `Eval sample '${id}' was opted out and purged; it cannot be resurrected`,
            );
          }
          if (
            stored.sampleDigest !== sampleDigest ||
            stored.datasetKind !== datasetKind ||
            stored.expectedOutcome !== obj.expectedOutcome ||
            stored.goldenConsentId !== (datasetKind === "authorized_golden" ? String(obj.goldenConsentId ?? "") : null) ||
            b15Sha256(stored.tags) !== b15Sha256(tags)
          ) {
            throw new DomainError("IDEMPOTENCY_CONFLICT", `Eval sample '${id}' already exists with different metadata or payload`);
          }
          return stored;
        }

        let goldenConsentId: string | null = null;
        let retentionUntil: string | null = null;
        let syntheticGeneratorId: string | null = null;
        const containsRealPerson = Boolean(obj.containsRealPerson);

        if (datasetKind === "authorized_golden") {
          goldenConsentId = requireId(obj.goldenConsentId, "goldenConsentId");
          const consentEnv = await tryGetRecord(this.runtime, sys, B15_GOLDEN_CONSENTS_COLLECTION, goldenConsentId);
          if (consentEnv === undefined) {
            throw new DomainError("CONSENT_REQUIRED", `Golden set consent '${goldenConsentId}' was not found`);
          }
          const consent = consentEnv.data as unknown as B15GoldenSetConsentRecord;
          if (consent.withdrawnAt !== null) {
            throw new DomainError("CONSENT_WITHDRAWN", `Golden set consent '${goldenConsentId}' has been withdrawn`);
          }
          const nowMs = this.clock().getTime();
          if (Date.parse(consent.retentionUntil) <= nowMs) {
            throw new DomainError("CONSENT_REQUIRED", `Golden set consent '${goldenConsentId}' retention period has expired`);
          }
          for (const p of sample.participants) {
            if (!consent.participantIds.includes(p.participantId)) {
              throw new DomainError(
                "CONSENT_REQUIRED",
                `Participant '${p.participantId}' is not covered by golden set consent '${goldenConsentId}'`,
              );
            }
          }
          const requestedRetention =
            obj.retentionUntil === undefined ? consent.retentionUntil : String(obj.retentionUntil);
          const reqMs = Date.parse(requestedRetention);
          if (!Number.isFinite(reqMs) || reqMs <= nowMs || reqMs > Date.parse(consent.retentionUntil)) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "Golden sample retentionUntil must be in the future and no later than its golden consent retentionUntil",
            );
          }
          retentionUntil = new Date(reqMs).toISOString();
        } else {
          if (containsRealPerson) {
            throw new DomainError(
              "CONSENT_REQUIRED",
              "SYNTHETIC_REAL_PERSON_PROHIBITED: real-person samples must use datasetKind='authorized_golden' with dedicated golden consent",
            );
          }
          syntheticGeneratorId = requireId(obj.syntheticGeneratorId, "syntheticGeneratorId");
        }

        const record: B15EvalSampleRecord = Object.freeze({
          id,
          tenantId: actor.tenantId,
          datasetKind,
          expectedOutcome: obj.expectedOutcome as B15EvalSampleRecord["expectedOutcome"],
          goldenConsentId,
          retentionUntil,
          syntheticGeneratorId,
          containsRealPerson: datasetKind === "authorized_golden" ? true : false,
          status: "active",
          optedOutAt: null,
          optOutReason: null,
          tags,
          sample,
          sampleDigest,
        });

        await this.runtime.createRecord(sys, {
          collection: B15_EVAL_SAMPLES_COLLECTION,
          id,
          processingPurpose: "quality_assurance",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: JSON.parse(canonicalJson(record)) as JsonObject,
          idempotencyKey: `b15-sample:${id}:${idempotencyKey}`,
        });
        return record;
      },
    );
  }

  async optOutGoldenSample(
    actor: ActorContext,
    sampleId: string,
    reason: string,
    idempotencyKey: string,
  ): Promise<B15EvalSampleRecord> {
    const id = requireId(sampleId, "sampleId");
    if (typeof reason !== "string" || reason.trim().length < 3) {
      throw new DomainError("VALIDATION_FAILED", "opt-out requires a non-empty reason");
    }
    const trimmedReason = reason.trim();
    const sys = systemQualityActor(actor.tenantId, actor.requestId ?? "b15-optout");

    return this.runIdempotentSuiteAction(
      sys,
      `sample-optout:${actor.actorId}`,
      idempotencyKey,
      { sampleId: id, reason: trimmedReason },
      async () => {
        const env = await tryGetRecord(this.runtime, sys, B15_EVAL_SAMPLES_COLLECTION, id);
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Eval sample '${id}' was not found`);
        }
        const current = env.data as unknown as B15EvalSampleRecord;
        const nowIso = this.clock().toISOString();

        let updatedRecord = current;
        if (current.status !== "opted_out" || current.sample !== null) {
          updatedRecord = Object.freeze({
            ...current,
            status: "opted_out",
            optedOutAt: nowIso,
            optOutReason: trimmedReason,
            sample: null,
          });
          await this.runtime.updateRecord(sys, {
            collection: B15_EVAL_SAMPLES_COLLECTION,
            id,
            expectedVersion: env.version,
            data: JSON.parse(canonicalJson(updatedRecord)) as JsonObject,
            idempotencyKey: `b15-optout:${id}:v${env.version}`,
          });
        }

        if (current.goldenConsentId !== null) {
          const consentEnv = await tryGetRecord(
            this.runtime,
            sys,
            B15_GOLDEN_CONSENTS_COLLECTION,
            current.goldenConsentId,
          );
          if (
            consentEnv !== undefined &&
            (consentEnv.data as unknown as B15GoldenSetConsentRecord).withdrawnAt === null
          ) {
            const consent = consentEnv.data as unknown as B15GoldenSetConsentRecord;
            await this.runtime.updateRecord(sys, {
              collection: B15_GOLDEN_CONSENTS_COLLECTION,
              id: consent.id,
              expectedVersion: consentEnv.version,
              data: JSON.parse(
                canonicalJson({
                  ...consent,
                  withdrawnAt: nowIso,
                  withdrawalReason: trimmedReason,
                }),
              ) as JsonObject,
              idempotencyKey: `b15-gconsent-withdraw:${consent.id}:v${consentEnv.version}`,
            });
          }

          // Purge all active sibling samples enrolled under the withdrawn goldenConsentId
          const allSamples = await listQualityRecords(this.runtime, sys, B15_EVAL_SAMPLES_COLLECTION);
          for (const row of allSamples) {
            const rec = row.data as unknown as B15EvalSampleRecord;
            if (rec.id === id || rec.goldenConsentId !== current.goldenConsentId) continue;
            if (rec.status === "opted_out" && rec.sample === null) continue;
            const purgedSibling: B15EvalSampleRecord = Object.freeze({
              ...rec,
              status: "opted_out",
              optedOutAt: nowIso,
              optOutReason: trimmedReason,
              sample: null,
            });
            await this.runtime.updateRecord(sys, {
              collection: B15_EVAL_SAMPLES_COLLECTION,
              id: rec.id,
              expectedVersion: row.version,
              data: JSON.parse(canonicalJson(purgedSibling)) as JsonObject,
              idempotencyKey: `b15-optout-sibling:${rec.id}:v${row.version}`,
            });
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "b15.golden_sample.opted_out",
          resourceType: B15_EVAL_SAMPLES_COLLECTION,
          resourceId: id,
          details: {
            actorId: actor.actorId,
            goldenConsentId: current.goldenConsentId,
            reason: trimmedReason,
          },
        });
        return updatedRecord;
      },
    );
  }

  async evaluateCalibrationSuite(
    actor: ActorContext,
    input: { readonly runId: string; readonly requireFullCoverage?: boolean },
    idempotencyKey: string,
  ): Promise<{
    readonly runId: string;
    readonly evaluatedCount: number;
    readonly excludedExpiredOrWithdrawnIds: readonly string[];
    readonly coverage: B15SuiteCoverageReport;
    readonly bias: B15AgeClassifierBiasReport;
    readonly expectationMismatches: readonly { readonly sampleId: string; readonly expected: string; readonly actualDecision: string }[];
    readonly passed: boolean;
  }> {
    const runId = requireId(input.runId, "runId");
    const requireFullCoverage = input.requireFullCoverage !== false;
    const sys = systemQualityActor(actor.tenantId, actor.requestId ?? "b15-eval-suite");

    return this.runIdempotentSuiteAction(
      sys,
      `suite-eval:${actor.actorId}`,
      idempotencyKey,
      { runId, requireFullCoverage },
      async () => {
        const existingRun = await tryGetRecord(this.runtime, sys, B15_EVAL_RUNS_COLLECTION, runId);
        if (existingRun !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Calibration suite evaluation run '${runId}' already exists`,
          );
        }

        const profiles = await this.listCalibrationProfiles(actor);
        if (profiles.length === 0) {
          throw new DomainError("DEPENDENCY_UNAVAILABLE", "No B15 stratified calibration profiles are registered");
        }

        const rows = await listQualityRecords(this.runtime, sys, B15_EVAL_SAMPLES_COLLECTION);
        const nowMs = this.clock().getTime();
        const eligibleRecords: B15EvalSampleRecord[] = [];
        const excludedExpiredOrWithdrawnIds: string[] = [];

        for (const row of rows) {
          const rec = row.data as unknown as B15EvalSampleRecord;
          if (rec.status !== "active" || rec.sample === null) {
            excludedExpiredOrWithdrawnIds.push(rec.id);
            continue;
          }
          const deleted = await tryGetRecord(
            this.runtime,
            sys,
            "media.deletion-receipts",
            rec.sample.sourceAssetId,
          );
          if (deleted !== undefined) {
            excludedExpiredOrWithdrawnIds.push(rec.id);
            continue;
          }
          if (rec.datasetKind === "authorized_golden") {
            if (rec.retentionUntil === null || Date.parse(rec.retentionUntil) <= nowMs || rec.goldenConsentId === null) {
              excludedExpiredOrWithdrawnIds.push(rec.id);
              continue;
            }
            const consentEnv = await tryGetRecord(this.runtime, sys, B15_GOLDEN_CONSENTS_COLLECTION, rec.goldenConsentId);
            const consent = consentEnv?.data as unknown as B15GoldenSetConsentRecord | undefined;
            if (consent === undefined || consent.withdrawnAt !== null || Date.parse(consent.retentionUntil) <= nowMs) {
              excludedExpiredOrWithdrawnIds.push(rec.id);
              continue;
            }
          }
          eligibleRecords.push(rec);
        }

        const coverage = verifySuiteCoverage(eligibleRecords);
        const evaluatedEntries = eligibleRecords.map((record) => ({
          record,
          evaluation: evaluateStratifiedQualitySample(record.sample!, profiles),
        }));

        const strictestBiasRule: B15BiasGuardRule = {
          maxAbsMeanBiasYears: Math.min(...profiles.map((p) => p.biasGuard.maxAbsMeanBiasYears)),
          maxFalseRejectDisparity: Math.min(...profiles.map((p) => p.biasGuard.maxFalseRejectDisparity)),
        };
        const bias = evaluateAgeClassifierBias(evaluatedEntries, strictestBiasRule);

        const expectationMismatches: Array<{ sampleId: string; expected: string; actualDecision: string }> = [];
        for (const { record, evaluation } of evaluatedEntries) {
          const matchesExpectation =
            (record.expectedOutcome === "pass" && evaluation.decision === "pass") ||
            (record.expectedOutcome === "review_aesthetic" && evaluation.decision === "human_review") ||
            (record.expectedOutcome === "fail_identity" &&
              evaluation.decision === "remediate" &&
              (evaluation.failedDimensions.includes("identity") || evaluation.failedDimensions.includes("facialDrift"))) ||
            (record.expectedOutcome === "fail_age" &&
              evaluation.decision === "remediate" &&
              (evaluation.failedDimensions.includes("ageRange") || evaluation.uncertainAgeParticipantIds.length > 0)) ||
            (record.expectedOutcome === "fail_artifact" &&
              evaluation.decision === "remediate" &&
              (evaluation.failedDimensions.includes("artifacts") || evaluation.failedDimensions.includes("handsTeethEyes")));
          if (!matchesExpectation) {
            expectationMismatches.push({
              sampleId: record.id,
              expected: record.expectedOutcome,
              actualDecision: evaluation.decision,
            });
          }
        }

        const passed =
          (!requireFullCoverage || coverage.complete) &&
          !bias.biasDetected &&
          expectationMismatches.length === 0 &&
          evaluatedEntries.length > 0;

        const summary = Object.freeze({
          runId,
          evaluatedCount: evaluatedEntries.length,
          excludedExpiredOrWithdrawnIds: Object.freeze(excludedExpiredOrWithdrawnIds),
          coverage,
          bias,
          expectationMismatches: Object.freeze(expectationMismatches),
          passed,
        });

        await this.runtime.createRecord(sys, {
          collection: B15_EVAL_RUNS_COLLECTION,
          id: runId,
          processingPurpose: "quality_assurance",
          ownerActorId: null,
          participantIds: [],
          data: JSON.parse(canonicalJson(summary)) as JsonObject,
          idempotencyKey: `b15-eval-run:${runId}:${idempotencyKey}`,
        });
        return summary;
      },
    );
  }
}
