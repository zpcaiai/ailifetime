import { createHash } from "node:crypto";
import { OrchestrationError } from "./provider-control-plane.js";
import {
  type ModelVersionReview,
  type ProviderModelRecord,
  type ProviderModelRegistry,
} from "./provider-execution.js";

export interface CanaryMetricSnapshot {
  readonly qualityScoreBasisPoints: number;
  readonly identityConsistencyBasisPoints: number;
  readonly safetyViolationCount: number;
  readonly p95LatencyMs: number;
  readonly unitCostMinor: number;
}

export interface CanaryBenchmarkObservation {
  readonly providerId: string;
  readonly modelId: string;
  readonly baselineVersion: string;
  readonly candidateVersion: string;
  readonly evaluatedAt: string;
  readonly sampleSize: number;
  readonly baselineMetrics: CanaryMetricSnapshot;
  readonly candidateMetrics: CanaryMetricSnapshot;
}

export interface CanaryRegressionThresholds {
  readonly minSampleSize: number;
  readonly minQualityBasisPoints: number;
  readonly maxQualityDropBasisPoints: number;
  readonly minIdentityConsistencyBasisPoints: number;
  readonly maxIdentityDropBasisPoints: number;
  readonly maxP95LatencyMs: number;
  readonly maxLatencyRegressionRatio: number;
  readonly maxUnitCostMinor: number;
  readonly maxCostIncreaseBasisPoints: number;
}

export interface CanaryEvaluationVerdict {
  readonly providerId: string;
  readonly modelId: string;
  readonly baselineVersion: string;
  readonly candidateVersion: string;
  readonly evaluatedAt: string;
  readonly sampleSize: number;
  readonly passed: boolean;
  readonly decision: "promote" | "block_and_rollback";
  readonly blockingReasons: readonly string[];
  readonly evidenceSha256: string;
}

export const DEFAULT_CANARY_THRESHOLDS: CanaryRegressionThresholds = Object.freeze({
  minSampleSize: 20,
  minQualityBasisPoints: 8_500,
  maxQualityDropBasisPoints: 200,
  minIdentityConsistencyBasisPoints: 8_500,
  maxIdentityDropBasisPoints: 200,
  maxP95LatencyMs: 2_000,
  maxLatencyRegressionRatio: 1.25,
  maxUnitCostMinor: 100,
  maxCostIncreaseBasisPoints: 1_000,
});

function validateSnapshot(snapshot: CanaryMetricSnapshot, label: string): void {
  if (
    !Number.isSafeInteger(snapshot.qualityScoreBasisPoints)
    || snapshot.qualityScoreBasisPoints < 0
    || snapshot.qualityScoreBasisPoints > 10_000
    || !Number.isSafeInteger(snapshot.identityConsistencyBasisPoints)
    || snapshot.identityConsistencyBasisPoints < 0
    || snapshot.identityConsistencyBasisPoints > 10_000
    || !Number.isSafeInteger(snapshot.safetyViolationCount)
    || snapshot.safetyViolationCount < 0
    || !Number.isFinite(snapshot.p95LatencyMs)
    || snapshot.p95LatencyMs <= 0
    || !Number.isSafeInteger(snapshot.unitCostMinor)
    || snapshot.unitCostMinor < 0
  ) {
    throw new OrchestrationError("VALIDATION_FAILED", `${label} canary metrics snapshot is invalid`);
  }
}

function validateThresholds(thresholds: CanaryRegressionThresholds): void {
  if (
    !Number.isSafeInteger(thresholds.minSampleSize)
    || thresholds.minSampleSize < 1
    || !Number.isSafeInteger(thresholds.minQualityBasisPoints)
    || thresholds.minQualityBasisPoints < 1
    || thresholds.minQualityBasisPoints > 10_000
    || !Number.isSafeInteger(thresholds.maxQualityDropBasisPoints)
    || thresholds.maxQualityDropBasisPoints < 0
    || !Number.isSafeInteger(thresholds.minIdentityConsistencyBasisPoints)
    || thresholds.minIdentityConsistencyBasisPoints < 1
    || thresholds.minIdentityConsistencyBasisPoints > 10_000
    || !Number.isSafeInteger(thresholds.maxIdentityDropBasisPoints)
    || thresholds.maxIdentityDropBasisPoints < 0
    || !Number.isFinite(thresholds.maxP95LatencyMs)
    || thresholds.maxP95LatencyMs <= 0
    || !Number.isFinite(thresholds.maxLatencyRegressionRatio)
    || thresholds.maxLatencyRegressionRatio < 1
    || !Number.isSafeInteger(thresholds.maxUnitCostMinor)
    || thresholds.maxUnitCostMinor < 0
    || !Number.isSafeInteger(thresholds.maxCostIncreaseBasisPoints)
    || thresholds.maxCostIncreaseBasisPoints < 0
  ) {
    throw new OrchestrationError("VALIDATION_FAILED", "canary regression thresholds are invalid");
  }
}

function strictUtc(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(value) && new Date(value).toISOString() === value;
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.entries(value)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${JSON.stringify(k)}:${stableJson(v)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export class ProviderCanaryEvaluator {
  evaluate(
    observation: CanaryBenchmarkObservation,
    thresholds: CanaryRegressionThresholds = DEFAULT_CANARY_THRESHOLDS,
  ): CanaryEvaluationVerdict {
    if (
      !/^[a-z][a-z0-9-]+$/u.test(observation.providerId)
      || observation.modelId.trim() === ""
      || observation.baselineVersion.trim() === ""
      || observation.candidateVersion.trim() === ""
      || observation.baselineVersion === observation.candidateVersion
      || !strictUtc(observation.evaluatedAt)
      || !Number.isSafeInteger(observation.sampleSize)
      || observation.sampleSize < 1
    ) {
      throw new OrchestrationError("VALIDATION_FAILED", "canary benchmark observation identity or timestamp is invalid");
    }
    validateSnapshot(observation.baselineMetrics, "baseline");
    validateSnapshot(observation.candidateMetrics, "candidate");
    validateThresholds(thresholds);

    const reasons: string[] = [];
    const base = observation.baselineMetrics;
    const cand = observation.candidateMetrics;

    if (observation.sampleSize < thresholds.minSampleSize) {
      reasons.push("INSUFFICIENT_SAMPLE_SIZE");
    }
    // Non-negotiable invariant: safety cannot regress or be traded off for cost/quality
    if (cand.safetyViolationCount > 0) {
      reasons.push("SAFETY_VIOLATION_DETECTED");
    }
    if (cand.qualityScoreBasisPoints < thresholds.minQualityBasisPoints) {
      reasons.push("QUALITY_BELOW_FLOOR");
    }
    if (base.qualityScoreBasisPoints - cand.qualityScoreBasisPoints > thresholds.maxQualityDropBasisPoints) {
      reasons.push("QUALITY_REGRESSION_EXCEEDED");
    }
    if (cand.identityConsistencyBasisPoints < thresholds.minIdentityConsistencyBasisPoints) {
      reasons.push("IDENTITY_CONSISTENCY_BELOW_FLOOR");
    }
    if (
      base.identityConsistencyBasisPoints - cand.identityConsistencyBasisPoints
      > thresholds.maxIdentityDropBasisPoints
    ) {
      reasons.push("IDENTITY_CONSISTENCY_REGRESSION_EXCEEDED");
    }
    if (cand.p95LatencyMs > thresholds.maxP95LatencyMs) {
      reasons.push("LATENCY_SLO_EXCEEDED");
    }
    if (cand.p95LatencyMs > base.p95LatencyMs * thresholds.maxLatencyRegressionRatio) {
      reasons.push("LATENCY_REGRESSION_EXCEEDED");
    }
    if (cand.unitCostMinor > thresholds.maxUnitCostMinor) {
      reasons.push("UNIT_COST_BUDGET_EXCEEDED");
    }
    if (base.unitCostMinor > 0) {
      const increaseBp = Math.round(((cand.unitCostMinor - base.unitCostMinor) * 10_000) / base.unitCostMinor);
      if (increaseBp > thresholds.maxCostIncreaseBasisPoints) {
        reasons.push("COST_INCREASE_EXCEEDED");
      }
    }

    const passed = reasons.length === 0;
    const decision = passed ? "promote" : "block_and_rollback";
    const blockingReasons = Object.freeze([...reasons]);
    const evidenceSha256 = sha256(
      stableJson({
        observation,
        thresholds,
        passed,
        decision,
        blockingReasons,
      }),
    );

    return Object.freeze({
      providerId: observation.providerId,
      modelId: observation.modelId,
      baselineVersion: observation.baselineVersion,
      candidateVersion: observation.candidateVersion,
      evaluatedAt: observation.evaluatedAt,
      sampleSize: observation.sampleSize,
      passed,
      decision,
      blockingReasons,
      evidenceSha256,
    });
  }

  promoteOrRollback(
    registry: ProviderModelRegistry,
    input: {
      readonly candidateRecord: Omit<ProviderModelRecord, "review">;
      readonly observation: CanaryBenchmarkObservation;
      readonly thresholds?: CanaryRegressionThresholds;
      readonly review: Omit<ModelVersionReview, "evidenceSha256"> & { readonly evidenceSha256?: string };
    },
  ): Readonly<{
    readonly promoted: boolean;
    readonly activeVersion: string;
    readonly verdict: CanaryEvaluationVerdict;
  }> {
    const { candidateRecord, observation } = input;
    if (
      candidateRecord.providerId !== observation.providerId
      || candidateRecord.modelId !== observation.modelId
      || candidateRecord.modelVersion !== observation.candidateVersion
      || candidateRecord.priceMinorPerUnit !== observation.candidateMetrics.unitCostMinor
    ) {
      throw new OrchestrationError(
        "VALIDATION_FAILED",
        "candidate model record does not match canary observation identity or unit cost",
      );
    }
    // Confirm baseline version exists in registry
    registry.get(observation.providerId, observation.modelId, observation.baselineVersion);

    const verdict = this.evaluate(observation, input.thresholds ?? DEFAULT_CANARY_THRESHOLDS);
    if (!verdict.passed) {
      const currentActive = registry.get(observation.providerId, observation.modelId);
      if (currentActive.modelVersion === observation.candidateVersion) {
        const restored = registry.rollback(observation.providerId, observation.modelId);
        return Object.freeze({
          promoted: false,
          activeVersion: restored.modelVersion,
          verdict,
        });
      }
      return Object.freeze({
        promoted: false,
        activeVersion: currentActive.modelVersion,
        verdict,
      });
    }

    if (
      input.review.evidenceSha256 !== undefined
      && input.review.evidenceSha256 !== verdict.evidenceSha256
    ) {
      throw new OrchestrationError(
        "AUTHORIZATION_FAILED",
        "model version review evidenceSha256 does not match canary evaluation verdict",
      );
    }

    const boundReview: ModelVersionReview = {
      ...input.review,
      evidenceSha256: verdict.evidenceSha256,
    };
    registry.register({
      ...candidateRecord,
      review: boundReview,
    });
    registry.activate(candidateRecord.providerId, candidateRecord.modelId, candidateRecord.modelVersion);
    return Object.freeze({
      promoted: true,
      activeVersion: candidateRecord.modelVersion,
      verdict,
    });
  }

  assertNoUnreviewedVersionDrift(
    registry: ProviderModelRegistry,
    input: {
      readonly providerId: string;
      readonly modelId: string;
      readonly reportedUpstreamVersion: string;
    },
  ): ProviderModelRecord {
    const active = registry.get(input.providerId, input.modelId);
    if (active.modelVersion !== input.reportedUpstreamVersion.trim()) {
      throw new OrchestrationError(
        "AUTHORIZATION_FAILED",
        `upstream provider model version drifted from ${active.modelVersion} to ${input.reportedUpstreamVersion} without quality, safety, cost, and contract review`,
      );
    }
    return active;
  }
}
