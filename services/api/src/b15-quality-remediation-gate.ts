import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  canonicalJson,
  DomainError,
  listQualityRecords,
  QUALITY_CONTROLS,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import {
  B15_CRITICAL_NON_OVERRIDABLE_DIMENSIONS,
  B15_QUALITY_DIMENSIONS,
  b15Sha256,
  evaluateStratifiedQualitySample,
  resolveStratifiedCalibration,
  validateQualitySampleInput,
  type B15QualityDimension,
  type B15QualityEvaluationResult,
  type B15QualitySampleInput,
  type B15StratificationKey,
  type B15StratifiedCalibrationProfile,
} from "./b15-quality-evaluation-suite.js";

export const B15_REMEDIATIONS_COLLECTION = "media.quality-b15-remediations";
export const B15_PUBLISH_GATES_COLLECTION = "media.quality-b15-publish-gates";
export const B15_TRAFFIC_CONTROLS_COLLECTION = "media.quality-b15-traffic-controls";
export const B15_ACTIONS_COLLECTION = "media.quality-b15-actions";

export const B15_REMEDIATION_PATHS = [
  "auto_retry",
  "alternate_provider",
  "local_repair",
  "human_review",
] as const;

export type B15RemediationPath = (typeof B15_REMEDIATION_PATHS)[number];

export const ANTI_DOWNLOAD_PREVIEW_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "private, no-store, no-transform",
  "content-disposition": "inline",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "cross-origin-resource-policy": "same-origin",
  "content-security-policy": "default-src 'none'; img-src 'self'; sandbox",
  "x-ltm-download-policy": "prohibited-inline-review-only",
});

export interface B15PathCapRule {
  readonly maxAttempts: number;
  readonly maxCostMinor: number;
  readonly unitCostMinor: number;
  readonly alternateProviders?: readonly string[];
}

export interface B15RemediationBudgetPolicy {
  readonly maxTotalAttempts: number;
  readonly maxTotalCostMinor: number;
  readonly paths: Readonly<Record<B15RemediationPath, B15PathCapRule>>;
}

export interface B15PathLedgerState {
  readonly attemptsUsed: number;
  readonly costMinorSpent: number;
  readonly maxAttempts: number;
  readonly maxCostMinor: number;
}

export interface B15RemediationAttemptEntry {
  readonly seq: number;
  readonly path: B15RemediationPath;
  readonly costMinor: number;
  readonly providerUsed: string;
  readonly actorId: string;
  readonly at: string;
  readonly note: string;
}

export interface B15HumanReviewProposal {
  readonly proposerActorId: string;
  readonly decision: "approve" | "reject";
  readonly overrideReason: string;
  readonly ticket: string;
  readonly proposedAt: string;
}

export interface B15HumanReviewApproval {
  readonly proposerActorId: string;
  readonly confirmerActorId: string;
  readonly decision: "approve" | "reject";
  readonly overrideReason: string;
  readonly ticket: string;
  readonly confirmedAt: string;
}

export type B15RemediationCaseState =
  | "passed_ready"
  | "remediating"
  | "awaiting_human_review"
  | "human_proposed"
  | "human_approved"
  | "human_rejected"
  | "exhausted_rejected";

export interface B15RemediationCaseRecord {
  readonly caseId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly state: B15RemediationCaseState;
  readonly sampleMeta: Readonly<{
    projectScopeId: string;
    sourceAssetId: string;
    outputAssetId: string;
    outputSha256: string;
    targetAge: number;
    provider: string;
    templateId: string;
    channel: string;
    participantIds: readonly string[];
  }>;
  readonly evaluation: B15QualityEvaluationResult;
  readonly budgetPolicy: B15RemediationBudgetPolicy;
  readonly totalAttemptsUsed: number;
  readonly totalCostMinorSpent: number;
  readonly pathLedger: Readonly<Record<B15RemediationPath, B15PathLedgerState>>;
  readonly recommendedPath: B15RemediationPath | null;
  readonly attempts: readonly B15RemediationAttemptEntry[];
  readonly previewInspectedBy: readonly string[];
  readonly proposal: B15HumanReviewProposal | null;
  readonly approval: B15HumanReviewApproval | null;
  readonly retractionCount: number;
  readonly trafficControlId: string;
  readonly updatedAt: string;
}

export interface B15PublishGateRecord {
  readonly gateId: string;
  readonly caseId: string;
  readonly tenantId: string;
  readonly projectScopeId: string;
  readonly sourceAssetId: string;
  readonly outputAssetId: string;
  readonly outputSha256: string;
  readonly targetAge: number;
  readonly stratum: B15StratificationKey;
  readonly modelVersion: string;
  readonly modelSha256: string;
  readonly calibrationId: string;
  readonly calibrationSha256: string;
  readonly scores: Readonly<Record<B15QualityDimension, number>>;
  readonly thresholds: Readonly<Record<B15QualityDimension, number>>;
  readonly failedDimensions: readonly B15QualityDimension[];
  readonly decision: "published";
  readonly overridden: boolean;
  readonly overrideReason: string | null;
  readonly humanApproval: B15HumanReviewApproval | null;
  readonly trafficControlId: string;
  readonly publishedAt: string;
}

export interface B15TrafficObservation {
  readonly observationKey: string;
  readonly caseId: string;
  readonly failed: boolean;
  readonly scores: Readonly<Record<B15QualityDimension, number>>;
  readonly at: string;
}

export interface B15TrafficControlRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly state: "active" | "stopped";
  readonly epoch: number;
  readonly modelVersion: string;
  readonly modelSha256: string;
  readonly provider: string;
  readonly templateId: string;
  readonly channel: string;
  readonly subjectMode: "single" | "multi";
  readonly sampleCount: number;
  readonly failureCount: number;
  readonly failureRate: number;
  readonly stopReason: string | null;
  readonly windowDigest: string;
  readonly observations: readonly B15TrafficObservation[];
  readonly resumeProposal: Readonly<{
    actorId: string;
    reason: string;
    ticket: string;
    windowDigest: string;
  }> | null;
  readonly lastResume: Readonly<{
    proposer: string;
    confirmer: string;
    reason: string;
    ticket: string;
    at: string;
  }> | null;
}

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const LOCAL_REPAIRABLE_ONLY: readonly B15QualityDimension[] = [
  "artifacts",
  "handsTeethEyes",
  "background",
] as const;

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function requireId(value: unknown, label: string): string {
  if (typeof value !== "string" || !IDENTIFIER_PATTERN.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid bounded identifier`);
  }
  return value;
}

function requireNonNegInt(value: unknown, min: number, max: number, label: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function requireBoundedReason(value: unknown, minLen: number, label: string): string {
  if (
    typeof value !== "string" ||
    value.trim().length < minLen ||
    value.length > 1000 ||
    /[\x00-\x1f]/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be ${minLen}..1000 printable characters`);
  }
  return value.trim();
}

export function b15TrafficControlId(input: {
  readonly modelVersion: string;
  readonly modelSha256: string;
  readonly provider: string;
  readonly templateId: string;
  readonly channel: string;
  readonly subjectMode: "single" | "multi";
}): string {
  return `b15-tctrl-${b15Sha256(input).slice(0, 40)}`;
}

export function validateRemediationBudgetPolicy(raw: unknown): B15RemediationBudgetPolicy {
  const obj = asPlainObject(raw, "remediationPolicy");
  for (const key of Object.keys(obj)) {
    if (!["maxTotalAttempts", "maxTotalCostMinor", "paths"].includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in remediationPolicy`);
    }
  }
  const maxTotalAttempts = requireNonNegInt(obj.maxTotalAttempts, 1, 40, "remediationPolicy.maxTotalAttempts");
  const maxTotalCostMinor = requireNonNegInt(
    obj.maxTotalCostMinor,
    0,
    10_000_000,
    "remediationPolicy.maxTotalCostMinor",
  );
  const pathsObj = asPlainObject(obj.paths, "remediationPolicy.paths");
  if (
    Object.keys(pathsObj).length !== B15_REMEDIATION_PATHS.length ||
    B15_REMEDIATION_PATHS.some((p) => !Object.hasOwn(pathsObj, p))
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `remediationPolicy.paths must configure all 4 paths: ${B15_REMEDIATION_PATHS.join(", ")}`,
    );
  }

  const paths = {} as Record<B15RemediationPath, B15PathCapRule>;
  for (const pathName of B15_REMEDIATION_PATHS) {
    const pObj = asPlainObject(pathsObj[pathName], `remediationPolicy.paths.${pathName}`);
    const allowedPathKeys =
      pathName === "alternate_provider"
        ? ["maxAttempts", "maxCostMinor", "unitCostMinor", "alternateProviders"]
        : ["maxAttempts", "maxCostMinor", "unitCostMinor"];
    for (const key of Object.keys(pObj)) {
      if (!allowedPathKeys.includes(key)) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `Unexpected field '${key}' in remediationPolicy.paths.${pathName}`,
        );
      }
    }
    const maxAttempts = requireNonNegInt(pObj.maxAttempts, 0, 20, `${pathName}.maxAttempts`);
    const maxCostMinor = requireNonNegInt(pObj.maxCostMinor, 0, 10_000_000, `${pathName}.maxCostMinor`);
    const unitCostMinor = requireNonNegInt(pObj.unitCostMinor, 0, 10_000_000, `${pathName}.unitCostMinor`);
    let alternateProviders: readonly string[] | undefined;
    if (pathName === "alternate_provider") {
      if (!Array.isArray(pObj.alternateProviders) || pObj.alternateProviders.length === 0) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "alternate_provider path requires a non-empty alternateProviders list",
        );
      }
      alternateProviders = Object.freeze(
        pObj.alternateProviders.map((prov, idx) => requireId(prov, `alternateProviders[${idx}]`)),
      );
    }
    paths[pathName] = Object.freeze({
      maxAttempts,
      maxCostMinor,
      unitCostMinor,
      ...(alternateProviders === undefined ? {} : { alternateProviders }),
    });
  }

  return Object.freeze({
    maxTotalAttempts,
    maxTotalCostMinor,
    paths: Object.freeze(paths),
  });
}

function canAffordPath(
  pathName: B15RemediationPath,
  policy: B15RemediationBudgetPolicy,
  pathLedger: Readonly<Record<B15RemediationPath, B15PathLedgerState>>,
  totalAttemptsUsed: number,
  totalCostMinorSpent: number,
  costOverride?: number,
): boolean {
  const rule = policy.paths[pathName];
  const state = pathLedger[pathName];
  const cost = costOverride ?? rule.unitCostMinor;
  if (state.attemptsUsed + 1 > rule.maxAttempts) return false;
  if (state.costMinorSpent + cost > rule.maxCostMinor) return false;
  if (totalAttemptsUsed + 1 > policy.maxTotalAttempts) return false;
  if (totalCostMinorSpent + cost > policy.maxTotalCostMinor) return false;
  return true;
}

export function candidatePathOrder(evaluation: B15QualityEvaluationResult): readonly B15RemediationPath[] {
  if (evaluation.decision === "pass") return [];
  if (evaluation.eligibleForHumanAestheticOverride) {
    return ["human_review", "local_repair", "auto_retry", "alternate_provider"];
  }
  const localOnly =
    evaluation.uncertainAgeParticipantIds.length === 0 &&
    evaluation.failedDimensions.length > 0 &&
    evaluation.failedDimensions.every((dim) => LOCAL_REPAIRABLE_ONLY.includes(dim));
  if (localOnly) {
    return ["local_repair", "auto_retry", "alternate_provider", "human_review"];
  }
  return ["auto_retry", "alternate_provider", "local_repair", "human_review"];
}

export function selectNextRemediationPath(
  evaluation: B15QualityEvaluationResult,
  policy: B15RemediationBudgetPolicy,
  pathLedger: Readonly<Record<B15RemediationPath, B15PathLedgerState>>,
  totalAttemptsUsed: number,
  totalCostMinorSpent: number,
): B15RemediationPath | null {
  for (const pathName of candidatePathOrder(evaluation)) {
    if (pathName === "human_review" && !evaluation.eligibleForHumanAestheticOverride) {
      // Non-overridable critical failures cannot be approved by human review; only include human_review
      // as final manual disposition triage when all automated paths are exhausted and budget allows.
      const automatedLeft = (["auto_retry", "alternate_provider", "local_repair"] as const).some(
        (autoPath) =>
          candidatePathOrder(evaluation).includes(autoPath) &&
          canAffordPath(autoPath, policy, pathLedger, totalAttemptsUsed, totalCostMinorSpent),
      );
      if (automatedLeft) continue;
    }
    if (canAffordPath(pathName, policy, pathLedger, totalAttemptsUsed, totalCostMinorSpent)) {
      return pathName;
    }
  }
  return null;
}

function systemGateActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "b15-quality-remediation-controller",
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
      "media.quality.review",
      "media.quality.control",
    ],
    purpose: "quality_assurance",
    requestId,
    stepUp: true,
  };
}

function assertHumanReviewer(actor: ActorContext, requiredRolePurpose: "review" | "control"): void {
  if (
    actor.roles.includes("consumer") ||
    actor.roles.includes("service_account") ||
    !actor.roles.some((r) => r === "moderator" || r === "platform_admin")
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `HUMAN_STEP_UP_REQUIRED: quality ${requiredRolePurpose} requires a human moderator or platform_admin`,
    );
  }
  if (actor.stepUp !== true) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `HUMAN_STEP_UP_REQUIRED: step-up authentication is mandatory for quality ${requiredRolePurpose}`,
    );
  }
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

export function buildMinimizedReviewProjection(
  envelope: RecordEnvelope,
): Readonly<Record<string, unknown>> {
  const c = envelope.data as unknown as B15RemediationCaseRecord;
  return Object.freeze({
    caseId: c.caseId,
    version: envelope.version,
    state: c.state,
    targetAge: c.sampleMeta.targetAge,
    stratum: c.evaluation.stratum,
    modelVersion: c.evaluation.modelVersion,
    scores: c.evaluation.scores,
    thresholds: c.evaluation.thresholds,
    failedDimensions: c.evaluation.failedDimensions,
    overBeautificationIdentityDrift: c.evaluation.overBeautificationIdentityDrift,
    eligibleForHumanAestheticOverride: c.evaluation.eligibleForHumanAestheticOverride,
    recommendedPath: c.recommendedPath,
    totalAttemptsUsed: c.totalAttemptsUsed,
    totalCostMinorSpent: c.totalCostMinorSpent,
    previewInspectedBy: c.previewInspectedBy,
    proposal: c.proposal,
    approval: c.approval,
    retractionCount: c.retractionCount,
    downloadAllowed: false,
  });
}

export class QualityRemediationAndGateService {
  private readonly clock: () => Date;

  constructor(
    private readonly runtime: LifeTimeMachineRuntimePort,
    clock?: () => Date,
  ) {
    this.clock = clock ?? (() => new Date());
  }

  private async runIdempotentAction<T>(
    sys: ActorContext,
    scopeKey: string,
    idempotencyKey: string,
    requestPayload: unknown,
    execute: () => Promise<T>,
  ): Promise<T> {
    if (typeof idempotencyKey !== "string" || idempotencyKey.trim().length < 4 || idempotencyKey.length > 200) {
      throw new DomainError("VALIDATION_FAILED", "idempotencyKey (4..200 chars) is required");
    }
    const actionId = `b15act_${b15Sha256(`${sys.tenantId}\u0000${scopeKey}\u0000${idempotencyKey}`).slice(0, 44)}`;
    const fingerprint = b15Sha256(requestPayload);
    const claimNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    let ownsClaim = false;

    const existing = await tryGetRecord(this.runtime, sys, B15_ACTIONS_COLLECTION, actionId);
    if (existing !== undefined) {
      if (existing.data.fingerprint !== fingerprint) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different quality operation payload",
        );
      }
      if (existing.data.status === "completed") {
        return existing.data.result as unknown as T;
      }
      if (existing.data.status === "failed_rolled_back") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B15_ACTIONS_COLLECTION,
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
          collection: B15_ACTIONS_COLLECTION,
          id: actionId,
          processingPurpose: "quality_assurance",
          ownerActorId: null,
          participantIds: [],
          data: { fingerprint, status: "in_flight", claimNonce },
          idempotencyKey: `claim:${actionId}`,
        });
        ownsClaim = true;
      } catch (error) {
        if (
          !(error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code))
        ) {
          throw error;
        }
      }
    }

    if (!ownsClaim) {
      for (let poll = 0; poll < 40; poll += 1) {
        const current = await tryGetRecord(this.runtime, sys, B15_ACTIONS_COLLECTION, actionId);
        if (current !== undefined) {
          if (current.data.fingerprint !== fingerprint) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              "Idempotency-Key was reused with a different quality operation payload",
            );
          }
          if (current.data.status === "completed") {
            return current.data.result as unknown as T;
          }
          if (current.data.status === "failed_rolled_back") {
            throw new DomainError("VERSION_CONFLICT", "Concurrent quality operation rolled back; retry the request");
          }
        }
        await delay(15);
      }
      const finalEnv = await tryGetRecord(this.runtime, sys, B15_ACTIONS_COLLECTION, actionId);
      if (finalEnv?.data.status === "completed") {
        return finalEnv.data.result as unknown as T;
      }
      throw new DomainError("VERSION_CONFLICT", "Quality operation is currently in flight; retry shortly");
    }

    try {
      const result = await execute();
      const claimEnv = await tryGetRecord(this.runtime, sys, B15_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined) {
        await this.runtime.updateRecord(sys, {
          collection: B15_ACTIONS_COLLECTION,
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
      const claimEnv = await tryGetRecord(this.runtime, sys, B15_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined && claimEnv.data.status === "in_flight") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B15_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: claimEnv.version,
            data: { fingerprint, status: "failed_rolled_back", claimNonce },
            idempotencyKey: `rb:${actionId}:${claimNonce}`,
          });
        } catch {
          // Best-effort status rollback
        }
      }
      throw error;
    }
  }

  async assertTrafficAllowed(
    actor: ActorContext,
    query: {
      readonly provider?: string;
      readonly templateId: string;
      readonly modelVersion?: string;
      readonly subjectMode?: "single" | "multi";
    },
  ): Promise<void> {
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-traffic-check");
    const rows = await listQualityRecords(this.runtime, sys, B15_TRAFFIC_CONTROLS_COLLECTION);
    for (const row of rows) {
      const ctrl = row.data as unknown as B15TrafficControlRecord;
      if (ctrl.templateId !== query.templateId) continue;
      if (query.provider !== undefined && ctrl.provider !== query.provider) continue;
      if (query.modelVersion !== undefined && ctrl.modelVersion !== query.modelVersion) continue;
      if (query.subjectMode !== undefined && ctrl.subjectMode !== query.subjectMode) continue;
      if (ctrl.state === "stopped") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `QUALITY_REGRESSION_TRAFFIC_STOPPED: traffic for template '${ctrl.templateId}' / model '${ctrl.modelVersion}' is stopped (${ctrl.stopReason ?? "regression"})`,
        );
      }
      if (ctrl.state !== "active") {
        throw new DomainError("DEPENDENCY_UNAVAILABLE", "unknown quality traffic state");
      }
    }
    const ageSys: ActorContext = { ...sys, purpose: "age_transformation" };
    const coreRows = await listQualityRecords(this.runtime, ageSys, QUALITY_CONTROLS);
    for (const row of coreRows) {
      const ctx = row.data.context as JsonObject | undefined;
      if (!ctx || ctx.templateId !== query.templateId) continue;
      if (query.provider !== undefined && typeof ctx.provider === "string" && ctx.provider !== query.provider) continue;
      if (
        query.modelVersion !== undefined &&
        typeof row.data.modelVersion === "string" &&
        row.data.modelVersion !== query.modelVersion
      ) {
        continue;
      }
      if (query.subjectMode !== undefined && typeof ctx.subjectMode === "string") {
        const mappedMode = ctx.subjectMode === "single" ? "single" : "multi";
        if (mappedMode !== query.subjectMode) continue;
      }
      if (row.data.state === "stopped") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `QUALITY_REGRESSION_TRAFFIC_STOPPED: core quality control stopped traffic for template '${query.templateId}'`,
        );
      }
      if (row.data.state !== "active") {
        throw new DomainError("DEPENDENCY_UNAVAILABLE", "unknown quality traffic state");
      }
    }
  }

  private async observeTrafficWindow(
    sys: ActorContext,
    caseId: string,
    sample: B15QualitySampleInput,
    profile: B15StratifiedCalibrationProfile,
    evaluation: B15QualityEvaluationResult,
  ): Promise<B15TrafficControlRecord> {
    const controlId = b15TrafficControlId({
      modelVersion: profile.modelVersion,
      modelSha256: profile.modelSha256,
      provider: profile.stratum.provider,
      templateId: profile.stratum.templateId,
      channel: profile.stratum.channel,
      subjectMode: profile.stratum.subjectMode,
    });

    const nowIso = this.clock().toISOString();
    let env = await tryGetRecord(this.runtime, sys, B15_TRAFFIC_CONTROLS_COLLECTION, controlId);
    if (env === undefined) {
      const initial: B15TrafficControlRecord = {
        id: controlId,
        tenantId: sys.tenantId,
        state: "active",
        epoch: 0,
        modelVersion: profile.modelVersion,
        modelSha256: profile.modelSha256,
        provider: profile.stratum.provider,
        templateId: profile.stratum.templateId,
        channel: profile.stratum.channel,
        subjectMode: profile.stratum.subjectMode,
        sampleCount: 0,
        failureCount: 0,
        failureRate: 0,
        stopReason: null,
        windowDigest: b15Sha256([]),
        observations: [],
        resumeProposal: null,
        lastResume: null,
      };
      env = (
        await this.runtime.createRecord(sys, {
          collection: B15_TRAFFIC_CONTROLS_COLLECTION,
          id: controlId,
          processingPurpose: "quality_assurance",
          ownerActorId: null,
          participantIds: [],
          data: JSON.parse(canonicalJson(initial)) as JsonObject,
          idempotencyKey: `b15-ctrl-init:${controlId}`,
        })
      ).value;
    }

    for (let attempt = 0; attempt < 4; attempt += 1) {
      const current = env.data as unknown as B15TrafficControlRecord;
      const observationKey = b15Sha256([
        current.epoch,
        sample.projectScopeId,
        sample.outputAssetId,
        sample.outputSha256,
      ]);
      if (current.observations.some((o) => o.observationKey === observationKey)) {
        return current;
      }

      const obs: B15TrafficObservation = {
        observationKey,
        caseId,
        failed: evaluation.decision !== "pass",
        scores: evaluation.scores,
        at: nowIso,
      };
      const windowObs = [...current.observations, obs].slice(-profile.regression.windowSize);
      const sampleCount = windowObs.length;
      const failureCount = windowObs.filter((o) => o.failed).length;
      const failureRate = sampleCount === 0 ? 0 : failureCount / sampleCount;

      let tripReason: string | null = current.state === "stopped" ? current.stopReason ?? "latched" : null;
      if (tripReason === null && sampleCount >= profile.regression.minimumSamples) {
        if (failureRate >= profile.regression.maximumFailureRate) {
          tripReason = `failure_rate_exceeded:${failureRate.toFixed(3)}>=${profile.regression.maximumFailureRate}`;
        } else if (profile.baselineMeans !== undefined) {
          for (const dim of B15_QUALITY_DIMENSIONS) {
            const baseline = profile.baselineMeans[dim];
            if (typeof baseline === "number") {
              const mean = windowObs.reduce((sum, o) => sum + o.scores[dim], 0) / sampleCount;
              if (baseline - mean >= profile.regression.maxDimensionMeanDrop) {
                tripReason = `dimension_mean_regression:${dim}:drop=${(baseline - mean).toFixed(3)}`;
                break;
              }
            }
          }
        }
      }

      const nextState: "active" | "stopped" =
        current.state === "stopped" || tripReason !== null ? "stopped" : "active";
      const windowDigest = b15Sha256(windowObs.map((o) => [o.observationKey, o.failed]));
      const updated: B15TrafficControlRecord = {
        ...current,
        state: nextState,
        sampleCount,
        failureCount,
        failureRate,
        stopReason: nextState === "stopped" ? tripReason : null,
        windowDigest,
        observations: windowObs,
        // Changing window invalidates any stale resume proposal
        resumeProposal: null,
      };

      try {
        const saved = await this.runtime.updateRecord(sys, {
          collection: B15_TRAFFIC_CONTROLS_COLLECTION,
          id: controlId,
          expectedVersion: env.version,
          data: JSON.parse(canonicalJson(updated)) as JsonObject,
          idempotencyKey: `b15-ctrl-obs:${controlId}:v${env.version}:${observationKey.slice(0, 16)}`,
        });
        if (current.state === "active" && nextState === "stopped") {
          await this.runtime.appendAudit(sys, {
            action: "b15.traffic_control.auto_stopped",
            resourceType: B15_TRAFFIC_CONTROLS_COLLECTION,
            resourceId: controlId,
            details: {
              modelVersion: updated.modelVersion,
              templateId: updated.templateId,
              stopReason: updated.stopReason,
              failureRate: updated.failureRate,
            },
          });
        }
        return saved.value.data as unknown as B15TrafficControlRecord;
      } catch (error) {
        if (error instanceof DomainError && error.code === "VERSION_CONFLICT" && attempt < 3) {
          const reloaded = await tryGetRecord(this.runtime, sys, B15_TRAFFIC_CONTROLS_COLLECTION, controlId);
          if (reloaded !== undefined) {
            env = reloaded;
            continue;
          }
        }
        throw error;
      }
    }
    throw new DomainError("VERSION_CONFLICT", "Concurrent traffic window contention; retry evaluation");
  }

  async evaluateAndRoute(
    actor: ActorContext,
    input: {
      readonly caseId: string;
      readonly ownerActorId?: string;
      readonly sample: unknown;
      readonly budgetPolicy: unknown;
      readonly profiles: readonly B15StratifiedCalibrationProfile[];
    },
    idempotencyKey: string,
  ): Promise<{
    readonly remediationCase: B15RemediationCaseRecord;
    readonly trafficControl: B15TrafficControlRecord;
  }> {
    const caseId = requireId(input.caseId, "caseId");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-eval-route");

    return this.runIdempotentAction(
      sys,
      `eval-route:${actor.actorId}`,
      idempotencyKey,
      {
        caseId,
        ownerActorId: input.ownerActorId ?? actor.actorId,
        sample: input.sample,
        budgetPolicy: input.budgetPolicy,
      },
      async () => {
        const existingCase = await tryGetRecord(this.runtime, sys, B15_REMEDIATIONS_COLLECTION, caseId);
        if (existingCase !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Quality evaluation case '${caseId}' already exists`,
          );
        }

        const sample = validateQualitySampleInput({
          ...asPlainObject(input.sample, "sample"),
          tenantId: actor.tenantId,
        });
        const profile = resolveStratifiedCalibration(input.profiles, sample);
        await this.assertTrafficAllowed(actor, {
          provider: sample.provider,
          templateId: sample.templateId,
          modelVersion: sample.modelVersion,
          subjectMode: profile.stratum.subjectMode,
        });

        const budgetPolicy = validateRemediationBudgetPolicy(input.budgetPolicy);
        const evaluation = evaluateStratifiedQualitySample(sample, input.profiles, {
          tenantId: actor.tenantId,
          projectScopeId: sample.projectScopeId,
          sourceAssetId: sample.sourceAssetId,
          authorizedParticipantIds: sample.participants.map((p) => p.participantId),
        });

        const deterministicControlId = b15TrafficControlId({
          modelVersion: profile.modelVersion,
          modelSha256: profile.modelSha256,
          provider: profile.stratum.provider,
          templateId: profile.stratum.templateId,
          channel: profile.stratum.channel,
          subjectMode: profile.stratum.subjectMode,
        });

        const pathLedger = {} as Record<B15RemediationPath, B15PathLedgerState>;
        for (const p of B15_REMEDIATION_PATHS) {
          pathLedger[p] = {
            attemptsUsed: 0,
            costMinorSpent: 0,
            maxAttempts: budgetPolicy.paths[p].maxAttempts,
            maxCostMinor: budgetPolicy.paths[p].maxCostMinor,
          };
        }

        const recommendedPath = selectNextRemediationPath(evaluation, budgetPolicy, pathLedger, 0, 0);
        let state: B15RemediationCaseState;
        if (evaluation.decision === "pass") {
          state = "passed_ready";
        } else if (recommendedPath === null) {
          state = "exhausted_rejected";
        } else if (recommendedPath === "human_review") {
          state = "awaiting_human_review";
        } else {
          state = "remediating";
        }

        const remediationCase: B15RemediationCaseRecord = Object.freeze({
          caseId,
          tenantId: actor.tenantId,
          ownerActorId: input.ownerActorId ?? actor.actorId,
          state,
          sampleMeta: Object.freeze({
            projectScopeId: sample.projectScopeId,
            sourceAssetId: sample.sourceAssetId,
            outputAssetId: sample.outputAssetId,
            outputSha256: sample.outputSha256,
            targetAge: sample.targetAge,
            provider: sample.provider,
            templateId: sample.templateId,
            channel: sample.channel,
            participantIds: Object.freeze(sample.participants.map((p) => p.participantId)),
          }),
          evaluation,
          budgetPolicy,
          totalAttemptsUsed: 0,
          totalCostMinorSpent: 0,
          pathLedger: Object.freeze(pathLedger),
          recommendedPath,
          attempts: Object.freeze([]),
          previewInspectedBy: Object.freeze([]),
          proposal: null,
          approval: null,
          retractionCount: 0,
          trafficControlId: deterministicControlId,
          updatedAt: this.clock().toISOString(),
        });

        // Commit caseId first so any duplicate/racing caseId fails with VERSION_CONFLICT before mutating traffic controls
        await this.runtime.createRecord(sys, {
          collection: B15_REMEDIATIONS_COLLECTION,
          id: caseId,
          processingPurpose: "quality_assurance",
          ownerActorId: remediationCase.ownerActorId,
          participantIds: [],
          data: JSON.parse(canonicalJson(remediationCase)) as JsonObject,
          idempotencyKey: `b15-case-create:${caseId}`,
        });

        const trafficControl = await this.observeTrafficWindow(sys, caseId, sample, profile, evaluation);
        return Object.freeze({ remediationCase, trafficControl });
      },
    );
  }

  async dispatchRemediationAttempt(
    actor: ActorContext,
    input: {
      readonly caseId: string;
      readonly path?: B15RemediationPath;
      readonly costMinor?: number;
      readonly alternateProvider?: string;
      readonly note?: string;
    },
    idempotencyKey: string,
  ): Promise<B15RemediationCaseRecord> {
    const caseId = requireId(input.caseId, "caseId");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-remediate");

    return this.runIdempotentAction(sys, `remediate:${actor.actorId}`, idempotencyKey, input, async () => {
      const env = await tryGetRecord(this.runtime, sys, B15_REMEDIATIONS_COLLECTION, caseId);
      if (env === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", `Remediation case '${caseId}' does not exist`);
      }
      const current = env.data as unknown as B15RemediationCaseRecord;
      if (current.state === "exhausted_rejected") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `REMEDIATION_CAP_EXCEEDED: remediation case '${caseId}' has exhausted all count and cost limits`,
        );
      }
      if (["passed_ready", "human_approved", "human_rejected"].includes(current.state)) {
        throw new DomainError(
          "VERSION_CONFLICT",
          `Remediation case '${caseId}' is already terminal in state '${current.state}'`,
        );
      }

      const chosenPath = input.path ?? current.recommendedPath;
      if (chosenPath === null || chosenPath === undefined || !B15_REMEDIATION_PATHS.includes(chosenPath)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          "REMEDIATION_BUDGET_EXHAUSTED: no eligible remediation path remains within count and cost limits",
        );
      }

      const rule = current.budgetPolicy.paths[chosenPath];
      const costMinor =
        input.costMinor === undefined
          ? rule.unitCostMinor
          : requireNonNegInt(input.costMinor, 0, 10_000_000, "costMinor");

      let providerUsed = current.sampleMeta.provider;
      if (chosenPath === "alternate_provider") {
        const candidates = rule.alternateProviders ?? [];
        const chosenProvider = input.alternateProvider ?? candidates[0];
        if (!chosenProvider || !candidates.includes(chosenProvider) || chosenProvider === current.sampleMeta.provider) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "ALTERNATE_PROVIDER_INVALID: alternate_provider must select an approved alternate distinct from primary provider",
          );
        }
        providerUsed = chosenProvider;
      }

      if (chosenPath !== "human_review") {
        await this.assertTrafficAllowed(actor, {
          provider: providerUsed,
          templateId: current.sampleMeta.templateId,
          ...(chosenPath === "alternate_provider" ? {} : { modelVersion: current.evaluation.modelVersion }),
          subjectMode: current.evaluation.stratum.subjectMode,
        });
      }

      const ledgerEntry = current.pathLedger[chosenPath];
      if (
        ledgerEntry.attemptsUsed + 1 > rule.maxAttempts ||
        ledgerEntry.costMinorSpent + costMinor > rule.maxCostMinor ||
        current.totalAttemptsUsed + 1 > current.budgetPolicy.maxTotalAttempts ||
        current.totalCostMinorSpent + costMinor > current.budgetPolicy.maxTotalCostMinor
      ) {
        const nextFallback = selectNextRemediationPath(
          current.evaluation,
          current.budgetPolicy,
          current.pathLedger,
          current.totalAttemptsUsed,
          current.totalCostMinorSpent,
        );
        if (nextFallback === null) {
          const exhausted: B15RemediationCaseRecord = {
            ...current,
            state: "exhausted_rejected",
            recommendedPath: null,
            updatedAt: this.clock().toISOString(),
          };
          await this.runtime.updateRecord(sys, {
            collection: B15_REMEDIATIONS_COLLECTION,
            id: caseId,
            expectedVersion: env.version,
            data: JSON.parse(canonicalJson(exhausted)) as JsonObject,
            idempotencyKey: `b15-exhaust:${caseId}:v${env.version}`,
          });
        }
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `REMEDIATION_CAP_EXCEEDED: path '${chosenPath}' exceeded attempt or cost cap (nextRecommended=${nextFallback ?? "none"})`,
        );
      }

      const nextPathLedger: Record<B15RemediationPath, B15PathLedgerState> = {
        ...current.pathLedger,
        [chosenPath]: {
          ...ledgerEntry,
          attemptsUsed: ledgerEntry.attemptsUsed + 1,
          costMinorSpent: ledgerEntry.costMinorSpent + costMinor,
        },
      };
      const totalAttemptsUsed = current.totalAttemptsUsed + 1;
      const totalCostMinorSpent = current.totalCostMinorSpent + costMinor;
      const nextRecommended = selectNextRemediationPath(
        current.evaluation,
        current.budgetPolicy,
        nextPathLedger,
        totalAttemptsUsed,
        totalCostMinorSpent,
      );

      const attemptRecord: B15RemediationAttemptEntry = {
        seq: current.attempts.length + 1,
        path: chosenPath,
        costMinor,
        providerUsed,
        actorId: actor.actorId,
        at: this.clock().toISOString(),
        note: typeof input.note === "string" ? input.note.slice(0, 240) : chosenPath,
      };

      const nextState: B15RemediationCaseState =
        chosenPath === "human_review"
          ? "awaiting_human_review"
          : nextRecommended === null
            ? "exhausted_rejected"
            : nextRecommended === "human_review" && !canAffordPath(chosenPath, current.budgetPolicy, nextPathLedger, totalAttemptsUsed, totalCostMinorSpent)
              ? "awaiting_human_review"
              : "remediating";

      const updated: B15RemediationCaseRecord = Object.freeze({
        ...current,
        state: nextState,
        totalAttemptsUsed,
        totalCostMinorSpent,
        pathLedger: Object.freeze(nextPathLedger),
        recommendedPath: nextRecommended,
        attempts: Object.freeze([...current.attempts, attemptRecord]),
        updatedAt: this.clock().toISOString(),
      });

      await this.runtime.updateRecord(sys, {
        collection: B15_REMEDIATIONS_COLLECTION,
        id: caseId,
        expectedVersion: env.version,
        data: JSON.parse(canonicalJson(updated)) as JsonObject,
        idempotencyKey: `b15-dispatch:${caseId}:v${env.version}:${attemptRecord.seq}`,
      });
      await this.runtime.appendAudit(sys, {
        action: `b15.remediation.${chosenPath}`,
        resourceType: B15_REMEDIATIONS_COLLECTION,
        resourceId: caseId,
        details: {
          actorId: actor.actorId,
          costMinor,
          providerUsed,
          totalAttemptsUsed,
          totalCostMinorSpent,
        },
      });
      return updated;
    });
  }

  async listMinimizedReviews(
    actor: ActorContext,
    isEligible?: (record: B15RemediationCaseRecord) => Promise<boolean> | boolean,
  ): Promise<readonly Readonly<Record<string, unknown>>[]> {
    assertHumanReviewer(actor, "review");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-review-list");
    const rows = await listQualityRecords(this.runtime, sys, B15_REMEDIATIONS_COLLECTION);
    const out: Readonly<Record<string, unknown>>[] = [];
    for (const row of rows) {
      const c = row.data as unknown as B15RemediationCaseRecord;
      if (!["awaiting_human_review", "human_proposed", "human_approved", "human_rejected"].includes(c.state)) {
        continue;
      }
      const deleted = await tryGetRecord(
        this.runtime,
        sys,
        "media.deletion-receipts",
        c.sampleMeta.sourceAssetId,
      );
      if (deleted !== undefined) continue;
      if (isEligible !== undefined && !(await isEligible(c))) continue;
      out.push(buildMinimizedReviewProjection(row));
    }
    return out;
  }

  async recordReviewPreview(
    actor: ActorContext,
    caseId: string,
  ): Promise<{
    readonly headers: Readonly<Record<string, string>>;
    readonly preview: Readonly<{
      caseId: string;
      targetAge: number;
      outputSha256: string;
      inspectedByActorId: string;
      downloadProhibited: true;
    }>;
  }> {
    assertHumanReviewer(actor, "review");
    const id = requireId(caseId, "caseId");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-preview");
    const env = await tryGetRecord(this.runtime, sys, B15_REMEDIATIONS_COLLECTION, id);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Review case '${id}' does not exist`);
    }
    const current = env.data as unknown as B15RemediationCaseRecord;
    if (!current.previewInspectedBy.includes(actor.actorId)) {
      const updated: B15RemediationCaseRecord = {
        ...current,
        previewInspectedBy: [...current.previewInspectedBy, actor.actorId],
        updatedAt: this.clock().toISOString(),
      };
      await this.runtime.updateRecord(sys, {
        collection: B15_REMEDIATIONS_COLLECTION,
        id,
        expectedVersion: env.version,
        data: JSON.parse(canonicalJson(updated)) as JsonObject,
        idempotencyKey: `b15-preview:${id}:v${env.version}:${actor.actorId}`,
      });
    }
    return Object.freeze({
      headers: ANTI_DOWNLOAD_PREVIEW_HEADERS,
      preview: Object.freeze({
        caseId: id,
        targetAge: current.sampleMeta.targetAge,
        outputSha256: current.sampleMeta.outputSha256,
        inspectedByActorId: actor.actorId,
        downloadProhibited: true,
      }),
    });
  }

  async decideHumanReview(
    actor: ActorContext,
    caseId: string,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<Readonly<Record<string, unknown>>> {
    assertHumanReviewer(actor, "review");
    const id = requireId(caseId, "caseId");
    const body = asPlainObject(rawInput, "reviewDecision");
    const action = body.action;
    if (action !== "propose" && action !== "retract" && action !== "confirm") {
      throw new DomainError("VALIDATION_FAILED", "action must be 'propose', 'retract', or 'confirm'");
    }
    const expectedVersion = requireNonNegInt(body.expectedVersion, 1, 1_000_000, "expectedVersion");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-review-decide");

    return this.runIdempotentAction(
      sys,
      `review-decide:${actor.actorId}`,
      idempotencyKey,
      { caseId: id, ...body },
      async () => {
        const env = await tryGetRecord(this.runtime, sys, B15_REMEDIATIONS_COLLECTION, id);
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Review case '${id}' does not exist`);
        }
        if (env.version !== expectedVersion) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Review case '${id}' version mismatch (expected ${expectedVersion}, actual ${env.version})`,
          );
        }
        const current = env.data as unknown as B15RemediationCaseRecord;
        const nowIso = this.clock().toISOString();

        if (action === "retract") {
          if (current.state !== "human_proposed" || current.proposal === null) {
            throw new DomainError("VERSION_CONFLICT", "No pending human review proposal exists to retract");
          }
          if (current.proposal.proposerActorId !== actor.actorId && !actor.roles.includes("platform_admin")) {
            throw new DomainError("AUTH_FORBIDDEN", "Only the proposing reviewer or platform_admin may retract a proposal");
          }
          const reason = requireBoundedReason(body.reason, 4, "reason");
          const retracted: B15RemediationCaseRecord = {
            ...current,
            state: "awaiting_human_review",
            proposal: null,
            retractionCount: current.retractionCount + 1,
            updatedAt: nowIso,
          };
          const saved = await this.runtime.updateRecord(sys, {
            collection: B15_REMEDIATIONS_COLLECTION,
            id,
            expectedVersion: env.version,
            data: JSON.parse(canonicalJson(retracted)) as JsonObject,
            idempotencyKey: `b15-rev-retract:${id}:v${env.version}`,
          });
          await this.runtime.appendAudit(sys, {
            action: "b15.human_review.retracted",
            resourceType: B15_REMEDIATIONS_COLLECTION,
            resourceId: id,
            details: { actorId: actor.actorId, reason },
          });
          return buildMinimizedReviewProjection(saved.value);
        }

        const decision = body.decision;
        if (decision !== "approve" && decision !== "reject") {
          throw new DomainError("VALIDATION_FAILED", "decision must be 'approve' or 'reject'");
        }
        const ticket = requireBoundedReason(body.ticket, 4, "ticket");
        const reasonMinLen = decision === "approve" ? 12 : 4;
        const overrideReason = requireBoundedReason(body.reason, reasonMinLen, "reason");

        if (decision === "approve") {
          const hasCriticalFailure = current.evaluation.failedDimensions.some((dim) =>
            B15_CRITICAL_NON_OVERRIDABLE_DIMENSIONS.includes(dim),
          );
          if (
            !current.evaluation.eligibleForHumanAestheticOverride ||
            hasCriticalFailure ||
            current.evaluation.overBeautificationIdentityDrift ||
            current.evaluation.uncertainAgeParticipantIds.length > 0
          ) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "CRITICAL_DIMENSION_OVERRIDE_FORBIDDEN: human review cannot approve identity drift, age mismatch, uncertain age, or artifact defects",
            );
          }
          if (!current.previewInspectedBy.includes(actor.actorId)) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "REVIEW_PREVIEW_REQUIRED: reviewer must inspect the inline candidate preview before approving (anti-mis-click guard)",
            );
          }
          if (body.confirmNoIdentityDrift !== true) {
            throw new DomainError(
              "VALIDATION_FAILED",
              "MISCLICK_CONFIRMATION_REQUIRED: approving aesthetic override requires explicit confirmNoIdentityDrift=true",
            );
          }
        }

        const humanAlreadyDispatched = current.attempts.some((a) => a.path === "human_review");

        if (action === "propose") {
          if (current.state === "exhausted_rejected") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "REMEDIATION_CAP_EXCEEDED: human_review cannot run on a budget-exhausted case",
            );
          }
          if (current.state !== "awaiting_human_review" && current.state !== "remediating") {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Cannot propose human decision while case is in state '${current.state}'`,
            );
          }
          if (
            !humanAlreadyDispatched &&
            !canAffordPath(
              "human_review",
              current.budgetPolicy,
              current.pathLedger,
              current.totalAttemptsUsed,
              current.totalCostMinorSpent,
            )
          ) {
            const nextFallback = selectNextRemediationPath(
              current.evaluation,
              current.budgetPolicy,
              current.pathLedger,
              current.totalAttemptsUsed,
              current.totalCostMinorSpent,
            );
            if (nextFallback === null) {
              const exhausted: B15RemediationCaseRecord = {
                ...current,
                state: "exhausted_rejected",
                recommendedPath: null,
                updatedAt: nowIso,
              };
              await this.runtime.updateRecord(sys, {
                collection: B15_REMEDIATIONS_COLLECTION,
                id,
                expectedVersion: env.version,
                data: JSON.parse(canonicalJson(exhausted)) as JsonObject,
                idempotencyKey: `b15-rev-exhaust:${id}:v${env.version}`,
              });
            }
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "REMEDIATION_CAP_EXCEEDED: human_review path exceeded attempt or cost cap",
            );
          }
          const proposed: B15RemediationCaseRecord = {
            ...current,
            state: "human_proposed",
            proposal: {
              proposerActorId: actor.actorId,
              decision,
              overrideReason,
              ticket,
              proposedAt: nowIso,
            },
            updatedAt: nowIso,
          };
          const saved = await this.runtime.updateRecord(sys, {
            collection: B15_REMEDIATIONS_COLLECTION,
            id,
            expectedVersion: env.version,
            data: JSON.parse(canonicalJson(proposed)) as JsonObject,
            idempotencyKey: `b15-rev-propose:${id}:v${env.version}`,
          });
          return buildMinimizedReviewProjection(saved.value);
        }

        // action === "confirm"
        if (current.state !== "human_proposed" || current.proposal === null) {
          throw new DomainError("VERSION_CONFLICT", "Review confirmation requires an active proposal");
        }
        if (current.proposal.proposerActorId === actor.actorId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "TWO_PERSON_REVIEW_REQUIRED: a second distinct human reviewer is required to confirm",
          );
        }
        if (current.proposal.decision !== decision || current.proposal.ticket !== ticket) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "Review confirmation decision and ticket must match the pending proposal",
          );
        }

        let nextPathLedger = current.pathLedger;
        let nextTotalAttempts = current.totalAttemptsUsed;
        let nextTotalCost = current.totalCostMinorSpent;
        let nextAttempts = current.attempts;

        if (!humanAlreadyDispatched) {
          if (
            !canAffordPath(
              "human_review",
              current.budgetPolicy,
              current.pathLedger,
              current.totalAttemptsUsed,
              current.totalCostMinorSpent,
            )
          ) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "REMEDIATION_CAP_EXCEEDED: human_review path exceeded attempt or cost cap before confirmation",
            );
          }
          const humanCost = current.budgetPolicy.paths.human_review.unitCostMinor;
          const prevHuman = current.pathLedger.human_review;
          nextPathLedger = Object.freeze({
            ...current.pathLedger,
            human_review: {
              ...prevHuman,
              attemptsUsed: prevHuman.attemptsUsed + 1,
              costMinorSpent: prevHuman.costMinorSpent + humanCost,
            },
          });
          nextTotalAttempts = current.totalAttemptsUsed + 1;
          nextTotalCost = current.totalCostMinorSpent + humanCost;
          nextAttempts = Object.freeze([
            ...current.attempts,
            {
              seq: current.attempts.length + 1,
              path: "human_review" as const,
              costMinor: humanCost,
              providerUsed: current.sampleMeta.provider,
              actorId: actor.actorId,
              at: nowIso,
              note: `human_review:${decision}:${ticket}`,
            },
          ]);
        }

        const approval: B15HumanReviewApproval = {
          proposerActorId: current.proposal.proposerActorId,
          confirmerActorId: actor.actorId,
          decision,
          overrideReason: current.proposal.overrideReason,
          ticket,
          confirmedAt: nowIso,
        };
        const confirmed: B15RemediationCaseRecord = {
          ...current,
          state: decision === "approve" ? "human_approved" : "human_rejected",
          totalAttemptsUsed: nextTotalAttempts,
          totalCostMinorSpent: nextTotalCost,
          pathLedger: nextPathLedger,
          recommendedPath: null,
          attempts: nextAttempts,
          approval,
          updatedAt: nowIso,
        };
        const saved = await this.runtime.updateRecord(sys, {
          collection: B15_REMEDIATIONS_COLLECTION,
          id,
          expectedVersion: env.version,
          data: JSON.parse(canonicalJson(confirmed)) as JsonObject,
          idempotencyKey: `b15-rev-confirm:${id}:v${env.version}`,
        });
        await this.runtime.appendAudit(sys, {
          action: `b15.human_review.${confirmed.state}`,
          resourceType: B15_REMEDIATIONS_COLLECTION,
          resourceId: id,
          details: {
            proposer: approval.proposerActorId,
            confirmer: approval.confirmerActorId,
            decision,
            ticket,
          },
        });
        return buildMinimizedReviewProjection(saved.value);
      },
    );
  }

  async evaluatePublishGate(
    actor: ActorContext,
    input: { readonly gateId: string; readonly caseId: string },
    idempotencyKey: string,
  ): Promise<B15PublishGateRecord> {
    const gateId = requireId(input.gateId, "gateId");
    const caseId = requireId(input.caseId, "caseId");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-pub-gate");

    return this.runIdempotentAction(sys, `publish-gate:${actor.actorId}`, idempotencyKey, input, async () => {
      const existing = await tryGetRecord(this.runtime, sys, B15_PUBLISH_GATES_COLLECTION, gateId);
      if (existing !== undefined) {
        const stored = existing.data as unknown as B15PublishGateRecord;
        if (stored.caseId !== caseId) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `PUBLISH_GATE_COLLISION: gateId '${gateId}' is already bound to quality case '${stored.caseId}' and cannot publish '${caseId}'`,
          );
        }
        throw new DomainError(
          "VERSION_CONFLICT",
          `Publish gate '${gateId}' already exists for case '${caseId}'`,
        );
      }

      const caseEnv = await tryGetRecord(this.runtime, sys, B15_REMEDIATIONS_COLLECTION, caseId);
      if (caseEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", `Quality case '${caseId}' was not found`);
      }
      const c = caseEnv.data as unknown as B15RemediationCaseRecord;

      await this.assertTrafficAllowed(actor, {
        provider: c.sampleMeta.provider,
        templateId: c.sampleMeta.templateId,
        modelVersion: c.evaluation.modelVersion,
        subjectMode: c.evaluation.stratum.subjectMode,
      });

      let overridden = false;
      let overrideReason: string | null = null;
      let humanApproval: B15HumanReviewApproval | null = null;

      if (c.state === "passed_ready" && c.evaluation.decision === "pass" && c.evaluation.failedDimensions.length === 0) {
        overridden = false;
        overrideReason = null;
      } else if (
        c.state === "human_approved" &&
        c.approval !== null &&
        c.approval.decision === "approve" &&
        c.evaluation.eligibleForHumanAestheticOverride &&
        c.approval.proposerActorId !== c.approval.confirmerActorId &&
        c.approval.overrideReason.trim().length >= 12
      ) {
        overridden = true;
        overrideReason = c.approval.overrideReason;
        humanApproval = c.approval;
      } else {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `PUBLISH_GATE_BLOCKED: case '${caseId}' in state '${c.state}' has not satisfied all quality dimensions or valid aesthetic override`,
        );
      }

      for (const dim of B15_QUALITY_DIMENSIONS) {
        if (typeof c.evaluation.scores[dim] !== "number" || typeof c.evaluation.thresholds[dim] !== "number") {
          throw new DomainError("VALIDATION_FAILED", `Publish gate requires recorded score and threshold for '${dim}'`);
        }
      }

      const record: B15PublishGateRecord = Object.freeze({
        gateId,
        caseId,
        tenantId: actor.tenantId,
        projectScopeId: c.sampleMeta.projectScopeId,
        sourceAssetId: c.sampleMeta.sourceAssetId,
        outputAssetId: c.sampleMeta.outputAssetId,
        outputSha256: c.sampleMeta.outputSha256,
        targetAge: c.sampleMeta.targetAge,
        stratum: c.evaluation.stratum,
        modelVersion: c.evaluation.modelVersion,
        modelSha256: c.evaluation.modelSha256,
        calibrationId: c.evaluation.calibrationId,
        calibrationSha256: c.evaluation.calibrationSha256,
        scores: c.evaluation.scores,
        thresholds: c.evaluation.thresholds,
        failedDimensions: c.evaluation.failedDimensions,
        decision: "published",
        overridden,
        overrideReason,
        humanApproval,
        trafficControlId: c.trafficControlId,
        publishedAt: this.clock().toISOString(),
      });

      await this.runtime.createRecord(sys, {
        collection: B15_PUBLISH_GATES_COLLECTION,
        id: gateId,
        processingPurpose: "quality_assurance",
        ownerActorId: c.ownerActorId,
        participantIds: [],
        data: JSON.parse(canonicalJson(record)) as JsonObject,
        idempotencyKey: `b15-pubgate-create:${gateId}`,
      });
      await this.runtime.appendAudit(sys, {
        action: "b15.publish_gate.recorded",
        resourceType: B15_PUBLISH_GATES_COLLECTION,
        resourceId: gateId,
        details: {
          caseId,
          modelVersion: record.modelVersion,
          templateId: record.stratum.templateId,
          overridden,
          overrideReason,
        },
      });
      return record;
    });
  }

  async getPublishGate(actor: ActorContext, gateId: string): Promise<B15PublishGateRecord> {
    const id = requireId(gateId, "gateId");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-pub-get");
    const env = await tryGetRecord(this.runtime, sys, B15_PUBLISH_GATES_COLLECTION, id);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Publish gate '${id}' was not found`);
    }
    return env.data as unknown as B15PublishGateRecord;
  }

  async listTrafficControls(actor: ActorContext): Promise<readonly Readonly<Record<string, unknown>>[]> {
    assertHumanReviewer(actor, "control");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-ctrl-list");
    const rows = await listQualityRecords(this.runtime, sys, B15_TRAFFIC_CONTROLS_COLLECTION);
    return rows.map((row) => {
      const c = row.data as unknown as B15TrafficControlRecord;
      return Object.freeze({
        id: c.id,
        version: row.version,
        state: c.state,
        epoch: c.epoch,
        modelVersion: c.modelVersion,
        provider: c.provider,
        templateId: c.templateId,
        channel: c.channel,
        subjectMode: c.subjectMode,
        sampleCount: c.sampleCount,
        failureCount: c.failureCount,
        failureRate: c.failureRate,
        stopReason: c.stopReason,
        windowDigest: c.windowDigest,
        resumeProposal: c.resumeProposal,
        lastResume: c.lastResume,
      });
    });
  }

  async resumeTrafficControl(
    actor: ActorContext,
    controlId: string,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<Readonly<Record<string, unknown>>> {
    assertHumanReviewer(actor, "control");
    const id = requireId(controlId, "controlId");
    const body = asPlainObject(rawInput, "resumeTrafficControl");
    const action = body.action;
    if (action !== "propose" && action !== "confirm") {
      throw new DomainError("VALIDATION_FAILED", "action must be 'propose' or 'confirm'");
    }
    const expectedVersion = requireNonNegInt(body.expectedVersion, 1, 1_000_000, "expectedVersion");
    const reason = requireBoundedReason(body.reason, 6, "reason");
    const ticket = requireBoundedReason(body.ticket, 4, "ticket");
    const sys = systemGateActor(actor.tenantId, actor.requestId ?? "b15-ctrl-resume");

    return this.runIdempotentAction(
      sys,
      `ctrl-resume:${actor.actorId}`,
      idempotencyKey,
      { controlId: id, ...body },
      async () => {
        const env = await tryGetRecord(this.runtime, sys, B15_TRAFFIC_CONTROLS_COLLECTION, id);
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Traffic control '${id}' does not exist`);
        }
        if (env.version !== expectedVersion) {
          throw new DomainError("VERSION_CONFLICT", "Traffic control version changed");
        }
        const current = env.data as unknown as B15TrafficControlRecord;
        if (current.state !== "stopped") {
          throw new DomainError("VERSION_CONFLICT", "Traffic control stream is not stopped");
        }

        if (action === "propose") {
          const proposed: B15TrafficControlRecord = {
            ...current,
            resumeProposal: {
              actorId: actor.actorId,
              reason,
              ticket,
              windowDigest: current.windowDigest,
            },
          };
          const saved = await this.runtime.updateRecord(sys, {
            collection: B15_TRAFFIC_CONTROLS_COLLECTION,
            id,
            expectedVersion: env.version,
            data: JSON.parse(canonicalJson(proposed)) as JsonObject,
            idempotencyKey: `b15-ctrl-propose:${id}:v${env.version}`,
          });
          return Object.freeze({
            id,
            version: saved.value.version,
            state: proposed.state,
            epoch: proposed.epoch,
            resumeProposal: proposed.resumeProposal,
          });
        }

        if (current.resumeProposal === null) {
          throw new DomainError("VERSION_CONFLICT", "Traffic resume confirmation requires a pending proposal");
        }
        if (current.resumeProposal.actorId === actor.actorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Traffic resume confirmation requires a second distinct human");
        }
        if (
          current.resumeProposal.ticket !== ticket ||
          current.resumeProposal.windowDigest !== current.windowDigest
        ) {
          throw new DomainError(
            "VERSION_CONFLICT",
            "Traffic resume ticket or stopped window digest changed since proposal",
          );
        }

        const nowIso = this.clock().toISOString();
        const resumed: B15TrafficControlRecord = {
          ...current,
          state: "active",
          epoch: current.epoch + 1,
          sampleCount: 0,
          failureCount: 0,
          failureRate: 0,
          stopReason: null,
          windowDigest: b15Sha256([]),
          observations: [],
          resumeProposal: null,
          lastResume: {
            proposer: current.resumeProposal.actorId,
            confirmer: actor.actorId,
            reason,
            ticket,
            at: nowIso,
          },
        };
        const saved = await this.runtime.updateRecord(sys, {
          collection: B15_TRAFFIC_CONTROLS_COLLECTION,
          id,
          expectedVersion: env.version,
          data: JSON.parse(canonicalJson(resumed)) as JsonObject,
          idempotencyKey: `b15-ctrl-confirm:${id}:v${env.version}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "b15.traffic_control.resumed",
          resourceType: B15_TRAFFIC_CONTROLS_COLLECTION,
          resourceId: id,
          details: {
            proposer: resumed.lastResume!.proposer,
            confirmer: actor.actorId,
            epoch: resumed.epoch,
            ticket,
          },
        });
        return Object.freeze({
          id,
          version: saved.value.version,
          state: resumed.state,
          epoch: resumed.epoch,
          lastResume: resumed.lastResume,
        });
      },
    );
  }
}
