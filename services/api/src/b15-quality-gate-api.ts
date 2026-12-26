import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import {
  B15_EVAL_SAMPLES_COLLECTION,
  B15_GOLDEN_CONSENTS_COLLECTION,
  GoldenAndSyntheticSuiteService,
  type B15EvalSampleRecord,
  type B15GoldenSetConsentRecord,
} from "./b15-quality-evaluation-suite.js";
import {
  B15_REMEDIATIONS_COLLECTION,
  QualityRemediationAndGateService,
  type B15RemediationCaseRecord,
  type B15RemediationPath,
} from "./b15-quality-remediation-gate.js";

export interface B15QualityGateHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B15QualityGateHttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
const SAMPLE_OPTOUT_ROUTE = new RegExp(`^/v1/quality/b15/datasets/samples/(${ID})/opt-out$`, "u");
const REMEDIATION_DISPATCH_ROUTE = new RegExp(`^/v1/quality/b15/remediations/(${ID})/dispatch$`, "u");
const REVIEW_ACTION_ROUTE = new RegExp(`^/v1/quality/b15/reviews/(${ID})/(preview|decisions)$`, "u");
const PUBLISH_GATE_GET_ROUTE = new RegExp(`^/v1/quality/b15/publish-gates/(${ID})$`, "u");
const TRAFFIC_RESUME_ROUTE = new RegExp(`^/v1/quality/b15/traffic-controls/(${ID})/resume$`, "u");

function plainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function allowKeys(record: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function assertNoQueryParams(url: URL, label: string): void {
  for (const key of url.searchParams.keys()) {
    throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}' on ${label}`);
  }
}

function requireKey(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 200) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..200 chars) is required for B15 quality mutations",
    );
  }
  return key.trim();
}

function hasRole(context: ActorContext, ...roles: readonly string[]): boolean {
  return context.roles.some((role) => roles.includes(role));
}

function requireHumanQualityOperator(context: ActorContext, label: string): void {
  if (
    hasRole(context, "consumer") ||
    hasRole(context, "service_account") ||
    !hasRole(context, "platform_admin", "moderator")
  ) {
    throw new DomainError("AUTH_FORBIDDEN", `${label} requires a human moderator or platform_admin`);
  }
  if (context.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${label} requires step-up authentication`);
  }
}

function requirePipelineOrStepUpAdmin(context: ActorContext, label: string): void {
  if (hasRole(context, "consumer")) {
    throw new DomainError("AUTH_FORBIDDEN", `Consumers cannot invoke ${label}`);
  }
  const isService = hasRole(context, "service_account");
  const isStepUpAdmin = hasRole(context, "platform_admin", "moderator") && context.stepUp === true;
  if (!isService && !isStepUpAdmin) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${label} requires an authorized service_account or step-up quality administrator`,
    );
  }
}

function systemInspectorActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "b15-quality-http-inspector",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: ["record:read", "record:list"],
    purpose: "quality_assurance",
    requestId,
    stepUp: true,
  };
}

async function tryGet(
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

export async function handleB15QualityGateRequest(
  input: B15QualityGateHttpInput,
): Promise<B15QualityGateHttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/quality/b15" && !path.startsWith("/v1/quality/b15/")) return undefined;
  assertNoQueryParams(url, `${method} ${path}`);
  if (context.purpose !== "quality_assurance") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B15 quality gate routes require purpose 'quality_assurance', received '${context.purpose}'`,
    );
  }

  const clock = input.now ?? (() => new Date());
  const suite = new GoldenAndSyntheticSuiteService(runtime, clock);
  const gate = new QualityRemediationAndGateService(runtime, clock);
  const sys = systemInspectorActor(context.tenantId, context.requestId ?? "b15-http");

  async function assertRuntimeAssetAndConsent(
    sourceAssetId: string,
    expectedOwnerActorId: string,
    expectedParticipantIds: readonly string[],
  ): Promise<void> {
    const deleted = await tryGet(runtime, sys, "media.deletion-receipts", sourceAssetId);
    if (deleted !== undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `SOURCE_ASSET_DELETED: source asset '${sourceAssetId}' has been deleted and cannot enter B15 quality evaluation, review, or publication`,
      );
    }
    const intake = await tryGet(runtime, sys, "media.intake-results", sourceAssetId);
    if (
      intake === undefined ||
      intake.ownerActorId !== expectedOwnerActorId ||
      intake.data.executionState !== "persisted" ||
      intake.data.malwareState !== "clean" ||
      intake.data.magicVerified !== true
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `sourceAssetId '${sourceAssetId}' must be an accepted, clean B07 photo intake owned by '${expectedOwnerActorId}'`,
      );
    }
    const intakeParticipants = Array.isArray(intake.data.participantIds)
      ? (intake.data.participantIds as string[])
      : [...intake.participantIds];
    const sortedIntake = [...intakeParticipants].sort();
    const sortedExpected = [...expectedParticipantIds].sort();
    if (
      sortedIntake.length === 0 ||
      sortedIntake.length !== sortedExpected.length ||
      sortedIntake.some((id, idx) => id !== sortedExpected[idx])
    ) {
      throw new DomainError(
        "TENANT_SCOPE_MISMATCH",
        "Quality sample participants must match the authorized B07 photo intake participants",
      );
    }
    await runtime.assertConsent(
      { ...context, purpose: "quality_assurance" },
      {
        participantIds: expectedParticipantIds,
        purpose: "quality_assurance",
        scope: { resource: `media.asset:${sourceAssetId}`, action: "process" },
      },
    );
  }

  async function assertCaseAssetAndConsent(caseId: string): Promise<B15RemediationCaseRecord> {
    const env = await tryGet(runtime, sys, B15_REMEDIATIONS_COLLECTION, caseId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Quality case '${caseId}' does not exist`);
    }
    const c = env.data as unknown as B15RemediationCaseRecord;
    await assertRuntimeAssetAndConsent(
      c.sampleMeta.sourceAssetId,
      c.ownerActorId,
      c.sampleMeta.participantIds,
    );
    return c;
  }

  // ---- 1. Stratified calibrations ------------------------------------------------------------------------
  if (path === "/v1/quality/b15/calibrations") {
    if (method === "POST") {
      requireHumanQualityOperator(context, "Registering B15 calibration profiles");
      const key = requireKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "calibration profile body");
      const profile = await suite.registerCalibrationProfile(context, body, key);
      return { status: 201, data: { profile } };
    }
    if (method === "GET") {
      if (hasRole(context, "consumer") || !hasRole(context, "platform_admin", "moderator", "auditor", "service_account")) {
        throw new DomainError("AUTH_FORBIDDEN", "Listing B15 calibration profiles requires quality operator authority");
      }
      const profiles = await suite.listCalibrationProfiles(context);
      return { status: 200, data: { profiles } };
    }
  }

  // ---- 2. Golden-set separate consents & dataset governance ----------------------------------------------
  if (method === "POST" && path === "/v1/quality/b15/datasets/golden-consents") {
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "golden consent body");
    allowKeys(body, ["id", "participantIds", "purpose", "retentionUntil"], "golden consent body");
    const participantIds = Array.isArray(body.participantIds) ? body.participantIds.map(String) : [];
    const isSelfConsumer =
      hasRole(context, "consumer") &&
      participantIds.length === 1 &&
      participantIds[0] === context.actorId;
    const isStepUpAdmin =
      !hasRole(context, "consumer") &&
      hasRole(context, "platform_admin", "privacy_officer") &&
      context.stepUp === true;
    if (!isSelfConsumer && !isStepUpAdmin) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Golden-set consent must be granted by the data subject themselves or a step-up privacy/platform administrator",
      );
    }
    const consent = await suite.grantGoldenSetConsent(
      context,
      {
        id: String(body.id ?? ""),
        participantIds,
        purpose: String(body.purpose ?? ""),
        retentionUntil: String(body.retentionUntil ?? ""),
      },
      key,
    );
    return { status: 201, data: { consent } };
  }

  if (method === "POST" && path === "/v1/quality/b15/datasets/samples") {
    requirePipelineOrStepUpAdmin(context, "Registering B15 evaluation samples");
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "evaluation sample body");
    allowKeys(
      body,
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
      "evaluation sample body",
    );
    const sample = await suite.registerEvalSample(context, body, key);
    return { status: 201, data: { sample } };
  }

  const optOutMatch = SAMPLE_OPTOUT_ROUTE.exec(path);
  if (method === "POST" && optOutMatch !== null) {
    const sampleId = optOutMatch[1]!;
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "golden sample opt-out body");
    allowKeys(body, ["reason"], "golden sample opt-out body");

    const sampleEnv = await tryGet(runtime, sys, B15_EVAL_SAMPLES_COLLECTION, sampleId);
    if (sampleEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Evaluation sample '${sampleId}' was not found`);
    }
    const sampleRec = sampleEnv.data as unknown as B15EvalSampleRecord;
    const isStepUpAdmin =
      !hasRole(context, "consumer") &&
      hasRole(context, "platform_admin", "privacy_officer") &&
      context.stepUp === true;
    let isParticipantSubject = false;
    if (hasRole(context, "consumer") && sampleRec.datasetKind === "authorized_golden") {
      if (sampleRec.sample?.participants.some((p) => p.participantId === context.actorId)) {
        isParticipantSubject = true;
      } else if (sampleRec.goldenConsentId !== null) {
        const cEnv = await tryGet(runtime, sys, B15_GOLDEN_CONSENTS_COLLECTION, sampleRec.goldenConsentId);
        const cRec = cEnv?.data as unknown as B15GoldenSetConsentRecord | undefined;
        if (cRec?.participantIds.includes(context.actorId)) {
          isParticipantSubject = true;
        }
      }
    }
    if (!isStepUpAdmin && !isParticipantSubject) {
      if (hasRole(context, "consumer")) {
        throw new DomainError("RESOURCE_NOT_FOUND", `Evaluation sample '${sampleId}' was not found`);
      }
      throw new DomainError("AUTH_FORBIDDEN", "Opt-out requires the consented participant or step-up privacy/platform administrator");
    }

    const updated = await suite.optOutGoldenSample(context, sampleId, String(body.reason ?? ""), key);
    return { status: 200, data: { sample: updated } };
  }

  if (method === "POST" && path === "/v1/quality/b15/datasets/evaluate") {
    requirePipelineOrStepUpAdmin(context, "Evaluating B15 calibration suite");
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "dataset evaluation body");
    allowKeys(body, ["runId", "requireFullCoverage"], "dataset evaluation body");
    const report = await suite.evaluateCalibrationSuite(
      context,
      {
        runId: String(body.runId ?? ""),
        ...(typeof body.requireFullCoverage === "boolean"
          ? { requireFullCoverage: body.requireFullCoverage }
          : {}),
      },
      key,
    );
    return { status: 200, data: { report } };
  }

  // ---- 3. Runtime evaluation & bounded 4-path remediation ------------------------------------------------
  if (method === "POST" && path === "/v1/quality/b15/evaluations") {
    requirePipelineOrStepUpAdmin(context, "B15 runtime quality evaluation");
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "runtime evaluation body");
    allowKeys(body, ["caseId", "ownerActorId", "sample", "budgetPolicy"], "runtime evaluation body");
    const ownerActorId = typeof body.ownerActorId === "string" && body.ownerActorId.trim() !== ""
      ? body.ownerActorId.trim()
      : context.actorId;
    const rawSample = plainObject(body.sample, "sample");
    const sourceAssetId = typeof rawSample.sourceAssetId === "string" ? rawSample.sourceAssetId.trim() : "";
    const participantIds = Array.isArray(rawSample.participants)
      ? rawSample.participants.map((p) => String(plainObject(p, "participant").participantId ?? ""))
      : [];

    await assertRuntimeAssetAndConsent(sourceAssetId, ownerActorId, participantIds);
    const profiles = await suite.listCalibrationProfiles(context);
    const evaluated = await gate.evaluateAndRoute(
      context,
      {
        caseId: String(body.caseId ?? ""),
        ownerActorId,
        sample: rawSample,
        budgetPolicy: body.budgetPolicy,
        profiles,
      },
      key,
    );
    return { status: 201, data: evaluated };
  }

  const dispatchMatch = REMEDIATION_DISPATCH_ROUTE.exec(path);
  if (method === "POST" && dispatchMatch !== null) {
    requirePipelineOrStepUpAdmin(context, "B15 remediation dispatch");
    const caseId = dispatchMatch[1]!;
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "remediation dispatch body");
    allowKeys(body, ["path", "costMinor", "alternateProvider", "note"], "remediation dispatch body");

    await assertCaseAssetAndConsent(caseId);
    const updated = await gate.dispatchRemediationAttempt(
      context,
      {
        caseId,
        ...(typeof body.path === "string" ? { path: body.path as B15RemediationPath } : {}),
        ...(typeof body.costMinor === "number" ? { costMinor: body.costMinor } : {}),
        ...(typeof body.alternateProvider === "string" ? { alternateProvider: body.alternateProvider } : {}),
        ...(typeof body.note === "string" ? { note: body.note } : {}),
      },
      key,
    );
    return { status: 200, data: { remediationCase: updated } };
  }

  // ---- 4. Minimized anti-download human review workbench -------------------------------------------------
  if (method === "GET" && path === "/v1/quality/b15/reviews") {
    requireHumanQualityOperator(context, "Listing B15 human review queue");
    const reviews = await gate.listMinimizedReviews(context, async (c) => {
      try {
        await assertRuntimeAssetAndConsent(
          c.sampleMeta.sourceAssetId,
          c.ownerActorId,
          c.sampleMeta.participantIds,
        );
        return true;
      } catch {
        return false;
      }
    });
    return { status: 200, data: { reviews } };
  }

  const reviewMatch = REVIEW_ACTION_ROUTE.exec(path);
  if (reviewMatch !== null) {
    requireHumanQualityOperator(context, "B15 human quality review");
    const caseId = reviewMatch[1]!;
    const subAction = reviewMatch[2]!;
    if (method === "GET" && subAction === "preview") {
      await assertCaseAssetAndConsent(caseId);
      const result = await gate.recordReviewPreview(context, caseId);
      return {
        status: 200,
        headers: result.headers,
        data: { preview: result.preview },
      };
    }
    if (method === "POST" && subAction === "decisions") {
      const key = requireKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "review decision body");
      allowKeys(
        body,
        ["action", "decision", "expectedVersion", "reason", "ticket", "confirmNoIdentityDrift"],
        "review decision body",
      );
      if (body.action !== "retract") {
        await assertCaseAssetAndConsent(caseId);
      }
      const review = await gate.decideHumanReview(context, caseId, body, key);
      return { status: 200, data: { review } };
    }
  }

  // ---- 5. Publish gate & rolling regression traffic controls ---------------------------------------------
  if (method === "POST" && path === "/v1/quality/b15/publish-gates") {
    requirePipelineOrStepUpAdmin(context, "B15 publish gate evaluation");
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "publish gate body");
    allowKeys(body, ["gateId", "caseId"], "publish gate body");
    const caseId = String(body.caseId ?? "");
    await assertCaseAssetAndConsent(caseId);
    const publishGate = await gate.evaluatePublishGate(
      context,
      { gateId: String(body.gateId ?? ""), caseId },
      key,
    );
    return { status: 201, data: { publishGate } };
  }

  const getGateMatch = PUBLISH_GATE_GET_ROUTE.exec(path);
  if (method === "GET" && getGateMatch !== null) {
    if (hasRole(context, "consumer") || !hasRole(context, "service_account", "platform_admin", "moderator", "auditor")) {
      throw new DomainError("AUTH_FORBIDDEN", "Reading B15 publish gate records requires quality or audit authority");
    }
    const publishGate = await gate.getPublishGate(context, getGateMatch[1]!);
    return { status: 200, data: { publishGate } };
  }

  if (method === "GET" && path === "/v1/quality/b15/traffic-controls") {
    requireHumanQualityOperator(context, "Listing B15 traffic controls");
    const controls = await gate.listTrafficControls(context);
    return { status: 200, data: { controls } };
  }

  const resumeMatch = TRAFFIC_RESUME_ROUTE.exec(path);
  if (method === "POST" && resumeMatch !== null) {
    requireHumanQualityOperator(context, "Resuming B15 stopped traffic stream");
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "traffic resume body");
    allowKeys(body, ["action", "expectedVersion", "reason", "ticket"], "traffic resume body");
    const control = await gate.resumeTrafficControl(context, resumeMatch[1]!, body, key);
    return { status: 200, data: { control } };
  }

  throw new DomainError("RESOURCE_NOT_FOUND", "B15 quality gate route was not found");
}
