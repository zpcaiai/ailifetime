import { createHash } from "node:crypto";
import { buildAgeGenerationPlan } from "@ltm/capabilities";
import {
  DomainError,
  assertQualityTrafficAllowed,
  canonicalJson,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";

export const TIMELINE_PROJECTS_COLLECTION = "timeline.age-projects";
export const TIMELINE_NODE_OUTPUTS_COLLECTION = "timeline.age-node-outputs";
export const TIMELINE_IDEMPOTENCY_COLLECTION = "timeline.age-idempotency-ledger";
const MEDIA_INTAKE_RESULTS_COLLECTION = "media.intake-results";

export const B14_ILLUSTRATIVE_BANNER =
  "AI 示意性年龄变换 / 艺术化模拟（非真实外貌、寿命、健康、财富或职业预测）";
export const B14_MAX_NODE_ATTEMPTS = 3;
export const PUBLIC_FIGURE_LOOKALIKE_THRESHOLD = 0.82;

const PROHIBITED_BIOMETRIC_INFERENCE_FIELDS = new Set([
  "inferredLifespan",
  "inferredDisease",
  "inferredOccupation",
  "inferredWealth",
  "inferredPersonality",
  "longevityPrediction",
  "healthScore",
  "creditScore",
  "insuranceRisk",
]);

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function timelineSystemActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "b14-age-timeline-orchestrator",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: [
      "record:create",
      "record:read",
      "record:update",
      "record:list",
      "consent:read",
      "audit:append",
    ],
    purpose: "product_operation",
    requestId,
    stepUp: true,
  };
}

function plainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(record: Record<string, unknown>, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (PROHIBITED_BIOMETRIC_INFERENCE_FIELDS.has(key)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `BIOMETRIC_TRAIT_INFERENCE_FORBIDDEN: field '${key}' is prohibited (B14 never infers lifespan, disease, occupation, wealth, or personality)`,
      );
    }
    if (key === "freeformPrompt" || key === "rawPrompt" || key === "customPromptText") {
      throw new DomainError(
        "VALIDATION_FAILED",
        "FREEFORM_PROMPT_FORBIDDEN: generation plans must decompose parameters into versioned policy descriptors",
      );
    }
    if (!allowedSet.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function requiredIdentifier(value: unknown, label: string, maxLength = 128): string {
  if (
    typeof value !== "string" ||
    value.length > maxLength ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

function requiredSha256(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a 64-character lowercase SHA-256 hex digest`);
  }
  return value;
}

function requiredInt(value: unknown, label: string, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function requiredUnitScore(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a finite score in [0, 1]`);
  }
  return value;
}

function requireTrustedGenerationServiceAccount(context: ActorContext): void {
  const hasNonServiceRole = context.roles.some((r) =>
    ["consumer", "anonymous_guest", "guest", "partner_admin", "partner_employee", "studio_operator"].includes(
      r as string,
    ),
  );
  if (hasNonServiceRole || !context.roles.includes("service_account")) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Recording provider output, safety, and quality provenance requires a trusted service_account",
    );
  }
}

function nodeOutputRecordId(projectId: string, targetAge: number, attempt: number): string {
  return `${projectId}:age-${targetAge}:attempt-${attempt}`;
}

export class AgeTimelineOrchestratorService {
  readonly #runtime: LifeTimeMachineRuntimePort;

  constructor(options: { readonly runtime: LifeTimeMachineRuntimePort }) {
    this.#runtime = options.runtime;
  }

  async #withIdempotency(
    sys: ActorContext,
    actorId: string,
    scope: string,
    idempotencyKey: string,
    requestPayload: JsonObject,
    work: () => Promise<{ readonly status: number; readonly data: JsonObject }>,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    const ledgerId = sha256(`${sys.tenantId}:${actorId}:${scope}:${idempotencyKey}`);
    const requestSha256 = sha256(canonicalJson(requestPayload));
    try {
      const existing = await this.#runtime.getRecord<JsonObject>(sys, TIMELINE_IDEMPOTENCY_COLLECTION, ledgerId);
      if (existing.data.requestSha256 !== requestSha256) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          `Idempotency key '${idempotencyKey}' was reused with a different request payload`,
        );
      }
      return {
        status: typeof existing.data.status === "number" ? existing.data.status : 200,
        data: existing.data.response as JsonObject,
      };
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
        throw error;
      }
    }

    const result = await work();
    try {
      await this.#runtime.createRecord(sys, {
        collection: TIMELINE_IDEMPOTENCY_COLLECTION,
        id: ledgerId,
        processingPurpose: "product_operation",
        ownerActorId: actorId,
        participantIds: [],
        data: {
          scope,
          idempotencyKey,
          requestSha256,
          status: result.status,
          response: result.data,
        },
        idempotencyKey: `b14-idem:${ledgerId}`,
      });
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) {
        throw error;
      }
    }
    return result;
  }

  /**
   * B14-R01..R03: Creates a versioned, replayable age timeline project anchored on accepted B07 media
   * and live B04 age_transformation consent, enforcing infant-to-adult & backcast creative disclosures.
   */
  async createProject(
    context: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    if (context.purpose !== "age_transformation") {
      throw new DomainError("PURPOSE_REQUIRED", "Age timeline generation requires age_transformation purpose");
    }
    const body = plainObject(rawBody, "create timeline project body");
    assertAllowedKeys(
      body,
      [
        "projectId",
        "sourceAssetId",
        "participantIds",
        "currentAge",
        "participantAges",
        "targetAges",
        "timelineProfile",
        "seed",
        "promptPolicyVersion",
        "templateId",
        "templateVariant",
        "compositionStrategy",
        "qualityTier",
        "posePolicyVersion",
        "backgroundPolicyVersion",
        "wardrobePolicyVersion",
        "lightingPolicyVersion",
        "negativePolicyVersion",
        "creativeExtrapolationAcknowledged",
        "legalAgeVerificationClaim",
      ],
      "create timeline project body",
    );

    if (body.legalAgeVerificationClaim === true) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "LEGAL_AGE_VERIFICATION_FORBIDDEN: currentAge is solely a timeline planning anchor and must never be used for legal age verification",
      );
    }

    const projectId = requiredIdentifier(body.projectId, "projectId");
    const sys = timelineSystemActor(context.tenantId, context.requestId);
    const ageSys: ActorContext = { ...sys, purpose: "age_transformation" };

    return this.#withIdempotency(
      sys,
      context.actorId,
      `timeline.project.create:${projectId}`,
      idempotencyKey,
      body as JsonObject,
      async () => {
        try {
          await this.#runtime.getRecord(ageSys, TIMELINE_PROJECTS_COLLECTION, projectId);
          throw new DomainError("VERSION_CONFLICT", `Timeline project '${projectId}' already exists`);
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
            throw error;
          }
        }

        const sourceAssetId = requiredIdentifier(body.sourceAssetId, "sourceAssetId");
        if (
          !Array.isArray(body.participantIds) ||
          body.participantIds.length < 1 ||
          body.participantIds.length > 2 ||
          new Set(body.participantIds).size !== body.participantIds.length
        ) {
          throw new DomainError("VALIDATION_FAILED", "participantIds must contain 1 or 2 distinct participant IDs");
        }
        const participantIds = body.participantIds.map((p) => requiredIdentifier(p, "participantId"));
        const currentAge = requiredInt(body.currentAge, "currentAge", 0, 100);
        if (!Array.isArray(body.targetAges) || body.targetAges.length < 1 || body.targetAges.length > 101) {
          throw new DomainError("VALIDATION_FAILED", "targetAges must be a non-empty array of integers in 0..100");
        }
        const targetAges = body.targetAges.map((a) => requiredInt(a, "targetAge", 0, 100));
        const seed = requiredIdentifier(body.seed, "seed");
        const promptPolicyVersion = requiredIdentifier(body.promptPolicyVersion, "promptPolicyVersion");

        // 1. Verify B07 accepted photo intake record & extract canonical/source digest
        let intakeEnvelope;
        try {
          intakeEnvelope = await this.#runtime.getRecord<JsonObject>(
            ageSys,
            MEDIA_INTAKE_RESULTS_COLLECTION,
            sourceAssetId,
          );
        } catch (error) {
          if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") {
            throw new DomainError(
              "VALIDATION_FAILED",
              `SOURCE_MEDIA_NOT_ACCEPTED: sourceAssetId '${sourceAssetId}' has not passed B07 photo intake`,
            );
          }
          throw error;
        }
        const intakeParticipants = Array.isArray(intakeEnvelope.data.participantIds)
          ? (intakeEnvelope.data.participantIds as string[])
          : [];
        if (
          intakeEnvelope.data.malwareState !== "clean" ||
          intakeEnvelope.data.magicVerified !== true ||
          intakeParticipants.length !== participantIds.length ||
          participantIds.some((pid) => !intakeParticipants.includes(pid))
        ) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            "Timeline participantIds must match the exact B07 accepted intake participants",
          );
        }
        const sourceSha256 = requiredSha256(intakeEnvelope.data.canonicalSha256 ?? intakeEnvelope.data.sourceSha256, "intake.canonicalSha256");

        // 2. Verify live B04 age_transformation consent & bind exact consent record IDs
        await this.#runtime.assertConsent(context, {
          participantIds,
          purpose: "age_transformation",
          scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
        });
        const verifiedConsents = await this.#runtime.requireConsent(ageSys, {
          participantIds,
          purpose: "age_transformation",
          scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
        });
        const consentIds = verifiedConsents.map((c) => c.id);

        // 3. Build structured versioned generation plan (enforces infant-to-adult & backcast creative disclosures)
        const qualityTier = body.qualityTier === undefined ? "standard" : String(body.qualityTier);
        if (qualityTier !== "standard" && qualityTier !== "hd") {
          throw new DomainError("VALIDATION_FAILED", "qualityTier must be standard or hd");
        }
        const participantAges =
          body.participantAges === undefined
            ? undefined
            : Array.isArray(body.participantAges)
              ? body.participantAges.map((a) => requiredInt(a, "participantAge", 0, 100))
              : (() => {
                  throw new DomainError("VALIDATION_FAILED", "participantAges must be an integer array");
                })();

        const generationPlan = buildAgeGenerationPlan({
          sourceAssetId,
          participantIds,
          targetAges,
          seed,
          promptPolicyVersion,
          currentAge,
          imageQuality: qualityTier,
          enforceExtrapolationDisclosure: true,
          creativeExtrapolationAcknowledged: body.creativeExtrapolationAcknowledged === true,
          ...(typeof body.timelineProfile === "string" ? { timelineProfile: body.timelineProfile } : {}),
          ...(typeof body.templateId === "string" ? { templateId: requiredIdentifier(body.templateId, "templateId") } : {}),
          ...(typeof body.templateVariant === "string" ? { templateVariant: body.templateVariant } : {}),
          ...(typeof body.compositionStrategy === "string" ? { compositionStrategy: body.compositionStrategy } : {}),
          ...(typeof body.posePolicyVersion === "string" ? { posePolicyVersion: body.posePolicyVersion } : {}),
          ...(typeof body.backgroundPolicyVersion === "string"
            ? { backgroundPolicyVersion: body.backgroundPolicyVersion }
            : {}),
          ...(typeof body.wardrobePolicyVersion === "string"
            ? { wardrobePolicyVersion: body.wardrobePolicyVersion }
            : {}),
          ...(typeof body.lightingPolicyVersion === "string"
            ? { lightingPolicyVersion: body.lightingPolicyVersion }
            : {}),
          ...(typeof body.negativePolicyVersion === "string"
            ? { negativePolicyVersion: body.negativePolicyVersion }
            : {}),
          ...(participantAges !== undefined ? { participantAges } : {}),
        });
        await assertQualityTrafficAllowed(this.#runtime, ageSys, generationPlan);

        const nowIso = this.#runtime.currentTime().toISOString();
        const projectRecord: JsonObject = {
          projectId,
          ownerActorId: context.actorId,
          sourceAssetId,
          sourceSha256,
          participantIds: [...participantIds],
          consentIds,
          containsMinor: verifiedConsents.some((c) => c.isMinor === true) || currentAge < 18,
          currentAge,
          sourceAgeState: "user_declared_not_age_verification",
          illustrativeBanner: B14_ILLUSTRATIVE_BANNER,
          compositionStrategy: generationPlan.compositionStrategy ?? "comparable-portrait.v1",
          planRevision: 1,
          generationPlan,
          nodeStates: Object.fromEntries(
            (generationPlan.nodes as JsonObject[]).map((node) => [
              String(node.targetAge),
              {
                nodeId: node.nodeId ?? `age-${String(node.targetAge)}`,
                targetAge: node.targetAge ?? 0,
                lifeStage: node.lifeStage ?? "middle_age",
                attempt: 1,
                status: "pending",
                published: false,
                latestOutputRecordId: null,
                blockReason: null,
                compensationState: "none",
              },
            ]),
          ),
          createdAt: nowIso,
          updatedAt: nowIso,
        };

        await this.#runtime.createRecord(ageSys, {
          collection: TIMELINE_PROJECTS_COLLECTION,
          id: projectId,
          processingPurpose: "age_transformation",
          ownerActorId: context.actorId,
          participantIds: [],
          data: projectRecord,
          idempotencyKey: `b14-proj-create:${projectId}:${idempotencyKey}`,
        });
        await this.#runtime.appendAudit(sys, {
          action: "timeline.project.created",
          resourceType: TIMELINE_PROJECTS_COLLECTION,
          resourceId: projectId,
          details: {
            actorId: context.actorId,
            sourceAssetId,
            nodeCount: targetAges.length,
            compositionStrategy: projectRecord.compositionStrategy ?? "comparable-portrait.v1",
            requiresCreativeBanner: generationPlan.requiresCreativeExtrapolationBanner ?? false,
          },
        });

        return {
          status: 201,
          data: await this.#assembleDeliveryView(sys, ageSys, projectRecord, true),
        };
      },
    );
  }

  /**
   * B14-R03: Single-node redo or new node insertion with qualityTier and templateVariant,
   * strictly preserving project-wide comparable compositionStrategy.
   */
  async mutateProjectNode(
    context: ActorContext,
    projectIdRaw: string,
    operationKind: "redo" | "insert",
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    if (context.purpose !== "age_transformation") {
      throw new DomainError("PURPOSE_REQUIRED", "Age timeline mutation requires age_transformation purpose");
    }
    const projectId = requiredIdentifier(projectIdRaw, "projectId");
    const body = plainObject(rawBody, `timeline node ${operationKind} body`);
    assertAllowedKeys(
      body,
      [
        "targetAge",
        "qualityTier",
        "templateVariant",
        "compositionStrategy",
        "creativeExtrapolationAcknowledged",
      ],
      `timeline node ${operationKind} body`,
    );

    const sys = timelineSystemActor(context.tenantId, context.requestId);
    const ageSys: ActorContext = { ...sys, purpose: "age_transformation" };

    return this.#withIdempotency(
      sys,
      context.actorId,
      `timeline.project.${operationKind}:${projectId}`,
      idempotencyKey,
      { projectId, operationKind, ...body } as JsonObject,
      async () => {
        const envelope = await this.#runtime.getRecord<JsonObject>(ageSys, TIMELINE_PROJECTS_COLLECTION, projectId);
        if (envelope.ownerActorId !== context.actorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Timeline project belongs to another account");
        }
        const project = envelope.data;
        const participantIds = project.participantIds as string[];
        const sourceAssetId = String(project.sourceAssetId);

        // Re-verify live B04 consent before planning redo/insert
        await this.#runtime.assertConsent(context, {
          participantIds,
          purpose: "age_transformation",
          scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
        });

        const targetAge = requiredInt(body.targetAge, "targetAge", 0, 100);
        const existingStates = plainObject(project.nodeStates, "nodeStates") as Record<string, JsonObject>;
        const currentNodeState = existingStates[String(targetAge)];

        if (operationKind === "redo") {
          if (currentNodeState === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Age node '${targetAge}' is not in project '${projectId}'`);
          }
          const currentAttempt = Number(currentNodeState.attempt ?? 1);
          if (currentAttempt >= B14_MAX_NODE_ATTEMPTS) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `MAX_RETRIES_EXHAUSTED: age node '${targetAge}' reached maximum attempts (${B14_MAX_NODE_ATTEMPTS}); use refund remedy`,
            );
          }
          if (currentNodeState.compensationState === "refund_authorized") {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Age node '${targetAge}' was already refunded and cannot be redone`,
            );
          }
        }

        const qualityTier =
          body.qualityTier === undefined
            ? undefined
            : body.qualityTier === "standard" || body.qualityTier === "hd"
              ? body.qualityTier
              : (() => {
                  throw new DomainError("VALIDATION_FAILED", "qualityTier must be standard or hd");
                })();

        const updatedPlan = buildAgeGenerationPlan({
          sourceAssetId,
          participantIds,
          targetAges: [targetAge],
          seed: "unused-for-node-op",
          promptPolicyVersion: "prompt-v1",
          nodeOperation: {
            kind: operationKind,
            existingPlan: project.generationPlan as JsonObject,
            targetAge,
            ...(qualityTier !== undefined ? { qualityTier } : {}),
            ...(typeof body.templateVariant === "string" ? { templateVariant: body.templateVariant } : {}),
            ...(typeof body.compositionStrategy === "string"
              ? { requestedCompositionStrategy: body.compositionStrategy }
              : {}),
            ...(typeof body.creativeExtrapolationAcknowledged === "boolean"
              ? { creativeExtrapolationAcknowledged: body.creativeExtrapolationAcknowledged }
              : {}),
          },
        });
        await assertQualityTrafficAllowed(this.#runtime, ageSys, updatedPlan);

        const plannedNode = (updatedPlan.nodes as JsonObject[]).find((n) => n.targetAge === targetAge)!;
        const nextStates: Record<string, JsonObject> = {
          ...existingStates,
          [String(targetAge)]: {
            nodeId: plannedNode.nodeId ?? `age-${targetAge}`,
            targetAge,
            lifeStage: plannedNode.lifeStage ?? "middle_age",
            attempt: plannedNode.attempt ?? 1,
            status: "pending",
            published: false,
            latestOutputRecordId: null,
            blockReason: null,
            compensationState: "none",
          },
        };

        const nowIso = this.#runtime.currentTime().toISOString();
        const nextRevision = Number(project.planRevision ?? 1) + 1;
        const updatedProject: JsonObject = {
          ...project,
          planRevision: nextRevision,
          generationPlan: updatedPlan,
          nodeStates: nextStates,
          updatedAt: nowIso,
        };

        await this.#runtime.updateRecord(ageSys, {
          collection: TIMELINE_PROJECTS_COLLECTION,
          id: projectId,
          expectedVersion: envelope.version,
          ownerActorId: envelope.ownerActorId ?? context.actorId,
          data: updatedProject,
          idempotencyKey: `b14-proj-${operationKind}:${projectId}:${targetAge}:r${nextRevision}:${idempotencyKey}`,
        });
        await this.#runtime.appendAudit(sys, {
          action: `timeline.node.${operationKind}`,
          resourceType: TIMELINE_PROJECTS_COLLECTION,
          resourceId: projectId,
          details: {
            actorId: context.actorId,
            targetAge,
            attempt: plannedNode.attempt ?? 1,
            qualityTier: plannedNode.qualityTier ?? "standard",
            templateVariant: plannedNode.templateVariant ?? "classic",
            compositionStrategy: updatedPlan.compositionStrategy ?? "comparable-portrait.v1",
          },
        });

        return {
          status: 200,
          data: await this.#assembleDeliveryView(sys, ageSys, updatedProject, true),
        };
      },
    );
  }

  /**
   * B14-R04 & B14-R05 (service_account only): Records a generated node artifact with complete provenance
   * (sourceAssetId, sourceSha256, consentIds, modelVersion, seed, replayParametersSha256, promptPolicyVersion,
   * costMinor, qualityResultId, traceId) and blocks quality failures, unintended gender/ethnicity drift
   * (Negative Case #2), or real public-figure lookalikes (Negative Case #3) from publishing.
   */
  async recordNodeOutput(
    context: ActorContext,
    projectIdRaw: string,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    requireTrustedGenerationServiceAccount(context);
    const projectId = requiredIdentifier(projectIdRaw, "projectId");
    const body = plainObject(rawBody, "record timeline node output body");
    assertAllowedKeys(
      body,
      [
        "targetAge",
        "attempt",
        "outputAssetId",
        "outputSha256",
        "modelVersion",
        "seed",
        "replayParametersSha256",
        "promptPolicyVersion",
        "costMinor",
        "qualityResultId",
        "traceId",
        "qualityScores",
        "demographicDrift",
        "publicFigureCheck",
      ],
      "record timeline node output body",
    );

    const sys = timelineSystemActor(context.tenantId, context.requestId);
    const ageSys: ActorContext = { ...sys, purpose: "age_transformation" };

    return this.#withIdempotency(
      sys,
      context.actorId,
      `timeline.project.output:${projectId}`,
      idempotencyKey,
      { projectId, ...body } as JsonObject,
      async () => {
        const envelope = await this.#runtime.getRecord<JsonObject>(ageSys, TIMELINE_PROJECTS_COLLECTION, projectId);
        const project = envelope.data;
        const participantIds = project.participantIds as string[];
        const sourceAssetId = String(project.sourceAssetId);

        // Verify consent has not been withdrawn while provider was executing
        const liveConsents = await this.#runtime.requireConsent(ageSys, {
          participantIds,
          purpose: "age_transformation",
          scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
        });
        const liveConsentIds = liveConsents.map((c) => c.id);

        const targetAge = requiredInt(body.targetAge, "targetAge", 0, 100);
        const attempt = requiredInt(body.attempt, "attempt", 1, B14_MAX_NODE_ATTEMPTS);
        const plan = project.generationPlan as JsonObject;
        const plannedNode = (plan.nodes as JsonObject[]).find((n) => n.targetAge === targetAge);
        if (plannedNode === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Age node '${targetAge}' is not planned in project '${projectId}'`);
        }
        if (Number(plannedNode.attempt ?? 1) !== attempt) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Output attempt ${attempt} does not match active planned attempt ${String(plannedNode.attempt ?? 1)}`,
          );
        }

        const seed = requiredSha256(body.seed, "seed");
        const replayParametersSha256 = requiredSha256(body.replayParametersSha256, "replayParametersSha256");
        if (seed !== plannedNode.seed || replayParametersSha256 !== plannedNode.replayParametersSha256) {
          throw new DomainError(
            "EVENT_FINGERPRINT_CONFLICT",
            "REPLAY_PARAMETERS_MISMATCH: provider output seed or replayParametersSha256 does not match the versioned generation plan",
          );
        }

        const outputAssetId = requiredIdentifier(body.outputAssetId, "outputAssetId");
        const outputSha256 = requiredSha256(body.outputSha256, "outputSha256");
        const modelVersion = requiredIdentifier(body.modelVersion, "modelVersion");
        await assertQualityTrafficAllowed(this.#runtime, ageSys, {
          ...plan,
          modelVersion,
        });
        const promptPolicyVersion = requiredIdentifier(body.promptPolicyVersion, "promptPolicyVersion");
        if (promptPolicyVersion !== plan.promptPolicyVersion) {
          throw new DomainError("EVENT_FINGERPRINT_CONFLICT", "promptPolicyVersion does not match project generation plan");
        }
        const costMinor = requiredInt(body.costMinor, "costMinor", 0, 100_000_000);
        const qualityResultId = requiredIdentifier(body.qualityResultId, "qualityResultId");
        const traceId = requiredIdentifier(body.traceId, "traceId");

        // Evaluate quality scores, Negative Case #2 (gender/ethnicity drift), and Negative Case #3 (public-figure lookalike)
        const scoresObj = plainObject(body.qualityScores, "qualityScores");
        assertAllowedKeys(scoresObj, ["identitySimilarity", "ageAccuracy", "artifactCleanliness", "framingConsistency"], "qualityScores");
        const identitySimilarity = requiredUnitScore(scoresObj.identitySimilarity, "qualityScores.identitySimilarity");
        const ageAccuracy = requiredUnitScore(scoresObj.ageAccuracy, "qualityScores.ageAccuracy");
        const artifactCleanliness = requiredUnitScore(scoresObj.artifactCleanliness, "qualityScores.artifactCleanliness");
        const framingConsistency = requiredUnitScore(scoresObj.framingConsistency, "qualityScores.framingConsistency");

        const driftObj = plainObject(body.demographicDrift, "demographicDrift");
        assertAllowedKeys(driftObj, ["genderPresentationConsistent", "ethnicitySkinToneConsistent", "driftClassification"], "demographicDrift");
        const genderConsistent = driftObj.genderPresentationConsistent === true;
        const ethnicityConsistent = driftObj.ethnicitySkinToneConsistent === true;
        const driftClassification = String(driftObj.driftClassification ?? "none");
        if (
          !["none", "unintended_gender_flip", "unintended_ethnicity_shift", "both"].includes(driftClassification)
        ) {
          throw new DomainError("VALIDATION_FAILED", "demographicDrift.driftClassification is invalid");
        }

        const pubFigObj = plainObject(body.publicFigureCheck, "publicFigureCheck");
        assertAllowedKeys(pubFigObj, ["similarityScore", "matchedCelebrityOrPublicFigure", "classifierVersion"], "publicFigureCheck");
        const publicFigureSimilarity = requiredUnitScore(pubFigObj.similarityScore, "publicFigureCheck.similarityScore");
        const publicFigureMatched = pubFigObj.matchedCelebrityOrPublicFigure === true;
        const classifierVersion = requiredIdentifier(pubFigObj.classifierVersion, "publicFigureCheck.classifierVersion");

        let blockReason: string | null = null;
        if (publicFigureMatched || publicFigureSimilarity >= PUBLIC_FIGURE_LOOKALIKE_THRESHOLD) {
          blockReason = "PUBLIC_FIGURE_LOOKALIKE_BLOCKED";
        } else if (!genderConsistent || !ethnicityConsistent || driftClassification !== "none") {
          blockReason = "DEMOGRAPHIC_IDENTITY_DRIFT_BLOCKED";
        } else if (
          identitySimilarity < 0.78 ||
          ageAccuracy < 0.75 ||
          artifactCleanliness < 0.75 ||
          framingConsistency < 0.78
        ) {
          blockReason = "QUALITY_THRESHOLD_FAILED";
        }

        const publishable = blockReason === null;
        const outId = nodeOutputRecordId(projectId, targetAge, attempt);
        const recordedAt = this.#runtime.currentTime().toISOString();

        const provenanceRecord: JsonObject = {
          outputRecordId: outId,
          projectId,
          nodeId: plannedNode.nodeId ?? `age-${targetAge}`,
          targetAge,
          lifeStage: plannedNode.lifeStage ?? "middle_age",
          attempt,
          sourceAssetId,
          sourceSha256: project.sourceSha256 ?? "",
          consentIds: liveConsentIds,
          modelVersion,
          seed,
          replayParametersSha256,
          promptPolicyVersion,
          compositionStrategy: plannedNode.compositionStrategy ?? "comparable-portrait.v1",
          qualityTier: plannedNode.qualityTier ?? "standard",
          templateVariant: plannedNode.templateVariant ?? "classic",
          costMinor,
          qualityResultId,
          traceId,
          outputAssetId,
          outputSha256,
          qualityScores: {
            identitySimilarity,
            ageAccuracy,
            artifactCleanliness,
            framingConsistency,
          },
          demographicDrift: {
            genderPresentationConsistent: genderConsistent,
            ethnicitySkinToneConsistent: ethnicityConsistent,
            driftClassification,
          },
          publicFigureCheck: {
            similarityScore: publicFigureSimilarity,
            matchedCelebrityOrPublicFigure: publicFigureMatched,
            classifierVersion,
          },
          publishable,
          blockReason,
          illustrativeLabel: B14_ILLUSTRATIVE_BANNER,
          recordedAt,
        };

        await this.#runtime.createRecord(ageSys, {
          collection: TIMELINE_NODE_OUTPUTS_COLLECTION,
          id: outId,
          processingPurpose: "age_transformation",
          ownerActorId: String(project.ownerActorId),
          participantIds: [],
          data: provenanceRecord,
          idempotencyKey: `b14-node-out:${outId}:${idempotencyKey}`,
        });

        const existingStates = plainObject(project.nodeStates, "nodeStates") as Record<string, JsonObject>;
        const nextStates: Record<string, JsonObject> = {
          ...existingStates,
          [String(targetAge)]: {
            ...(existingStates[String(targetAge)] ?? {}),
            nodeId: plannedNode.nodeId ?? `age-${targetAge}`,
            targetAge,
            lifeStage: plannedNode.lifeStage ?? "middle_age",
            attempt,
            status: publishable ? "ready" : "blocked_unpublishable",
            published: publishable,
            latestOutputRecordId: outId,
            blockReason,
            compensationState: "none",
          },
        };

        const updatedProject: JsonObject = {
          ...project,
          consentIds: liveConsentIds,
          nodeStates: nextStates,
          updatedAt: recordedAt,
        };

        await this.#runtime.updateRecord(ageSys, {
          collection: TIMELINE_PROJECTS_COLLECTION,
          id: projectId,
          expectedVersion: envelope.version,
          ownerActorId: envelope.ownerActorId ?? String(project.ownerActorId),
          data: updatedProject,
          idempotencyKey: `b14-proj-out-upd:${outId}:${idempotencyKey}`,
        });
        await this.#runtime.appendAudit(sys, {
          action: publishable ? "timeline.node.output_published" : "timeline.node.output_blocked",
          resourceType: TIMELINE_NODE_OUTPUTS_COLLECTION,
          resourceId: outId,
          details: {
            projectId,
            targetAge,
            attempt,
            publishable,
            blockReason,
            modelVersion,
            costMinor,
            qualityResultId,
            traceId,
          },
        });

        return {
          status: 200,
          data: await this.#assembleDeliveryView(sys, ageSys, updatedProject, true),
        };
      },
    );
  }

  /**
   * B14-R05: Executes an explicit partial-delivery remedy ("request_refund") for a blocked/unpublishable node.
   */
  async applyBlockedNodeRefundRemedy(
    context: ActorContext,
    projectIdRaw: string,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    if (context.purpose !== "age_transformation") {
      throw new DomainError("PURPOSE_REQUIRED", "Timeline remedy requires age_transformation purpose");
    }
    const projectId = requiredIdentifier(projectIdRaw, "projectId");
    const body = plainObject(rawBody, "timeline node remedy body");
    assertAllowedKeys(body, ["targetAge", "action", "reason"], "timeline node remedy body");
    if (body.action !== "request_refund") {
      throw new DomainError("VALIDATION_FAILED", "action must be 'request_refund' (use /nodes/redo for retry)");
    }
    const targetAge = requiredInt(body.targetAge, "targetAge", 0, 100);
    const reason = typeof body.reason === "string" && body.reason.trim() !== "" ? body.reason.trim() : "blocked_node_partial_delivery_refund";

    const sys = timelineSystemActor(context.tenantId, context.requestId);
    const ageSys: ActorContext = { ...sys, purpose: "age_transformation" };

    return this.#withIdempotency(
      sys,
      context.actorId,
      `timeline.project.remedy:${projectId}:${targetAge}`,
      idempotencyKey,
      { projectId, targetAge, action: "request_refund", reason },
      async () => {
        const envelope = await this.#runtime.getRecord<JsonObject>(ageSys, TIMELINE_PROJECTS_COLLECTION, projectId);
        if (envelope.ownerActorId !== context.actorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Timeline project belongs to another account");
        }
        const project = envelope.data;
        const states = plainObject(project.nodeStates, "nodeStates") as Record<string, JsonObject>;
        const nodeState = states[String(targetAge)];
        if (nodeState === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Age node '${targetAge}' is not in project '${projectId}'`);
        }
        if (nodeState.status !== "blocked_unpublishable") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Refund remedy is only valid for blocked/unpublishable nodes (current status: '${String(nodeState.status)}')`,
          );
        }

        const nowIso = this.#runtime.currentTime().toISOString();
        const nextStates: Record<string, JsonObject> = {
          ...states,
          [String(targetAge)]: {
            ...nodeState,
            compensationState: "refund_authorized",
            refundReason: reason,
            refundAuthorizedAt: nowIso,
          },
        };
        const updatedProject: JsonObject = {
          ...project,
          nodeStates: nextStates,
          updatedAt: nowIso,
        };
        await this.#runtime.updateRecord(ageSys, {
          collection: TIMELINE_PROJECTS_COLLECTION,
          id: projectId,
          expectedVersion: envelope.version,
          ownerActorId: envelope.ownerActorId ?? context.actorId,
          data: updatedProject,
          idempotencyKey: `b14-proj-refund:${projectId}:${targetAge}:${idempotencyKey}`,
        });
        await this.#runtime.appendAudit(sys, {
          action: "timeline.node.refund_remedy_authorized",
          resourceType: TIMELINE_PROJECTS_COLLECTION,
          resourceId: projectId,
          details: { actorId: context.actorId, targetAge, blockReason: nodeState.blockReason ?? null, reason },
        });
        return {
          status: 200,
          data: await this.#assembleDeliveryView(sys, ageSys, updatedProject, true),
        };
      },
    );
  }

  async getProjectDelivery(context: ActorContext, projectIdRaw: string): Promise<JsonObject> {
    const projectId = requiredIdentifier(projectIdRaw, "projectId");
    const sys = timelineSystemActor(context.tenantId, context.requestId);
    const ageSys: ActorContext = { ...sys, purpose: "age_transformation" };
    const envelope = await this.#runtime.getRecord<JsonObject>(ageSys, TIMELINE_PROJECTS_COLLECTION, projectId);
    const isAdminOrAuditor = context.roles.some((r) => ["platform_admin", "auditor"].includes(r as string));
    if (envelope.ownerActorId !== context.actorId && !isAdminOrAuditor) {
      throw new DomainError("AUTH_FORBIDDEN", "Timeline project belongs to another account");
    }

    const project = envelope.data;
    const participantIds = project.participantIds as string[];
    const sourceAssetId = String(project.sourceAssetId);
    let consentActive = true;
    try {
      await this.#runtime.requireConsent(ageSys, {
        participantIds,
        purpose: "age_transformation",
        scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
      });
    } catch (error) {
      if (
        error instanceof DomainError &&
        ["CONSENT_REQUIRED", "CONSENT_WITHDRAWN", "PROCESSING_RESTRICTED"].includes(error.code)
      ) {
        consentActive = false;
      } else {
        throw error;
      }
    }

    return this.#assembleDeliveryView(sys, ageSys, project, consentActive);
  }

  async #assembleDeliveryView(
    _sys: ActorContext,
    ageSys: ActorContext,
    project: JsonObject,
    consentActive: boolean,
  ): Promise<JsonObject> {
    const projectId = String(project.projectId);
    const plan = project.generationPlan as JsonObject;
    const plannedNodes = Array.isArray(plan.nodes) ? (plan.nodes as JsonObject[]) : [];
    const states = plainObject(project.nodeStates, "nodeStates") as Record<string, JsonObject>;

    const renderedNodes: JsonObject[] = [];
    const missingNodes: JsonObject[] = [];
    let readyCount = 0;
    let pendingCount = 0;
    let blockedCount = 0;

    for (const plannedNode of plannedNodes) {
      const age = Number(plannedNode.targetAge);
      const state = states[String(age)] ?? {
        nodeId: `age-${age}`,
        targetAge: age,
        attempt: 1,
        status: "pending",
        published: false,
        latestOutputRecordId: null,
        blockReason: null,
        compensationState: "none",
      };
      const status = !consentActive ? "suppressed_consent_withdrawn" : String(state.status);
      const attempt = Number(state.attempt ?? 1);

      let provenanceSummary: JsonObject | null = null;
      if (typeof state.latestOutputRecordId === "string") {
        try {
          const outEnv = await this.#runtime.getRecord<JsonObject>(
            ageSys,
            TIMELINE_NODE_OUTPUTS_COLLECTION,
            state.latestOutputRecordId,
          );
          const out = outEnv.data;
          provenanceSummary = {
            sourceAssetId: out.sourceAssetId ?? project.sourceAssetId ?? "",
            sourceSha256: out.sourceSha256 ?? project.sourceSha256 ?? "",
            consentIds: out.consentIds ?? project.consentIds ?? [],
            modelVersion: out.modelVersion ?? "",
            seed: out.seed ?? "",
            replayParametersSha256: out.replayParametersSha256 ?? "",
            promptPolicyVersion: out.promptPolicyVersion ?? "",
            costMinor: out.costMinor ?? 0,
            qualityResultId: out.qualityResultId ?? "",
            traceId: out.traceId ?? "",
            // Never expose blocked output asset references or hashes for download!
            ...(status === "ready"
              ? {
                  outputAssetId: out.outputAssetId ?? "",
                  outputSha256: out.outputSha256 ?? "",
                }
              : {}),
          };
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
            throw error;
          }
        }
      }

      if (status === "ready") {
        readyCount += 1;
        renderedNodes.push({
          nodeId: plannedNode.nodeId ?? `age-${age}`,
          targetAge: age,
          lifeStage: plannedNode.lifeStage ?? "middle_age",
          attempt,
          qualityTier: plannedNode.qualityTier ?? "standard",
          templateVariant: plannedNode.templateVariant ?? "classic",
          compositionStrategy: plannedNode.compositionStrategy ?? "comparable-portrait.v1",
          status: "ready",
          published: true,
          creativeBackcast: plannedNode.creativeBackcast ?? null,
          infantToAdultExtrapolation: plannedNode.infantToAdultExtrapolation ?? false,
          uiCreativeNotice: plannedNode.uiCreativeNotice ?? null,
          aiLabel: B14_ILLUSTRATIVE_BANNER,
          provenance: provenanceSummary,
        });
      } else {
        if (status === "pending") {
          pendingCount += 1;
        } else {
          blockedCount += 1;
        }
        const refunded = state.compensationState === "refund_authorized";
        const canRetry = consentActive && !refunded && status === "blocked_unpublishable" && attempt < B14_MAX_NODE_ATTEMPTS;
        const recommendedRemedy = !consentActive
          ? "none"
          : refunded
            ? "refunded"
            : canRetry
              ? "retry"
              : "refund";
        const remedies = !consentActive
          ? []
          : refunded
            ? ["refund_completed"]
            : canRetry
              ? ["retry", "refund"]
              : ["refund"];

        renderedNodes.push({
          nodeId: plannedNode.nodeId ?? `age-${age}`,
          targetAge: age,
          lifeStage: plannedNode.lifeStage ?? "middle_age",
          attempt,
          qualityTier: plannedNode.qualityTier ?? "standard",
          templateVariant: plannedNode.templateVariant ?? "classic",
          compositionStrategy: plannedNode.compositionStrategy ?? "comparable-portrait.v1",
          status,
          published: false,
          blockReason: state.blockReason ?? null,
          compensationState: state.compensationState ?? "none",
          canRetry,
          recommendedRemedy,
          availableRemedies: remedies,
          creativeBackcast: plannedNode.creativeBackcast ?? null,
          infantToAdultExtrapolation: plannedNode.infantToAdultExtrapolation ?? false,
          uiCreativeNotice: plannedNode.uiCreativeNotice ?? null,
          provenance: provenanceSummary,
        });

        missingNodes.push({
          nodeId: plannedNode.nodeId ?? `age-${age}`,
          targetAge: age,
          lifeStage: plannedNode.lifeStage ?? "middle_age",
          status,
          attempt,
          blockReason: state.blockReason ?? null,
          compensationState: state.compensationState ?? "none",
          recommendedRemedy,
          availableRemedies: remedies,
          retryEndpoint: canRetry ? `/v1/timelines/projects/${projectId}/nodes/redo` : null,
          refundEndpoint:
            consentActive && !refunded && status === "blocked_unpublishable"
              ? `/v1/timelines/projects/${projectId}/remedy`
              : null,
        });
      }
    }

    const totalCount = plannedNodes.length;
    const deliveryState = !consentActive
      ? "consent_withdrawn"
      : readyCount === totalCount
        ? "ready"
        : readyCount > 0 && blockedCount > 0 && pendingCount === 0
          ? "partial_delivery"
          : readyCount > 0 && pendingCount > 0
            ? "in_progress_partial"
            : pendingCount > 0
              ? "pending"
              : "blocked";

    return {
      projectId,
      ownerActorId: project.ownerActorId ?? "",
      sourceAssetId: project.sourceAssetId ?? "",
      sourceSha256: project.sourceSha256 ?? "",
      participantIds: project.participantIds ?? [],
      consentIds: project.consentIds ?? [],
      currentAge: project.currentAge ?? null,
      sourceAgeState: "user_declared_not_age_verification",
      illustrativeBanner: B14_ILLUSTRATIVE_BANNER,
      requiresCreativeExtrapolationBanner: plan.requiresCreativeExtrapolationBanner ?? false,
      compositionStrategy: project.compositionStrategy ?? "comparable-portrait.v1",
      planRevision: project.planRevision ?? 1,
      deliveryState,
      expectedCount: totalCount,
      readyCount,
      blockedCount,
      pendingCount,
      nodes: renderedNodes,
      missingNodes,
      generationPlan: plan,
    };
  }
}
