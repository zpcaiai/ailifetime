import { createHash } from "node:crypto";
import { DomainError } from "@ltm/core";
import type { JsonObject } from "./registry.js";

export const LIFESPAN_AGES = Object.freeze(Array.from({ length: 21 }, (_, index) => index * 5));
export const AGE_PLAN_VERSION = "age-portrait-plan.v1";
export const ILLUSTRATIVE_TIMELINE_BANNER = "AI 示意性年龄变换 / 艺术化模拟（非真实外貌、寿命、健康、财富或职业预测）";

export type AgeLifeStage = "infant" | "child" | "youth" | "middle_age" | "senior";

export function classifyAgeLifeStage(age: number): AgeLifeStage {
  if (!Number.isInteger(age) || age < 0 || age > 100) {
    throw new DomainError("VALIDATION_FAILED", "age must be an integer from zero through 100");
  }
  if (age <= 2) return "infant";
  if (age <= 12) return "child";
  if (age <= 29) return "youth";
  if (age <= 59) return "middle_age";
  return "senior";
}

export interface TimelineNodeOperationInput {
  readonly kind: "redo" | "insert";
  readonly existingPlan: JsonObject;
  readonly targetAge: number;
  readonly attempt?: number;
  readonly qualityTier?: "standard" | "hd";
  readonly templateVariant?: string;
  readonly requestedCompositionStrategy?: string;
  readonly creativeExtrapolationAcknowledged?: boolean;
}

const VALID_COMPOSITION_STRATEGIES = new Set([
  "comparable-portrait.v1",
  "comparable-halfbody.v1",
  "comparable-couple-side-by-side.v1",
]);

const VALID_POLICY_VERSION_RE = /^[a-z0-9][a-z0-9._-]{1,63}\.v\d+$/;
const VALID_TEMPLATE_VARIANT_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;

export function computeReplayParametersSha256(descriptor: JsonObject): string {
  const orderedKeys = Object.keys(descriptor).sort();
  const normalized: Record<string, unknown> = {};
  for (const key of orderedKeys) {
    normalized[key] = descriptor[key];
  }
  return createHash("sha256").update(JSON.stringify(normalized), "utf8").digest("hex");
}

function assertVersionedPolicyTag(version: string, label: string): string {
  if (!VALID_POLICY_VERSION_RE.test(version)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an explicit versioned policy identifier (*.vN)`);
  }
  return version;
}

function buildCreativeNotice(currentAge: number | undefined, targetAge: number): {
  readonly creativeBackcast: boolean | null;
  readonly infantToAdultExtrapolation: boolean;
  readonly requiresCreativeDisclosure: boolean;
  readonly uiCreativeNotice: string | null;
} {
  if (currentAge === undefined) {
    return {
      creativeBackcast: null,
      infantToAdultExtrapolation: false,
      requiresCreativeDisclosure: false,
      uiCreativeNotice: null,
    };
  }
  const creativeBackcast = targetAge < currentAge;
  const infantToAdultExtrapolation = currentAge <= 3 && targetAge >= 18;
  const requiresCreativeDisclosure = creativeBackcast || infantToAdultExtrapolation;
  if (infantToAdultExtrapolation) {
    return {
      creativeBackcast,
      infantToAdultExtrapolation: true,
      requiresCreativeDisclosure: true,
      uiCreativeNotice:
        "AI 示意性年龄变换 · 艺术化创作模拟：婴儿/幼儿期照片回推或外推成年面貌缺乏成年骨骼特征锚点，纯属创意艺术想象，绝非真实成长预测。",
    };
  }
  if (creativeBackcast) {
    return {
      creativeBackcast: true,
      infantToAdultExtrapolation: false,
      requiresCreativeDisclosure: true,
      uiCreativeNotice:
        "AI 示意性年龄变换 · 创意回溯模拟：早于当前年龄的节点为艺术化创作演绎，并非真实历史外貌还原。",
    };
  }
  return {
    creativeBackcast: false,
    infantToAdultExtrapolation: false,
    requiresCreativeDisclosure: false,
    uiCreativeNotice: null,
  };
}

/** A replayable request policy, not evidence that a provider produced or passed an image. */
export function buildAgeGenerationPlan(input: {
  sourceAssetId: string;
  participantIds: readonly string[];
  targetAges: readonly number[];
  seed: string;
  promptPolicyVersion: string;
  currentAge?: number;
  timelineProfile?: string;
  templateId?: string;
  templateVariant?: string;
  compositionStrategy?: string;
  posePolicyVersion?: string;
  backgroundPolicyVersion?: string;
  wardrobePolicyVersion?: string;
  lightingPolicyVersion?: string;
  negativePolicyVersion?: string;
  participantAges?: readonly number[];
  imageQuality?: string;
  enforceExtrapolationDisclosure?: boolean;
  creativeExtrapolationAcknowledged?: boolean;
  freeformPrompt?: unknown;
  prohibitedTraitInference?: unknown;
  nodeOperation?: TimelineNodeOperationInput;
}): JsonObject {
  if (input.freeformPrompt !== undefined) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "FREEFORM_PROMPT_FORBIDDEN: generation plans must use versioned policy descriptors rather than non-replayable free-text prompts",
    );
  }
  if (input.prohibitedTraitInference !== undefined) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "BIOMETRIC_TRAIT_INFERENCE_FORBIDDEN: facial inputs must never infer lifespan, disease, occupation, wealth, or personality",
    );
  }
  if (input.nodeOperation !== undefined) {
    return extendTimelinePlanWithNodeOperation(input.nodeOperation);
  }

  const profile = input.timelineProfile;
  const short = profile === "lifespan-11-v1" || profile === "lifespan-11-couple-v1";
  const lifespanAges = short ? Array.from({length:11},(_,i)=>i*10) : LIFESPAN_AGES;
  const couple = profile === "lifespan-11-couple-v1" || profile === "lifespan-21-couple-v1" || profile === "single-age-couple-v1";
  const singleAge = profile === "single-age-v1" || profile === "single-age-couple-v1";
  if (profile !== undefined && !["lifespan-11-v1","lifespan-11-couple-v1","lifespan-21-v1", "lifespan-21-couple-v1", "single-age-v1", "single-age-couple-v1"].includes(profile)) {
    throw new DomainError("VALIDATION_FAILED", "unknown timeline profile");
  }
  if (input.imageQuality !== undefined && input.imageQuality !== "standard" && input.imageQuality !== "hd") throw new DomainError("VALIDATION_FAILED","unknown image quality");
  if (input.targetAges.length < 1 || input.targetAges.length > 101 || new Set(input.targetAges).size !== input.targetAges.length ||
      input.targetAges.some(age => !Number.isInteger(age) || age < 0 || age > 100)) throw new DomainError("VALIDATION_FAILED", "timeline profile target ages must be unique integer ages from zero through 100");
  if (input.currentAge !== undefined && (!Number.isInteger(input.currentAge) || input.currentAge < 0 || input.currentAge > 100)) {
    throw new DomainError("VALIDATION_FAILED", "currentAge must be an integer from zero through 100");
  }
  if (singleAge && (input.targetAges.length !== 1 || input.currentAge === undefined || input.participantIds.length !== (couple ? 2 : 1))) {
    throw new DomainError("VALIDATION_FAILED", "single-age profile requires one age node and the exact participant count with currentAge");
  }
  if (couple && (input.participantIds.length !== 2 || new Set(input.participantIds).size !== 2 ||
      !Array.isArray(input.participantAges) || input.participantAges.length !== 2 ||
      input.participantAges.some(age => !Number.isInteger(age) || age < 0 || age > 100) || input.participantAges[0] !== input.currentAge ||
      (!singleAge && (input.targetAges.length !== lifespanAges.length || input.targetAges.some((age, i) => age !== lifespanAges[i]))))) {
    throw new DomainError("VALIDATION_FAILED", "couple profile requires two distinct participants and their ordered source ages; lifespan ages must match the exact profile");
  }
  if (!couple && input.participantAges !== undefined) throw new DomainError("VALIDATION_FAILED", "participantAges requires an explicit couple profile");
  if ((input.timelineProfile === "lifespan-21-v1" || input.timelineProfile === "lifespan-11-v1") &&
      (input.participantIds.length !== 1 || input.currentAge === undefined ||
       input.targetAges.length !== lifespanAges.length ||
       input.targetAges.some((age, index) => age !== lifespanAges[index]))) {
    throw new DomainError("VALIDATION_FAILED", "lifespan profile requires one participant, currentAge and exact ordered ages0..100");
  }

  const defaultCompositionStrategy = couple ? "comparable-couple-side-by-side.v1" : "comparable-portrait.v1";
  const compositionStrategy = input.compositionStrategy ?? defaultCompositionStrategy;
  if (!VALID_COMPOSITION_STRATEGIES.has(compositionStrategy)) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported compositionStrategy '${compositionStrategy}'`);
  }
  const templateId = input.templateId ?? "timeline-classic-v1";
  const templateVariant = input.templateVariant ?? "classic";
  if (!VALID_TEMPLATE_VARIANT_RE.test(templateVariant)) {
    throw new DomainError("VALIDATION_FAILED", "templateVariant must be a canonical slug");
  }

  const posePolicyVersion = assertVersionedPolicyTag(input.posePolicyVersion ?? "neutral-eye-level.v1", "posePolicyVersion");
  const backgroundPolicyVersion = assertVersionedPolicyTag(input.backgroundPolicyVersion ?? "plain-neutral-studio.v1", "backgroundPolicyVersion");
  const wardrobePolicyVersion = assertVersionedPolicyTag(input.wardrobePolicyVersion ?? "age-appropriate-plain.v1", "wardrobePolicyVersion");
  const lightingPolicyVersion = assertVersionedPolicyTag(input.lightingPolicyVersion ?? "soft-photographic.v1", "lightingPolicyVersion");
  const negativePolicyVersion = assertVersionedPolicyTag(input.negativePolicyVersion ?? "photographic-defects.v1", "negativePolicyVersion");
  const identityPolicyVersion = "original-reference.v1";
  const qualityTier = (input.imageQuality ?? "standard") as "standard" | "hd";

  const notices = input.targetAges.map((targetAge) => buildCreativeNotice(input.currentAge, targetAge));
  const hasInfantToAdult = notices.some((n) => n.infantToAdultExtrapolation);
  const hasCreativeBackcast = notices.some((n) => n.creativeBackcast === true);
  if (input.enforceExtrapolationDisclosure === true && (hasInfantToAdult || hasCreativeBackcast) && input.creativeExtrapolationAcknowledged !== true) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      hasInfantToAdult
        ? "INFANT_TO_ADULT_CREATIVE_DISCLOSURE_REQUIRED: extrapolating an infant/toddler photo (age <= 3) to adult nodes requires explicit UI creative-simulation acknowledgement"
        : "CREATIVE_BACKCAST_DISCLOSURE_REQUIRED: backcasting earlier than currentAge requires explicit UI creative-simulation acknowledgement",
    );
  }

  return {
    schemaVersion: AGE_PLAN_VERSION,
    profile: input.timelineProfile ?? "custom",
    sourceAssetId: input.sourceAssetId,
    participantIds: [...input.participantIds],
    ...(couple ? { subjectMode: "couple", participantAges: [...input.participantAges!],
      participantReferences: input.participantIds.map((participantId, index) => ({ participantId, position: index === 0 ? "left" : "right", sourceAge: input.participantAges![index]!, mappingState: "must_match_verified_source_mapping" })) } : {}),
    currentAge: input.currentAge ?? null,
    currentLifeStage: input.currentAge === undefined ? null : classifyAgeLifeStage(input.currentAge),
    sourceAgeState: input.currentAge === undefined ? "not_provided" : "user_declared_not_age_verification",
    expectedImageCount: input.targetAges.length,
    ...(input.imageQuality === undefined ? {} : {imageQuality:input.imageQuality,imageWidth:input.imageQuality === "standard" ? 1536 : 2048,imageHeight:input.imageQuality === "standard" ? 1536 : 2048,retentionDays:30}),
    promptPolicyVersion: input.promptPolicyVersion,
    templateId,
    templateVariant,
    compositionStrategy,
    illustrativeLabel: true,
    illustrativeBanner: ILLUSTRATIVE_TIMELINE_BANNER,
    requiresCreativeExtrapolationBanner: hasInfantToAdult || hasCreativeBackcast,
    creativeExtrapolationAcknowledged: input.creativeExtrapolationAcknowledged === true,
    identityPolicy: {
      version: identityPolicyVersion,
      anchor: "original_source_for_every_node",
      instruction: couple ? "Preserve BOTH original people separately, with the verified participant-to-face mapping and stable left/right positions. Never merge, swap, replace or beautify away either identity. Apply the target age separately to both people, anchored to the original source at every node." : "Preserve the reference person's distinctive facial traits and visible skin tone. Adapt facial proportions plausibly to the target age. Do not substitute a generic face or beautify away identifying traits.",
    },
    posePolicy: {
      version: posePolicyVersion,
      descriptor: "neutral_front_facing_eye_level",
      instruction: "neutral expression, eye-level camera",
    },
    backgroundPolicy: {
      version: backgroundPolicyVersion,
      descriptor: "consistent_plain_neutral_background",
      instruction: "consistent plain neutral background",
    },
    attirePolicy: {
      version: wardrobePolicyVersion,
      descriptor: "plain_age_appropriate_modest_attire",
      instruction: "plain age-appropriate clothing",
    },
    wardrobePolicyVersion,
    lightingPolicy: {
      version: lightingPolicyVersion,
      descriptor: "consistent_soft_key_light",
      instruction: "consistent soft photographic light",
    },
    compositionPolicy: {
      version: compositionStrategy,
      framing: couple ? "two front-facing people side by side in one comparable portrait, keeping both original faces visible and their positions stable" : "single front-facing head-and-shoulders portrait",
      pose: "neutral expression, eye-level camera",
      background: "consistent plain neutral background",
      lighting: "consistent soft photographic light",
      wardrobe: "plain age-appropriate clothing",
      ...(couple ? { interaction: "neutral age-appropriate portrait only; no romantic or sexualized posing, especially for infant, child or adolescent targets" } : {}),
    },
    negativePolicy: {
      version: negativePolicyVersion,
      instruction: "Avoid plastic skin, beauty filters, cartoon style, exaggerated wrinkles, distorted eyes or teeth, extra features, demographic gender/ethnicity drift, real public-figure lookalikes, and changes to the subject's identity. Retain natural age-appropriate skin texture.",
    },
    nodes: input.targetAges.map((targetAge, idx) => {
      const notice = notices[idx]!;
      const nodeSeed = createHash("sha256").update(JSON.stringify([
        AGE_PLAN_VERSION, input.sourceAssetId, input.participantIds, input.seed, input.promptPolicyVersion,
        templateId, targetAge,
        ...(couple ? [profile, input.participantAges] : []),
        ...(input.imageQuality === undefined ? [] : [input.imageQuality]),
        ...(input.templateVariant === undefined ? [] : [input.templateVariant]),
      ])).digest("hex");
      const replayParametersSha256 = computeReplayParametersSha256({
        schemaVersion: AGE_PLAN_VERSION,
        sourceAssetId: input.sourceAssetId,
        participantIds: [...input.participantIds],
        targetAge,
        attempt: 1,
        seed: nodeSeed,
        promptPolicyVersion: input.promptPolicyVersion,
        templateId,
        templateVariant,
        qualityTier,
        compositionStrategy,
        identityPolicyVersion,
        posePolicyVersion,
        backgroundPolicyVersion,
        wardrobePolicyVersion,
        lightingPolicyVersion,
        negativePolicyVersion,
      });
      return {
        nodeId: `age-${targetAge}`,
        targetAge,
        lifeStage: classifyAgeLifeStage(targetAge),
        sourceAssetId: input.sourceAssetId,
        attempt: 1,
        qualityTier,
        templateVariant,
        compositionStrategy,
        seed: nodeSeed,
        replayParametersSha256,
        ageInstruction: ageInstruction(targetAge),
        creativeBackcast: notice.creativeBackcast,
        infantToAdultExtrapolation: notice.infantToAdultExtrapolation,
        uiCreativeNotice: notice.uiCreativeNotice,
        ...(couple ? { participantTargets: input.participantIds.map((participantId, index) => ({ participantId, position: index === 0 ? "left" : "right", targetAge, sourceAge: input.participantAges![index]!, creativeBackcast: targetAge < input.participantAges![index]! })) } : {}),
        requiredQualityDimensions: ["identity", "ageRange", "facialDrift", "pose", "artifacts", "clarity", "background", "handsTeethEyes", "photorealism"],
      };
    }),
  };
}

/**
 * B14-R03: Single-node redo or node insertion on an existing timeline plan while enforcing
 * immutable comparable compositionStrategy across the project.
 */
export function extendTimelinePlanWithNodeOperation(op: TimelineNodeOperationInput): JsonObject {
  const existing = op.existingPlan;
  const lockedStrategy = typeof existing.compositionStrategy === "string"
    ? existing.compositionStrategy
    : String((existing.compositionPolicy as JsonObject | undefined)?.version ?? "comparable-portrait.v1");
  if (op.requestedCompositionStrategy !== undefined && op.requestedCompositionStrategy !== lockedStrategy) {
    throw new DomainError(
      "VERSION_CONFLICT",
      `COMPOSITION_STRATEGY_IMMUTABLE: project compositionStrategy is locked to '${lockedStrategy}' for cross-age comparability`,
    );
  }
  if (!Number.isInteger(op.targetAge) || op.targetAge < 0 || op.targetAge > 100) {
    throw new DomainError("VALIDATION_FAILED", "targetAge must be an integer in 0..100");
  }
  const qualityTier = op.qualityTier ?? (existing.imageQuality === "hd" ? "hd" : "standard");
  if (qualityTier !== "standard" && qualityTier !== "hd") {
    throw new DomainError("VALIDATION_FAILED", "qualityTier must be standard or hd");
  }
  const templateVariant = op.templateVariant ?? String(existing.templateVariant ?? "classic");
  if (!VALID_TEMPLATE_VARIANT_RE.test(templateVariant)) {
    throw new DomainError("VALIDATION_FAILED", "templateVariant must be a canonical slug");
  }

  const currentAge = typeof existing.currentAge === "number" ? existing.currentAge : undefined;
  const notice = buildCreativeNotice(currentAge, op.targetAge);
  const previouslyAcked = existing.creativeExtrapolationAcknowledged === true;
  if (notice.requiresCreativeDisclosure && !previouslyAcked && op.creativeExtrapolationAcknowledged !== true) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      notice.infantToAdultExtrapolation
        ? "INFANT_TO_ADULT_CREATIVE_DISCLOSURE_REQUIRED: extrapolating an infant/toddler photo to an adult node requires explicit creative acknowledgement"
        : "CREATIVE_BACKCAST_DISCLOSURE_REQUIRED: inserting or redoing a backcast node requires explicit creative acknowledgement",
    );
  }

  const sourceAssetId = String(existing.sourceAssetId);
  const participantIds = Array.isArray(existing.participantIds) ? (existing.participantIds as string[]) : [];
  const promptPolicyVersion = String(existing.promptPolicyVersion ?? "prompt-v1");
  const templateId = String(existing.templateId ?? "timeline-classic-v1");
  const identityPolicyVersion = String((existing.identityPolicy as JsonObject | undefined)?.version ?? "original-reference.v1");
  const posePolicyVersion = String((existing.posePolicy as JsonObject | undefined)?.version ?? "neutral-eye-level.v1");
  const backgroundPolicyVersion = String((existing.backgroundPolicy as JsonObject | undefined)?.version ?? "plain-neutral-studio.v1");
  const wardrobePolicyVersion = String(
    typeof existing.wardrobePolicyVersion === "string"
      ? existing.wardrobePolicyVersion
      : (existing.attirePolicy as JsonObject | undefined)?.version ?? "age-appropriate-plain.v1",
  );
  const lightingPolicyVersion = String((existing.lightingPolicy as JsonObject | undefined)?.version ?? "soft-photographic.v1");
  const negativePolicyVersion = String((existing.negativePolicy as JsonObject | undefined)?.version ?? "photographic-defects.v1");

  const existingNodes = Array.isArray(existing.nodes) ? (existing.nodes as JsonObject[]) : [];
  const matchIdx = existingNodes.findIndex((n) => n.targetAge === op.targetAge);

  if (op.kind === "redo") {
    if (matchIdx === -1) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Cannot redo missing age node '${op.targetAge}'`);
    }
    const priorNode = existingNodes[matchIdx]!;
    const priorAttempt = typeof priorNode.attempt === "number" ? priorNode.attempt : 1;
    const nextAttempt = op.attempt ?? priorAttempt + 1;
    if (!Number.isInteger(nextAttempt) || nextAttempt <= priorAttempt || nextAttempt > 10) {
      throw new DomainError("VALIDATION_FAILED", `redo attempt must strictly exceed prior attempt ${priorAttempt} (max 10)`);
    }
    const nextSeed = createHash("sha256")
      .update(
        JSON.stringify([
          AGE_PLAN_VERSION,
          "redo",
          sourceAssetId,
          participantIds,
          priorNode.seed,
          op.targetAge,
          nextAttempt,
          qualityTier,
          templateVariant,
          lockedStrategy,
        ]),
      )
      .digest("hex");
    const replayParametersSha256 = computeReplayParametersSha256({
      schemaVersion: AGE_PLAN_VERSION,
      sourceAssetId,
      participantIds,
      targetAge: op.targetAge,
      attempt: nextAttempt,
      seed: nextSeed,
      promptPolicyVersion,
      templateId,
      templateVariant,
      qualityTier,
      compositionStrategy: lockedStrategy,
      identityPolicyVersion,
      posePolicyVersion,
      backgroundPolicyVersion,
      wardrobePolicyVersion,
      lightingPolicyVersion,
      negativePolicyVersion,
    });
    const updatedNode: JsonObject = {
      ...priorNode,
      attempt: nextAttempt,
      qualityTier,
      templateVariant,
      compositionStrategy: lockedStrategy,
      seed: nextSeed,
      replayParametersSha256,
      creativeBackcast: notice.creativeBackcast,
      infantToAdultExtrapolation: notice.infantToAdultExtrapolation,
      uiCreativeNotice: notice.uiCreativeNotice,
    };
    const nextNodes = existingNodes.map((n, idx) => (idx === matchIdx ? updatedNode : n));
    return {
      ...existing,
      compositionStrategy: lockedStrategy,
      creativeExtrapolationAcknowledged: previouslyAcked || op.creativeExtrapolationAcknowledged === true,
      requiresCreativeExtrapolationBanner:
        Boolean(existing.requiresCreativeExtrapolationBanner) || notice.requiresCreativeDisclosure,
      nodes: nextNodes,
    };
  }

  // op.kind === "insert"
  if (matchIdx !== -1) {
    throw new DomainError("VERSION_CONFLICT", `Age node '${op.targetAge}' already exists in timeline plan`);
  }
  const insertSeed = createHash("sha256")
    .update(
      JSON.stringify([
        AGE_PLAN_VERSION,
        "insert",
        sourceAssetId,
        participantIds,
        promptPolicyVersion,
        templateId,
        templateVariant,
        qualityTier,
        lockedStrategy,
        op.targetAge,
      ]),
    )
    .digest("hex");
  const replayParametersSha256 = computeReplayParametersSha256({
    schemaVersion: AGE_PLAN_VERSION,
    sourceAssetId,
    participantIds,
    targetAge: op.targetAge,
    attempt: 1,
    seed: insertSeed,
    promptPolicyVersion,
    templateId,
    templateVariant,
    qualityTier,
    compositionStrategy: lockedStrategy,
    identityPolicyVersion,
    posePolicyVersion,
    backgroundPolicyVersion,
    wardrobePolicyVersion,
    lightingPolicyVersion,
    negativePolicyVersion,
  });
  const insertedNode: JsonObject = {
    nodeId: `age-${op.targetAge}`,
    targetAge: op.targetAge,
    lifeStage: classifyAgeLifeStage(op.targetAge),
    sourceAssetId,
    attempt: 1,
    qualityTier,
    templateVariant,
    compositionStrategy: lockedStrategy,
    seed: insertSeed,
    replayParametersSha256,
    ageInstruction: ageInstruction(op.targetAge),
    creativeBackcast: notice.creativeBackcast,
    infantToAdultExtrapolation: notice.infantToAdultExtrapolation,
    uiCreativeNotice: notice.uiCreativeNotice,
    requiredQualityDimensions: [
      "identity",
      "ageRange",
      "facialDrift",
      "pose",
      "artifacts",
      "clarity",
      "background",
      "handsTeethEyes",
      "photorealism",
    ],
  };
  const nextNodes = [...existingNodes, insertedNode].sort(
    (a, b) => Number(a.targetAge) - Number(b.targetAge),
  );
  return {
    ...existing,
    profile: "custom",
    expectedImageCount: nextNodes.length,
    compositionStrategy: lockedStrategy,
    creativeExtrapolationAcknowledged: previouslyAcked || op.creativeExtrapolationAcknowledged === true,
    requiresCreativeExtrapolationBanner:
      Boolean(existing.requiresCreativeExtrapolationBanner) || notice.requiresCreativeDisclosure,
    nodes: nextNodes,
  };
}

function ageInstruction(age: number): string {
  if (age === 0) return "Newborn infant: infant craniofacial proportions, soft tissue and fine hair; a creative identity interpretation, not a reconstruction of the person's actual infancy.";
  if (age < 15) return `Age ${age}: age-appropriate childhood facial proportions and dentition; do not use a shrunken adult face.`;
  if (age < 25) return `Age ${age}: age-appropriate adolescent or young-adult facial development and natural skin texture.`;
  if (age < 50) return `Age ${age}: mature facial proportions with subtle plausible soft-tissue and skin changes; preserve individual traits.`;
  if (age < 75) return `Age ${age}: plausible skin texture, soft-tissue aging and hair changes; do not age the face only by adding wrinkles.`;
  return `Age ${age}: plausible advanced aging in facial volume, skin, eyelids and hair while preserving identity; avoid caricature. This is an artistic simulation, not a forecast.`;
}
