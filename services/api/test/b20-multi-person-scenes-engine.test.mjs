import assert from "node:assert/strict";
import test from "node:test";
import { DomainError } from "@ltm/core";
import {
  b20Sha256,
  buildAndVerifyB20SingleSlotLocalRedo,
  buildB20IllustrativeArtisticLabel,
  evaluateB20MultiPersonQualityGate,
  evaluateB20PublicShowcaseEligibility,
  validateAndNormalizeB20ParticipantSlots,
  validateB20ChannelTemplateCompliance,
  validateB20RelationshipAndMinorSafetyBoundaries,
} from "../dist/b20-multi-person-scenes-engine.js";

function makeDigest(seed) {
  return b20Sha256(seed);
}

test("B20-R01 + B20-R02 + Constraints 1 & 2: independent participant anchors & disjoint slots, 5 AI-labeled archetypes, relationship meaning integrity, and child-growth sexualization/career/marriage firewall", () => {
  const slots3Gen = validateAndNormalizeB20ParticipantSlots(
    [
      {
        slotId: "slot_grandma",
        participantId: "part_grandma",
        identityAnchorId: "anc_grandma",
        identityAnchorDigestSha256: makeDigest("emb-grandma"),
        sourceAgeYears: 72,
        targetAges: [60, 75],
        generationalRole: "grandparent_generation",
        poseTag: "seated_portrait",
        wardrobeOrStylingNote: "传统家庭针织开衫",
        outputSlotBox: { x: 0.08, y: 0.15, width: 0.24, height: 0.65, depthLayer: 0 },
      },
      {
        slotId: "slot_mom",
        participantId: "part_mom",
        identityAnchorId: "anc_mom",
        identityAnchorDigestSha256: makeDigest("emb-mom"),
        sourceAgeYears: 42,
        targetAges: [35, 50],
        generationalRole: "parent_generation",
        poseTag: "arm_around_shoulder",
        wardrobeOrStylingNote: "简约休闲衬衫",
        outputSlotBox: { x: 0.38, y: 0.12, width: 0.24, height: 0.7, depthLayer: 0 },
      },
      {
        slotId: "slot_kid",
        participantId: "part_kid",
        identityAnchorId: "anc_kid",
        identityAnchorDigestSha256: makeDigest("emb-kid"),
        isMinor: true,
        sourceAgeYears: 9,
        targetAges: [9, 16],
        generationalRole: "child_generation",
        poseTag: "standing_neutral",
        wardrobeOrStylingNote: "校园运动卫衣",
        outputSlotBox: { x: 0.68, y: 0.25, width: 0.22, height: 0.55, depthLayer: 0 },
      },
    ],
    "three_generation_timeline",
  );

  assert.equal(slots3Gen.length, 3);
  const aiLabel = buildB20IllustrativeArtisticLabel({
    archetype: "three_generation_timeline",
    sceneId: "scene_3gen_01",
    revisionNumber: 1,
    slots: slots3Gen,
  });
  assert.equal(aiLabel.isIllustrativeArtisticSimulation, true);
  assert.equal(aiLabel.isPredictiveOfRealAppearanceHealthLongevityOrDestiny, false);
  assert.match(aiLabel.badgeZh, /AI 艺术合成/);

  // Shared/blended identity anchor across two distinct slots is rejected!
  assert.throws(
    () =>
      validateAndNormalizeB20ParticipantSlots(
        [
          {
            slotId: "s1",
            participantId: "p1",
            identityAnchorId: "anc_shared",
            identityAnchorDigestSha256: makeDigest("same-emb"),
            sourceAgeYears: 30,
            targetAges: [60],
            outputSlotBox: { x: 0.1, y: 0.1, width: 0.3, height: 0.6, depthLayer: 0 },
          },
          {
            slotId: "s2",
            participantId: "p2",
            identityAnchorId: "anc_other",
            identityAnchorDigestSha256: makeDigest("same-emb"),
            sourceAgeYears: 32,
            targetAges: [62],
            outputSlotBox: { x: 0.5, y: 0.1, width: 0.3, height: 0.6, depthLayer: 0 },
          },
        ],
        "aging_together",
      ),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "SHARED_OR_BLENDED_IDENTITY_ANCHOR_FORBIDDEN",
  );

  // Overlapping face slot boxes risking face fusion are rejected!
  assert.throws(
    () =>
      validateAndNormalizeB20ParticipantSlots(
        [
          {
            slotId: "s1",
            participantId: "p1",
            identityAnchorId: "anc_1",
            identityAnchorDigestSha256: makeDigest("emb-1"),
            sourceAgeYears: 30,
            targetAges: [60],
            outputSlotBox: { x: 0.2, y: 0.1, width: 0.3, height: 0.6, depthLayer: 0 },
          },
          {
            slotId: "s2",
            participantId: "p2",
            identityAnchorId: "anc_2",
            identityAnchorDigestSha256: makeDigest("emb-2"),
            sourceAgeYears: 32,
            targetAges: [62],
            outputSlotBox: { x: 0.22, y: 0.12, width: 0.3, height: 0.6, depthLayer: 0 },
          },
        ],
        "aging_together",
      ),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "OUTPUT_SLOT_FACE_FUSION_OVERLAP_FORBIDDEN",
  );

  // Negative Case 2 (setup gate): 3-generation scene missing 1 generation / < 3 members is rejected!
  assert.throws(
    () =>
      validateAndNormalizeB20ParticipantSlots(
        [slots3Gen[0], slots3Gen[1]],
        "three_generation_timeline",
      ),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "THREE_GENERATION_MEMBER_MISSING",
  );

  // Constraint 1: Altering B19 declared parent/child relationship into spouse_partner is blocked!
  assert.throws(
    () =>
      validateB20RelationshipAndMinorSafetyBoundaries({
        archetype: "cross_time_reunion_portrait",
        sceneTitle: "家庭合影",
        sceneNarrativeNote: "纪念相册",
        slots: [slots3Gen[0], slots3Gen[1]],
        declaredRelationshipsRaw: [
          {
            participantAId: "part_grandma",
            participantBId: "part_mom",
            relationship: "spouse_partner",
          },
        ],
        authoritativeB19Edges: [
          {
            fromParticipantId: "part_grandma",
            toParticipantId: "part_mom",
            relationshipType: "parent",
            status: "active_confirmed",
          },
        ],
      }),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "DECLARED_RELATIONSHIP_MEANING_ALTERED_FORBIDDEN",
  );

  // Constraint 2: Sexualization, deterministic career prediction, and marriage implication on child growth are ALL blocked!
  for (const [badNote, expectedReason] of [
    ["性感火辣成人妆造型", "MINOR_SEXUALIZATION_OR_ADULTIFICATION_FORBIDDEN"],
    ["注定成为医生和亿万富翁的未来预测", "MINOR_DETERMINISTIC_CAREER_PREDICTION_FORBIDDEN"],
    ["未来婚礼婚纱照与命中注定配偶", "MINOR_MARRIAGE_OR_ROMANTIC_IMPLICATION_FORBIDDEN"],
  ]) {
    assert.throws(
      () =>
        validateB20RelationshipAndMinorSafetyBoundaries({
          archetype: "child_growth",
          sceneTitle: "成长时间轴",
          sceneNarrativeNote: badNote,
          slots: [slots3Gen[1], slots3Gen[2]],
          declaredRelationshipsRaw: [
            {
              participantAId: "part_mom",
              participantBId: "part_kid",
              relationship: "parent_child",
            },
          ],
        }),
      (err) => err instanceof DomainError && err.details?.reasonCode === expectedReason,
    );
  }
});

test("B20-R03 + Negative Cases 1 & 2 + B20-R04 + B20-R05: 6-axis multi-person quality gate (swapped similar faces & missing 3rd-gen member), single-slot local redo untouched-member immutability, and channel template lock & showcase consent", () => {
  const slots = validateAndNormalizeB20ParticipantSlots(
    [
      {
        slotId: "slot_grandpa",
        participantId: "part_grandpa",
        identityAnchorId: "anc_grandpa",
        identityAnchorDigestSha256: makeDigest("emb-grandpa"),
        sourceAgeYears: 74,
        targetAges: [74],
        generationalRole: "grandparent_generation",
        outputSlotBox: { x: 0.05, y: 0.1, width: 0.25, height: 0.7, depthLayer: 0 },
      },
      {
        slotId: "slot_dad",
        participantId: "part_dad",
        identityAnchorId: "anc_dad",
        identityAnchorDigestSha256: makeDigest("emb-dad"),
        sourceAgeYears: 44,
        targetAges: [44],
        generationalRole: "parent_generation",
        outputSlotBox: { x: 0.37, y: 0.1, width: 0.25, height: 0.7, depthLayer: 0 },
      },
      {
        slotId: "slot_son",
        participantId: "part_son",
        identityAnchorId: "anc_son",
        identityAnchorDigestSha256: makeDigest("emb-son"),
        sourceAgeYears: 20,
        targetAges: [20],
        generationalRole: "child_generation",
        outputSlotBox: { x: 0.69, y: 0.12, width: 0.25, height: 0.68, depthLayer: 0 },
      },
    ],
    "three_generation_timeline",
  );

  // Happy-path 6-axis quality report passes
  const passQuality = evaluateB20MultiPersonQualityGate({
    expectedSlots: slots,
    archetype: "three_generation_timeline",
    detectedPersonCount: 3,
    slotMeasurements: [
      {
        slotId: "slot_grandpa",
        detectedParticipantAnchorId: "anc_grandpa",
        selfAnchorSimilarity: 0.93,
        crossAnchorSimilarities: { part_dad: 0.58, part_son: 0.49 },
        faceBlendRatio: 0.04,
        targetAgeYears: 74,
        estimatedAgeYears: 73,
        faceOcclusionRatio: 0.05,
        bodyOcclusionRatio: 0.15,
      },
      {
        slotId: "slot_dad",
        detectedParticipantAnchorId: "anc_dad",
        selfAnchorSimilarity: 0.92,
        crossAnchorSimilarities: { part_grandpa: 0.61, part_son: 0.64 },
        faceBlendRatio: 0.05,
        targetAgeYears: 44,
        estimatedAgeYears: 45,
        faceOcclusionRatio: 0.04,
        bodyOcclusionRatio: 0.12,
      },
      {
        slotId: "slot_son",
        detectedParticipantAnchorId: "anc_son",
        selfAnchorSimilarity: 0.94,
        crossAnchorSimilarities: { part_grandpa: 0.51, part_dad: 0.63 },
        faceBlendRatio: 0.03,
        targetAgeYears: 20,
        estimatedAgeYears: 21,
        faceOcclusionRatio: 0.03,
        bodyOcclusionRatio: 0.1,
      },
    ],
    handInteractionScore: 0.91,
    anatomicalHandFusionDetected: false,
    heightProportionScore: 0.92,
    relativeHeightOrderConsistent: true,
    relationshipPoseScore: 0.94,
    poseMatchesDeclaredRelationship: true,
    b15ClarityScore: 0.9,
    b15ArtifactsScore: 0.91,
    b15AestheticScore: 0.89,
  });
  assert.equal(passQuality.passed, true);

  // Negative Case 1: Two similar faces (dad & son) swapped across slots -> PARTICIPANT_FACE_SWAP_DETECTED!
  const swappedFaces = evaluateB20MultiPersonQualityGate({
    expectedSlots: slots,
    archetype: "three_generation_timeline",
    detectedPersonCount: 3,
    slotMeasurements: [
      {
        slotId: "slot_grandpa",
        detectedParticipantAnchorId: "anc_grandpa",
        selfAnchorSimilarity: 0.93,
        crossAnchorSimilarities: { part_dad: 0.55, part_son: 0.48 },
        faceBlendRatio: 0.04,
        targetAgeYears: 74,
        estimatedAgeYears: 74,
        faceOcclusionRatio: 0.05,
        bodyOcclusionRatio: 0.15,
      },
      {
        slotId: "slot_dad",
        detectedParticipantAnchorId: "anc_son",
        selfAnchorSimilarity: 0.72,
        crossAnchorSimilarities: { part_son: 0.91, part_grandpa: 0.52 },
        faceBlendRatio: 0.06,
        targetAgeYears: 44,
        estimatedAgeYears: 21,
        faceOcclusionRatio: 0.05,
        bodyOcclusionRatio: 0.12,
      },
      {
        slotId: "slot_son",
        detectedParticipantAnchorId: "anc_dad",
        selfAnchorSimilarity: 0.71,
        crossAnchorSimilarities: { part_dad: 0.9, part_grandpa: 0.5 },
        faceBlendRatio: 0.06,
        targetAgeYears: 20,
        estimatedAgeYears: 44,
        faceOcclusionRatio: 0.04,
        bodyOcclusionRatio: 0.1,
      },
    ],
    handInteractionScore: 0.9,
    anatomicalHandFusionDetected: false,
    heightProportionScore: 0.9,
    relativeHeightOrderConsistent: true,
    relationshipPoseScore: 0.9,
    poseMatchesDeclaredRelationship: true,
    b15ClarityScore: 0.9,
    b15ArtifactsScore: 0.9,
    b15AestheticScore: 0.9,
  });
  assert.equal(swappedFaces.passed, false);
  assert.ok(swappedFaces.failedChecks.includes("PARTICIPANT_FACE_SWAP_DETECTED"));

  // Negative Case 2: Three-generation rendered scene drops 1 person (detectedPersonCount = 2) -> PERSON_COUNT_MISMATCH_MISSING_MEMBER!
  const missingThirdGen = evaluateB20MultiPersonQualityGate({
    expectedSlots: slots,
    archetype: "three_generation_timeline",
    detectedPersonCount: 2,
    slotMeasurements: [
      {
        slotId: "slot_grandpa",
        selfAnchorSimilarity: 0.93,
        crossAnchorSimilarities: { part_dad: 0.55 },
        faceBlendRatio: 0.04,
        targetAgeYears: 74,
        estimatedAgeYears: 74,
        faceOcclusionRatio: 0.05,
        bodyOcclusionRatio: 0.15,
      },
      {
        slotId: "slot_dad",
        selfAnchorSimilarity: 0.92,
        crossAnchorSimilarities: { part_grandpa: 0.55 },
        faceBlendRatio: 0.04,
        targetAgeYears: 44,
        estimatedAgeYears: 44,
        faceOcclusionRatio: 0.04,
        bodyOcclusionRatio: 0.12,
      },
    ],
    handInteractionScore: 0.9,
    anatomicalHandFusionDetected: false,
    heightProportionScore: 0.9,
    relativeHeightOrderConsistent: true,
    relationshipPoseScore: 0.9,
    poseMatchesDeclaredRelationship: true,
    b15ClarityScore: 0.9,
    b15ArtifactsScore: 0.9,
    b15AestheticScore: 0.9,
  });
  assert.equal(missingThirdGen.passed, false);
  assert.equal(missingThirdGen.primaryReasonCode, "PERSON_COUNT_MISMATCH_MISSING_MEMBER");

  // B20-R04: Single-person local redo updates ONLY slot_dad while slot_grandpa & slot_son preserve byte-identical digests!
  const redoRes = buildAndVerifyB20SingleSlotLocalRedo({
    parentSlots: slots,
    targetSlotId: "slot_dad",
    updatedTargetAges: [50],
    updatedWardrobeOrStylingNote: "深蓝家庭西装外套",
    withdrawnParticipantIds: new Set(),
  });
  assert.equal(redoRes.untouchedParticipantDigestsPreserved, true);
  assert.equal(redoRes.nextSlots[0].slotOutputSha256, slots[0].slotOutputSha256);
  assert.equal(redoRes.nextSlots[2].slotOutputSha256, slots[2].slotOutputSha256);
  assert.notEqual(redoRes.nextSlots[1].slotOutputSha256, slots[1].slotOutputSha256);

  // If any member withdrew, local redo fails closed with CONSENT_WITHDRAWN
  assert.throws(
    () =>
      buildAndVerifyB20SingleSlotLocalRedo({
        parentSlots: slots,
        targetSlotId: "slot_dad",
        updatedTargetAges: [52],
        withdrawnParticipantIds: new Set(["part_grandpa"]),
      }),
    (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
  );

  // B20-R05: Channel template locks composition & brand, blocks auto-showcase, and requires every adult member's separate showcase consent!
  const tpl = {
    templateId: "tpl_studio_3gen_classic",
    channelId: "photo_studio",
    partnerId: "partner_golden_studio",
    title: "经典三代同堂影楼联名构图",
    allowedArchetypes: ["three_generation_timeline"],
    compositionPresetId: "comp_3gen_triad_locked_v1",
    lockComposition: true,
    brandWatermarkId: "brand_golden_studio_wm_v1",
    lockBrandWatermark: true,
    minParticipants: 3,
    maxParticipants: 6,
    defaultPublicShowcaseAllowed: false,
  };
  assert.throws(
    () =>
      validateB20ChannelTemplateCompliance({
        template: tpl,
        archetype: "three_generation_timeline",
        participantCount: 3,
        requestedCompositionPresetId: "comp_tampered_override",
        requestedBrandWatermarkId: null,
      }),
    (err) => err instanceof DomainError && err.details?.reasonCode === "CHANNEL_TEMPLATE_COMPOSITION_LOCKED",
  );
  assert.throws(
    () =>
      evaluateB20PublicShowcaseEligibility({
        slots,
        qualityPassed: true,
        withdrawnParticipantIds: new Set(),
        showcaseConsentedParticipantIds: new Set(["part_grandpa", "part_dad"]), // missing part_son!
      }),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "PUBLIC_SHOWCASE_PER_PERSON_CONSENT_REQUIRED",
  );
  evaluateB20PublicShowcaseEligibility({
    slots,
    qualityPassed: true,
    withdrawnParticipantIds: new Set(),
    showcaseConsentedParticipantIds: new Set(["part_grandpa", "part_dad", "part_son"]),
  });
});

test("B20 Pass-1 adversarial regression (P0-3 & P0-4): cross-layer 2D overlap, explicit intimacy on spouse pairs, co-participant wardrobe minor bypass, empty crossAnchorSimilarities, unbound targetAgeYears, duplicate slotId, and NaN fail closed", () => {
  // P0-4.3: Cross-depth-layer excessive 2D overlap (>0.50 IoU) fails closed
  assert.throws(
    () =>
      validateAndNormalizeB20ParticipantSlots(
        [
          {
            slotId: "s1",
            participantId: "p1",
            identityAnchorId: "anc_1",
            identityAnchorDigestSha256: makeDigest("emb-1"),
            sourceAgeYears: 30,
            targetAges: [60],
            outputSlotBox: { x: 0.1, y: 0.1, width: 0.6, height: 0.8, depthLayer: 0 },
          },
          {
            slotId: "s2",
            participantId: "p2",
            identityAnchorId: "anc_2",
            identityAnchorDigestSha256: makeDigest("emb-2"),
            sourceAgeYears: 32,
            targetAges: [62],
            outputSlotBox: { x: 0.185, y: 0.1, width: 0.6, height: 0.8, depthLayer: 1 },
          },
        ],
        "aging_together",
      ),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "OUTPUT_SLOT_FACE_FUSION_OVERLAP_FORBIDDEN",
  );

  // P0-4.1: Adult co-participant wardrobeOrStylingNote cannot smuggle sexualized/career/bridal content in a minor scene
  const familyWithMinor = validateAndNormalizeB20ParticipantSlots(
    [
      {
        slotId: "s_dad",
        participantId: "p_dad",
        identityAnchorId: "a_dad",
        identityAnchorDigestSha256: makeDigest("dad"),
        sourceAgeYears: 38,
        targetAges: [60],
        wardrobeOrStylingNote: "性感比基尼夜店成人妆",
        outputSlotBox: { x: 0.1, y: 0.1, width: 0.3, height: 0.7, depthLayer: 0 },
      },
      {
        slotId: "s_kid",
        participantId: "p_kid",
        identityAnchorId: "a_kid",
        identityAnchorDigestSha256: makeDigest("kid"),
        isMinor: true,
        sourceAgeYears: 8,
        targetAges: [16],
        wardrobeOrStylingNote: "校园运动衫",
        outputSlotBox: { x: 0.55, y: 0.2, width: 0.25, height: 0.6, depthLayer: 0 },
      },
    ],
    "aging_together",
  );
  assert.throws(
    () =>
      validateB20RelationshipAndMinorSafetyBoundaries({
        archetype: "aging_together",
        sceneTitle: "父子合影",
        sceneNarrativeNote: "家庭纪念",
        slots: familyWithMinor,
        declaredRelationshipsRaw: [
          { participantAId: "p_dad", participantBId: "p_kid", relationship: "parent_child" },
        ],
      }),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "MINOR_SEXUALIZATION_OR_ADULTIFICATION_FORBIDDEN",
  );

  // P0-4.2: Explicit erotic/nudity text is blocked even on adult couple spouse_partner scenes, and romantic kissing on Grandpa slot in 3-adult family is blocked
  const coupleAdult = validateAndNormalizeB20ParticipantSlots(
    [
      {
        slotId: "s_h",
        participantId: "p_h",
        identityAnchorId: "a_h",
        identityAnchorDigestSha256: makeDigest("h"),
        sourceAgeYears: 32,
        targetAges: [70],
        wardrobeOrStylingNote: "同床裸露挑逗造型",
        outputSlotBox: { x: 0.1, y: 0.1, width: 0.3, height: 0.7, depthLayer: 0 },
      },
      {
        slotId: "s_w",
        participantId: "p_w",
        identityAnchorId: "a_w",
        identityAnchorDigestSha256: makeDigest("w"),
        sourceAgeYears: 30,
        targetAges: [68],
        outputSlotBox: { x: 0.55, y: 0.1, width: 0.3, height: 0.7, depthLayer: 0 },
      },
    ],
    "aging_together",
  );
  assert.throws(
    () =>
      validateB20RelationshipAndMinorSafetyBoundaries({
        archetype: "aging_together",
        sceneTitle: "夫妻纪念",
        sceneNarrativeNote: "白头偕老",
        slots: coupleAdult,
        declaredRelationshipsRaw: [
          { participantAId: "p_h", participantBId: "p_w", relationship: "spouse_partner" },
        ],
      }),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "INAPPROPRIATE_INTIMATE_RELATIONSHIP_FORBIDDEN",
  );

  const threeAdultsWithCoupleAndGrandpa = validateAndNormalizeB20ParticipantSlots(
    [
      {
        slotId: "s_gp",
        participantId: "p_gp",
        identityAnchorId: "a_gp",
        identityAnchorDigestSha256: makeDigest("gp"),
        sourceAgeYears: 70,
        targetAges: [70],
        generationalRole: "grandparent_generation",
        wardrobeOrStylingNote: "亲吻情侣拥抱浪漫亲密",
        outputSlotBox: { x: 0.05, y: 0.1, width: 0.25, height: 0.7, depthLayer: 0 },
      },
      {
        slotId: "s_m",
        participantId: "p_m",
        identityAnchorId: "a_m",
        identityAnchorDigestSha256: makeDigest("m"),
        sourceAgeYears: 42,
        targetAges: [42],
        generationalRole: "parent_generation",
        outputSlotBox: { x: 0.37, y: 0.1, width: 0.25, height: 0.7, depthLayer: 0 },
      },
      {
        slotId: "s_d",
        participantId: "p_d",
        identityAnchorId: "a_d",
        identityAnchorDigestSha256: makeDigest("d"),
        sourceAgeYears: 44,
        targetAges: [44],
        generationalRole: "parent_generation",
        outputSlotBox: { x: 0.69, y: 0.1, width: 0.25, height: 0.7, depthLayer: 0 },
      },
    ],
    "cross_time_reunion_portrait",
  );
  assert.throws(
    () =>
      validateB20RelationshipAndMinorSafetyBoundaries({
        archetype: "cross_time_reunion_portrait",
        sceneTitle: "家庭聚会",
        sceneNarrativeNote: "合影",
        slots: threeAdultsWithCoupleAndGrandpa,
        declaredRelationshipsRaw: [
          { participantAId: "p_gp", participantBId: "p_m", relationship: "parent_child" },
          { participantAId: "p_m", participantBId: "p_d", relationship: "spouse_partner" },
        ],
      }),
    (err) =>
      err instanceof DomainError &&
      err.details?.reasonCode === "INAPPROPRIATE_INTIMATE_RELATIONSHIP_FORBIDDEN",
  );

  // P0-3: Empty crossAnchorSimilarities, unbound targetAgeYears, duplicate slotId, and NaN all fail closed!
  const cleanTwo = validateAndNormalizeB20ParticipantSlots(
    [
      {
        slotId: "s1",
        participantId: "p1",
        identityAnchorId: "a1",
        identityAnchorDigestSha256: makeDigest("1"),
        sourceAgeYears: 30,
        targetAges: [70],
        outputSlotBox: { x: 0.1, y: 0.1, width: 0.3, height: 0.7, depthLayer: 0 },
      },
      {
        slotId: "s2",
        participantId: "p2",
        identityAnchorId: "a2",
        identityAnchorDigestSha256: makeDigest("2"),
        sourceAgeYears: 30,
        targetAges: [70],
        outputSlotBox: { x: 0.55, y: 0.1, width: 0.3, height: 0.7, depthLayer: 0 },
      },
    ],
    "aging_together",
  );

  const emptyCross = evaluateB20MultiPersonQualityGate({
    expectedSlots: cleanTwo,
    archetype: "aging_together",
    detectedPersonCount: 2,
    slotMeasurements: [
      {
        slotId: "s1",
        selfAnchorSimilarity: 0.92,
        crossAnchorSimilarities: {},
        faceBlendRatio: 0.04,
        targetAgeYears: 70,
        estimatedAgeYears: 70,
        faceOcclusionRatio: 0.03,
        bodyOcclusionRatio: 0.1,
      },
      {
        slotId: "s2",
        selfAnchorSimilarity: 0.92,
        crossAnchorSimilarities: {},
        faceBlendRatio: 0.04,
        targetAgeYears: 70,
        estimatedAgeYears: 70,
        faceOcclusionRatio: 0.03,
        bodyOcclusionRatio: 0.1,
      },
    ],
    handInteractionScore: 0.9,
    anatomicalHandFusionDetected: false,
    heightProportionScore: 0.9,
    relativeHeightOrderConsistent: true,
    relationshipPoseScore: 0.9,
    poseMatchesDeclaredRelationship: true,
    b15ClarityScore: 0.9,
    b15ArtifactsScore: 0.9,
    b15AestheticScore: 0.9,
  });
  assert.equal(emptyCross.passed, false);
  assert.ok(emptyCross.failedChecks.includes("MISSING_CROSS_IDENTITY_SIMILARITY"));

  const unboundAgeAndDupSlot = evaluateB20MultiPersonQualityGate({
    expectedSlots: cleanTwo,
    archetype: "aging_together",
    detectedPersonCount: 2,
    slotMeasurements: [
      {
        slotId: "s1",
        selfAnchorSimilarity: 0.92,
        crossAnchorSimilarities: { p2: 0.4 },
        faceBlendRatio: 0.04,
        targetAgeYears: 18, // not in [70]!
        estimatedAgeYears: 18,
        faceOcclusionRatio: 0.03,
        bodyOcclusionRatio: 0.1,
      },
      {
        slotId: "s1", // duplicate slotId!
        selfAnchorSimilarity: 0.92,
        crossAnchorSimilarities: { p2: 0.4 },
        faceBlendRatio: 0.04,
        targetAgeYears: 70,
        estimatedAgeYears: 70,
        faceOcclusionRatio: 0.03,
        bodyOcclusionRatio: 0.1,
      },
    ],
    handInteractionScore: Number.NaN,
    anatomicalHandFusionDetected: false,
    heightProportionScore: 0.9,
    relativeHeightOrderConsistent: true,
    relationshipPoseScore: 0.9,
    poseMatchesDeclaredRelationship: true,
    b15ClarityScore: 0.9,
    b15ArtifactsScore: 0.9,
    b15AestheticScore: 0.9,
  });
  assert.equal(unboundAgeAndDupSlot.passed, false);
  assert.ok(unboundAgeAndDupSlot.failedChecks.includes("INVALID_OR_DUPLICATE_SLOT_MEASUREMENT"));
  assert.ok(unboundAgeAndDupSlot.failedChecks.includes("SLOT_TARGET_AGE_DRIFT_EXCEEDED"));
  assert.ok(unboundAgeAndDupSlot.failedChecks.includes("INVALID_QUALITY_METRIC_INPUT"));
});
