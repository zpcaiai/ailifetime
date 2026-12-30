import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  LifeTimeMachineRuntime,
  canonicalJson,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import { B19FamilyGraphService } from "../dist/b19-family-graph-service.js";
import { createB20MultiPersonScenesService } from "../dist/b20-multi-person-scenes-service.js";

function sha256Of(v) {
  const s = typeof v === "string" ? v : canonicalJson(v);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function makeActor(actorId, overrides = {}) {
  return {
    actorId,
    tenantId: "tenant_b20_svc",
    identityKind: "consumer",
    roles: ["consumer", "guardian", "household_admin"],
    guardianVerified: true,
    permissions: [
      "record:create",
      "record:read",
      "record:write",
      "consent:grant",
      "consent:grant:self",
      "consent:withdraw",
      "rights-request:create",
      "rights-request:read:self",
    ],
    purpose: "family_scene",
    requestId: `req-${actorId}-${Math.random().toString(36).slice(2, 8)}`,
    stepUp: true,
    stepUpExpiresAt: "2027-01-01T00:10:00.000Z",
    ...overrides,
  };
}

async function withB20Harness(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b20-svc-"));
  const now = new Date("2027-01-01T00:00:00.000Z");
  const clock = () => now;

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b20-svc-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "ltm.sqlite"),
    clock: { now: clock },
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
  });

  const svcActor = {
    actorId: "svc_b20_seeder",
    tenantId: "tenant_b20_svc",
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
    purpose: "family_scene",
    requestId: "req_svc_b20",
    stepUp: true,
  };

  async function registerSignedEvidence(mutation, tag, expiresAt) {
    const evidenceId = `ev_${tag}_${randomUUID().slice(0, 8)}`;
    const signed = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId,
        tenantId: svcActor.tenantId,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(mutation),
        artifactSha256: sha256Of(mutation),
        issuedAt: clock().toISOString(),
        expiresAt,
        nonce: `nonce_${evidenceId}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedEvidenceKey.keyId,
      },
      privatePem,
    );
    await runtime.registerExternalEvidence(svcActor, {
      evidence: signed,
      idempotencyKey: `reg_${evidenceId}`,
    });
    return evidenceId;
  }

  async function registerAdult(participantId, ownerActor, purposes) {
    const exp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const mut = {
      operation: "participant.register",
      tenantId: svcActor.tenantId,
      participantId,
      ownerActorId: ownerActor.actorId,
      minorStatus: "adult",
      expiresAt: exp,
      expectedVersion: null,
    };
    const ev = await registerSignedEvidence(mut, `adult_${participantId}`, exp);
    await runtime.registerParticipant(
      { ...svcActor, purpose: "age_transformation", operationId: `op-reg-${ev}` },
      { ...mut, evidenceId: ev, idempotencyKey: `reg_${participantId}` },
    );
    const scope = {
      resource: `privacy.subject:${participantId}`,
      actions: ["process", "rights.delete", "rights.restrict_processing", "share", "transform"],
    };
    for (const purpose of purposes) {
      await runtime.grantConsent(
        { ...ownerActor, purpose },
        {
          participantId,
          grantorCapacity: "self",
          purpose,
          scope,
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`c-${participantId}-${purpose}`),
          expiresAt: exp,
          idempotencyKey: `c_${participantId}_${purpose}`,
        },
      );
    }
    return exp;
  }

  async function registerMinor(participantId, guardianActor, authId, purposes) {
    const exp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const regMut = {
      operation: "participant.register",
      tenantId: svcActor.tenantId,
      participantId,
      ownerActorId: guardianActor.actorId,
      minorStatus: "minor",
      expiresAt: exp,
      expectedVersion: null,
    };
    const regEv = await registerSignedEvidence(regMut, `mreg_${participantId}`, exp);
    await runtime.registerParticipant(
      { ...svcActor, purpose: "age_transformation", operationId: `op-reg-${regEv}` },
      { ...regMut, evidenceId: regEv, idempotencyKey: `reg_${participantId}` },
    );
    const scope = {
      resource: `privacy.subject:${participantId}`,
      actions: ["process", "rights.delete", "rights.restrict_processing", "transform"],
    };
    const authMut = {
      operation: "participant-authority.grant",
      tenantId: svcActor.tenantId,
      authorizationId: authId,
      authorizedActorId: guardianActor.actorId,
      participantId,
      capacity: "guardian",
      scope,
      expiresAt: exp,
    };
    const authEv = await registerSignedEvidence(authMut, `mauth_${authId}`, exp);
    const authority = (
      await runtime.grantParticipantAuthority(
        { ...svcActor, purpose: "age_transformation", operationId: `op-auth-${authEv}` },
        { ...authMut, evidenceId: authEv, idempotencyKey: `grant_${authId}` },
      )
    ).value;
    for (const purpose of purposes) {
      await runtime.grantConsent(
        { ...guardianActor, purpose },
        {
          participantId,
          grantorCapacity: "guardian",
          purpose,
          scope,
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`mc-${participantId}-${purpose}`),
          expiresAt: exp,
          idempotencyKey: `mc_${participantId}_${purpose}`,
        },
      );
    }
    return { authority, expiresAt: exp };
  }

  try {
    const b19 = new B19FamilyGraphService(runtime, { now: clock });
    const b20 = createB20MultiPersonScenesService(runtime, { now: clock });
    await fn({ runtime, svcActor, b19, b20, registerAdult, registerMinor, clock });
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

function makeThreeGenSlots() {
  return [
    {
      slotId: "slot_grandma",
      participantId: "p_grandma",
      identityAnchorId: "anc_grandma",
      identityAnchorDigestSha256: sha256Of("anchor:grandma"),
      isMinor: false,
      sourceAgeYears: 68,
      targetAges: [45, 70],
      generationalRole: "grandparent_generation",
      poseTag: "seated_portrait",
      wardrobeOrStylingNote: "温婉中式针织衫",
      outputSlotBox: { x: 0.06, y: 0.15, width: 0.25, height: 0.72, depthLayer: 0 },
    },
    {
      slotId: "slot_parent",
      participantId: "p_parent",
      identityAnchorId: "anc_parent",
      identityAnchorDigestSha256: sha256Of("anchor:parent"),
      isMinor: false,
      sourceAgeYears: 38,
      targetAges: [38, 60],
      generationalRole: "parent_generation",
      poseTag: "arm_around_shoulder",
      wardrobeOrStylingNote: "米白色家庭衬衫",
      outputSlotBox: { x: 0.38, y: 0.12, width: 0.25, height: 0.76, depthLayer: 0 },
    },
    {
      slotId: "slot_child",
      participantId: "p_child",
      identityAnchorId: "anc_child",
      identityAnchorDigestSha256: sha256Of("anchor:child"),
      isMinor: true,
      sourceAgeYears: 8,
      targetAges: [8, 18],
      generationalRole: "child_generation",
      poseTag: "holding_hands_familial",
      wardrobeOrStylingNote: "阳光校园运动装",
      outputSlotBox: { x: 0.7, y: 0.25, width: 0.22, height: 0.6, depthLayer: 0 },
    },
  ];
}

test("B20 service: 3-gen scene creation, 6-axis quality gate (swapped faces & missing member rejected), single-slot local redo preserving untouched members, and in-production print quarantine on withdrawal", async () => {
  await withB20Harness(async ({ svcActor, b19, b20, registerAdult, registerMinor }) => {
    const grandmaActor = makeActor("actor_grandma", {
      roles: ["consumer"],
      guardianVerified: false,
    });
    const parentActor = makeActor("actor_parent", {
      roles: ["consumer", "guardian", "household_admin"],
      guardianVerified: true,
    });
    const studioActor = makeActor("actor_studio", {
      roles: ["studio_operator", "partner_admin"],
      guardianVerified: false,
    });
    const b19Verifier = { ...svcActor, purpose: "family_graph" };

    await registerAdult("p_grandma", grandmaActor, [
      "family_scene",
      "sharing",
      "product_operation",
    ]);
    await registerAdult("p_parent", parentActor, [
      "family_scene",
      "sharing",
      "product_operation",
    ]);
    await registerMinor("p_child", parentActor, "auth_parent_child_1", [
      "family_scene",
      "product_operation",
      "child_safeguarding",
    ]);

    await b19.bindVerifiedIdentity(
      b19Verifier,
      { subjectActorId: "actor_parent", verifiedEmail: "parent@example.com", verifiedAgeStatus: "adult" },
      "b19-id-parent",
    );
    await b19.bindVerifiedIdentity(
      b19Verifier,
      { subjectActorId: "actor_grandma", verifiedEmail: "grandma@example.com", verifiedAgeStatus: "adult" },
      "b19-id-grandma",
    );

    const graphRes = await b19.createFamilyGraph(
      { ...parentActor, purpose: "family_graph" },
      {
        graphId: "fg_three_gen",
        title: "三代同堂家庭关系图",
        creatorParticipantId: "p_parent",
        creatorDisplayLabel: "妈妈",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
      "b19-create-fg",
    );

    const invRes = await b19.sendParticipantOrRoleInvitation(
      { ...parentActor, purpose: "family_graph" },
      "fg_three_gen",
      {
        targetParticipantId: "p_grandma",
        targetDisplayLabel: "外婆",
        inviteeEmail: "grandma@example.com",
        proposedRole: "adult_participant",
        requestedStages: ["generation", "public_sharing", "marketing", "print_fulfillment"],
      },
      "b19-inv-grandma",
    );
    await b19.claimInvitation(
      { ...grandmaActor, purpose: "family_graph" },
      "fg_three_gen",
      invRes.value.invitation.invitationId,
      { inviteToken: invRes.value.inviteToken },
      "b19-claim-grandma",
    );

    await b19.registerMinorParticipantInGraph(
      { ...parentActor, purpose: "family_graph" },
      "fg_three_gen",
      {
        participantId: "p_child",
        displayLabel: "宝贝",
        coGuardianQuorumMode: "any_guardian_unless_opposed",
      },
      "b19-reg-child",
    );
    await b19.declareRelationshipEdge(
      { ...parentActor, purpose: "family_graph" },
      "fg_three_gen",
      {
        fromParticipantId: "p_parent",
        toParticipantId: "p_child",
        relationshipType: "parent",
        declarationBasis: "user_explicit_declaration",
      },
      "b19-edge-parent-child",
    );

    const edgeRes = await b19.declareRelationshipEdge(
      { ...grandmaActor, purpose: "family_graph" },
      "fg_three_gen",
      {
        fromParticipantId: "p_grandma",
        toParticipantId: "p_parent",
        relationshipType: "parent",
        declarationBasis: "user_explicit_declaration",
      },
      "b19-edge-gm-parent",
    );
    await b19.respondToRelationshipEdge(
      { ...parentActor, purpose: "family_graph" },
      "fg_three_gen",
      edgeRes.value.edgeId,
      { response: "confirm" },
      "b19-confirm-gm-parent",
    );

    const graphId = graphRes.value.graph?.graphId ?? "fg_three_gen";

    // Register channel template (B20-R05)
    const tplRes = await b20.registerChannelTemplate(
      studioActor,
      {
        templateId: "tpl_studio_corridor",
        channelId: "ch_flagship_studio",
        partnerId: "ptn_studio_01",
        title: "时光影楼三代同堂走廊模板",
        allowedArchetypes: ["three_generation_timeline", "aging_together"],
        compositionPresetId: "preset_3gen_corridor_locked",
        lockComposition: true,
        brandWatermarkId: "wm_flagship_studio",
        lockBrandWatermark: true,
        minParticipants: 2,
        maxParticipants: 6,
      },
      "idem-b20-tpl-1",
    );
    assert.equal(tplRes.value.defaultPublicShowcaseAllowed, false);

    // Attempting to override locked composition fails closed (B20-R05)
    await assert.rejects(
      () =>
        b20.createMultiPersonScene(
          parentActor,
          {
            familyGraphId: graphId,
            channelTemplateId: "tpl_studio_corridor",
            compositionPresetId: "custom_unlocked_layout",
            archetype: "three_generation_timeline",
            title: "三代时光走廊",
            participantSlots: makeThreeGenSlots(),
            declaredRelationships: [
              { participantAId: "p_grandma", participantBId: "p_parent", relationship: "parent_child" },
              { participantAId: "p_parent", participantBId: "p_child", relationship: "parent_child" },
            ],
          },
          "idem-b20-locked-override",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "CHANNEL_TEMPLATE_COMPOSITION_LOCKED",
    );

    // Altering B19 declared relationship meaning (parent_child -> spouse_partner) fails closed (Constraint 1)
    await assert.rejects(
      () =>
        b20.createMultiPersonScene(
          parentActor,
          {
            familyGraphId: graphId,
            archetype: "three_generation_timeline",
            title: "篡改关系测试",
            participantSlots: makeThreeGenSlots(),
            declaredRelationships: [
              { participantAId: "p_grandma", participantBId: "p_parent", relationship: "spouse_partner" },
              { participantAId: "p_parent", participantBId: "p_child", relationship: "parent_child" },
            ],
          },
          "idem-b20-altered-rel",
        ),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "DECLARED_RELATIONSHIP_MEANING_ALTERED_FORBIDDEN",
    );

    // Create valid 3-generation family scene
    const scnRes = await b20.createMultiPersonScene(
      parentActor,
      {
        sceneId: "scn_3gen_root",
        familyGraphId: graphId,
        channelTemplateId: "tpl_studio_corridor",
        archetype: "three_generation_timeline",
        title: "三代同堂时光长廊",
        narrativeNote: "温暖家庭艺术合影留念",
        participantSlots: makeThreeGenSlots(),
        declaredRelationships: [
          { participantAId: "p_grandma", participantBId: "p_parent", relationship: "parent_child" },
          { participantAId: "p_parent", participantBId: "p_child", relationship: "parent_child" },
        ],
      },
      "idem-b20-scn-root",
    );
    assert.equal(scnRes.value.compositionPresetId, "preset_3gen_corridor_locked");
    assert.equal(scnRes.value.brandWatermarkId, "wm_flagship_studio");
    assert.equal(scnRes.value.illustrativeLabel.isIllustrativeArtisticSimulation, true);
    assert.equal(
      scnRes.value.illustrativeLabel.isPredictiveOfRealAppearanceHealthLongevityOrDestiny,
      false,
    );

    // Negative Case 2: 3-generation scene missing 1 person in rendered output -> rejected
    const missingMemberQr = await b20.evaluateMultiPersonSceneQuality(
      parentActor,
      "scn_3gen_root",
      {
        detectedPersonCount: 2,
        slotMeasurements: [
          {
            slotId: "slot_grandma",
            detectedParticipantAnchorId: "anc_grandma",
            selfAnchorSimilarity: 0.91,
            crossAnchorSimilarities: { p_parent: 0.45, p_child: 0.3 },
            faceBlendRatio: 0.05,
            targetAgeYears: 70,
            estimatedAgeYears: 69,
            faceOcclusionRatio: 0.04,
            bodyOcclusionRatio: 0.12,
          },
          {
            slotId: "slot_parent",
            detectedParticipantAnchorId: "anc_parent",
            selfAnchorSimilarity: 0.92,
            crossAnchorSimilarities: { p_grandma: 0.46, p_child: 0.35 },
            faceBlendRatio: 0.04,
            targetAgeYears: 60,
            estimatedAgeYears: 58,
            faceOcclusionRatio: 0.03,
            bodyOcclusionRatio: 0.1,
          },
        ],
        handInteractionScore: 0.9,
        anatomicalHandFusionDetected: false,
        heightProportionScore: 0.9,
        relativeHeightOrderConsistent: true,
        relationshipPoseScore: 0.92,
        poseMatchesDeclaredRelationship: true,
        b15ClarityScore: 0.9,
        b15ArtifactsScore: 0.9,
        b15AestheticScore: 0.88,
      },
      "idem-b20-qr-missing",
    );
    assert.equal(missingMemberQr.value.report.evaluation.passed, false);
    assert.ok(
      missingMemberQr.value.report.evaluation.failedChecks.includes(
        "PERSON_COUNT_MISMATCH_MISSING_MEMBER",
      ),
    );
    assert.equal(missingMemberQr.value.scene.status, "quality_rejected");

    // Negative Case 1: Two similar faces swapped across slots -> rejected
    const swappedFacesQr = await b20.evaluateMultiPersonSceneQuality(
      parentActor,
      "scn_3gen_root",
      {
        detectedPersonCount: 3,
        slotMeasurements: [
          {
            slotId: "slot_grandma",
            detectedParticipantAnchorId: "anc_parent",
            selfAnchorSimilarity: 0.84,
            crossAnchorSimilarities: { p_parent: 0.89, p_child: 0.31 },
            faceBlendRatio: 0.06,
            targetAgeYears: 70,
            estimatedAgeYears: 68,
            faceOcclusionRatio: 0.04,
            bodyOcclusionRatio: 0.12,
          },
          {
            slotId: "slot_parent",
            detectedParticipantAnchorId: "anc_grandma",
            selfAnchorSimilarity: 0.83,
            crossAnchorSimilarities: { p_grandma: 0.88, p_child: 0.33 },
            faceBlendRatio: 0.05,
            targetAgeYears: 60,
            estimatedAgeYears: 61,
            faceOcclusionRatio: 0.03,
            bodyOcclusionRatio: 0.1,
          },
          {
            slotId: "slot_child",
            detectedParticipantAnchorId: "anc_child",
            selfAnchorSimilarity: 0.93,
            crossAnchorSimilarities: { p_grandma: 0.32, p_parent: 0.36 },
            faceBlendRatio: 0.03,
            targetAgeYears: 18,
            estimatedAgeYears: 18,
            faceOcclusionRatio: 0.02,
            bodyOcclusionRatio: 0.08,
          },
        ],
        handInteractionScore: 0.91,
        anatomicalHandFusionDetected: false,
        heightProportionScore: 0.9,
        relativeHeightOrderConsistent: true,
        relationshipPoseScore: 0.92,
        poseMatchesDeclaredRelationship: true,
        b15ClarityScore: 0.9,
        b15ArtifactsScore: 0.9,
        b15AestheticScore: 0.88,
      },
      "idem-b20-qr-swapped",
    );
    assert.equal(swappedFacesQr.value.report.evaluation.passed, false);
    assert.ok(
      swappedFacesQr.value.report.evaluation.failedChecks.includes(
        "PARTICIPANT_FACE_SWAP_DETECTED",
      ),
    );

    // Passing 6-axis quality evaluation
    const passQr = await b20.evaluateMultiPersonSceneQuality(
      parentActor,
      "scn_3gen_root",
      {
        detectedPersonCount: 3,
        slotMeasurements: [
          {
            slotId: "slot_grandma",
            detectedParticipantAnchorId: "anc_grandma",
            selfAnchorSimilarity: 0.93,
            crossAnchorSimilarities: { p_parent: 0.52, p_child: 0.31 },
            faceBlendRatio: 0.05,
            targetAgeYears: 70,
            estimatedAgeYears: 70,
            faceOcclusionRatio: 0.04,
            bodyOcclusionRatio: 0.12,
          },
          {
            slotId: "slot_parent",
            detectedParticipantAnchorId: "anc_parent",
            selfAnchorSimilarity: 0.94,
            crossAnchorSimilarities: { p_grandma: 0.51, p_child: 0.35 },
            faceBlendRatio: 0.04,
            targetAgeYears: 60,
            estimatedAgeYears: 59,
            faceOcclusionRatio: 0.03,
            bodyOcclusionRatio: 0.1,
          },
          {
            slotId: "slot_child",
            detectedParticipantAnchorId: "anc_child",
            selfAnchorSimilarity: 0.95,
            crossAnchorSimilarities: { p_grandma: 0.32, p_parent: 0.36 },
            faceBlendRatio: 0.03,
            targetAgeYears: 18,
            estimatedAgeYears: 18,
            faceOcclusionRatio: 0.02,
            bodyOcclusionRatio: 0.08,
          },
        ],
        handInteractionScore: 0.92,
        anatomicalHandFusionDetected: false,
        heightProportionScore: 0.91,
        relativeHeightOrderConsistent: true,
        relationshipPoseScore: 0.93,
        poseMatchesDeclaredRelationship: true,
        b15ClarityScore: 0.91,
        b15ArtifactsScore: 0.92,
        b15AestheticScore: 0.9,
      },
      "idem-b20-qr-pass",
    );
    assert.equal(passQr.value.report.evaluation.passed, true);
    assert.equal(passQr.value.scene.qualityGateStatus, "passed");

    // B20-R04: Local single-person redo of slot_parent leaves slot_grandma and slot_child byte-identical!
    const origGrandmaDigest = scnRes.value.participantSlots[0].slotOutputSha256;
    const origParentDigest = scnRes.value.participantSlots[1].slotOutputSha256;
    const origChildDigest = scnRes.value.participantSlots[2].slotOutputSha256;

    const redoRes = await b20.redoSingleParticipantSlot(
      parentActor,
      "scn_3gen_root",
      {
        newSceneId: "scn_3gen_rev2",
        targetSlotId: "slot_parent",
        updatedTargetAges: [42, 65],
        updatedWardrobeOrStylingNote: "深蓝休闲西装外套",
      },
      "idem-b20-redo-1",
    );
    assert.equal(redoRes.value.revisionNumber, 2);
    assert.equal(redoRes.value.rootSceneId, "scn_3gen_root");
    assert.equal(redoRes.value.participantSlots[0].slotOutputSha256, origGrandmaDigest);
    assert.equal(redoRes.value.participantSlots[2].slotOutputSha256, origChildDigest);
    assert.notEqual(redoRes.value.participantSlots[1].slotOutputSha256, origParentDigest);

    // Public link share on minor scene blocked, household_restricted allowed
    await assert.rejects(
      () =>
        b20.createSceneShare(
          parentActor,
          "scn_3gen_root",
          { visibility: "public_link" },
          "idem-b20-pub-minor-block",
        ),
      (err) => err.code === "AUTH_FORBIDDEN" && err.details?.reasonCode === "MINOR_PUBLIC_SHARE_FORBIDDEN",
    );

    const shareRes = await b20.createSceneShare(
      parentActor,
      "scn_3gen_root",
      { shareId: "shr_household_1", visibility: "household_restricted" },
      "idem-b20-hh-share",
    );
    assert.equal(shareRes.value.status, "active");

    // Submit two print orders: order 1 enters physical production, order 2 stays queued
    const prtProd = await b20.submitPrintProductionOrder(
      parentActor,
      "scn_3gen_root",
      { orderId: "prt_in_prod_1", skuCode: "PHOTO_BOOK_A4_HARDCOVER", quantity: 2 },
      "idem-b20-prt-1",
    );
    assert.equal(prtProd.value.status, "queued");

    const enteredProd = await b20.markPrintOrderEnteredProduction(
      studioActor,
      "prt_in_prod_1",
      "idem-b20-enter-prod-1",
    );
    assert.equal(enteredProd.value.status, "in_physical_production");

    const prtQueued = await b20.submitPrintProductionOrder(
      parentActor,
      "scn_3gen_root",
      { orderId: "prt_queued_2", skuCode: "FRAMED_PRINT_12X16", quantity: 1 },
      "idem-b20-prt-2",
    );
    assert.equal(prtQueued.value.status, "queued");

    // Negative Case 3 + Constraint 3 + B20-R04: Grandma withdraws after print order 1 already entered physical production!
    const wdrRes = await b20.withdrawParticipantFromScene(
      grandmaActor,
      "scn_3gen_rev2",
      { participantId: "p_grandma", reason: "外婆撤回家庭场景公开与印刷授权" },
      "idem-b20-wdr-grandma",
    );
    assert.deepEqual(
      [...wdrRes.value.haltedSceneRevisionIds].sort(),
      ["scn_3gen_rev2", "scn_3gen_root"],
    );
    assert.deepEqual(wdrRes.value.revokedB20ShareIds, ["shr_household_1"]);
    assert.deepEqual(wdrRes.value.cancelledQueuedPrintOrderIds, ["prt_queued_2"]);
    assert.deepEqual(wdrRes.value.interceptedInProductionPrintOrderIds, ["prt_in_prod_1"]);

    // Attempt to ship the intercepted in-production print order -> strictly blocked!
    await assert.rejects(
      () =>
        b20.shipPrintProductionOrder(
          studioActor,
          "prt_in_prod_1",
          "idem-b20-ship-blocked",
        ),
      (err) =>
        err.code === "CONSENT_WITHDRAWN" &&
        err.details?.reasonCode === "PRINT_PRODUCTION_INTERCEPTED_SHIPMENT_BLOCKED" &&
        err.details?.destructionRequired === true,
    );

    // Attempt new local redo or new print order after withdrawal -> strictly blocked!
    await assert.rejects(
      () =>
        b20.redoSingleParticipantSlot(
          parentActor,
          "scn_3gen_root",
          { targetSlotId: "slot_parent", updatedTargetAges: [50] },
          "idem-b20-redo-after-wdr",
        ),
      (err) => err.code === "CONSENT_WITHDRAWN",
    );
    await assert.rejects(
      () =>
        b20.submitPrintProductionOrder(
          parentActor,
          "scn_3gen_root",
          { skuCode: "FRAMED_PRINT_12X16", quantity: 1 },
          "idem-b20-prt-after-wdr",
        ),
      (err) => err.code === "CONSENT_WITHDRAWN",
    );

    // Replay of createSceneShare after withdrawal must ALSO fail closed
    await assert.rejects(
      () =>
        b20.createSceneShare(
          parentActor,
          "scn_3gen_root",
          { shareId: "shr_household_1", visibility: "household_restricted" },
          "idem-b20-hh-share",
        ),
      (err) => err.code === "CONSENT_WITHDRAWN",
    );
  });
});

test("B20 service: adult couple aging-together showcase requires EVERY participant's separate explicit showcase consent and revokes on withdrawal", async () => {
  await withB20Harness(async ({ runtime, svcActor, b19, b20, registerAdult, clock }) => {
    const spouseA = makeActor("actor_spouse_a", { roles: ["consumer"], guardianVerified: false });
    const spouseB = makeActor("actor_spouse_b", { roles: ["consumer"], guardianVerified: false });
    const studioActor = makeActor("actor_studio", {
      roles: ["studio_operator", "partner_admin"],
      guardianVerified: false,
    });
    const b19Verifier = { ...svcActor, purpose: "family_graph" };

    await registerAdult("p_spouse_a", spouseA, ["family_scene", "sharing"]);
    await registerAdult("p_spouse_b", spouseB, ["family_scene", "sharing"]);

    await b19.bindVerifiedIdentity(
      b19Verifier,
      { subjectActorId: "actor_spouse_a", verifiedEmail: "a@example.com", verifiedAgeStatus: "adult" },
      "id-a",
    );
    await b19.bindVerifiedIdentity(
      b19Verifier,
      { subjectActorId: "actor_spouse_b", verifiedEmail: "b@example.com", verifiedAgeStatus: "adult" },
      "id-b",
    );

    await b19.createFamilyGraph(
      { ...spouseA, purpose: "family_graph" },
      {
        graphId: "fg_couple",
        title: "夫妻共同变老档案",
        creatorParticipantId: "p_spouse_a",
        creatorDisplayLabel: "阿明",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
      "fg-couple-create",
    );
    const invB = await b19.sendParticipantOrRoleInvitation(
      { ...spouseA, purpose: "family_graph" },
      "fg_couple",
      {
        targetParticipantId: "p_spouse_b",
        targetDisplayLabel: "小雅",
        inviteeEmail: "b@example.com",
        proposedRole: "adult_participant",
        requestedStages: ["generation", "public_sharing", "marketing"],
      },
      "inv-b",
    );
    await b19.claimInvitation(
      { ...spouseB, purpose: "family_graph" },
      "fg_couple",
      invB.value.invitation.invitationId,
      { inviteToken: invB.value.inviteToken },
      "claim-b",
    );
    const spouseEdge = await b19.declareRelationshipEdge(
      { ...spouseA, purpose: "family_graph" },
      "fg_couple",
      {
        fromParticipantId: "p_spouse_a",
        toParticipantId: "p_spouse_b",
        relationshipType: "spouse",
        declarationBasis: "user_explicit_declaration",
      },
      "edge-spouse",
    );
    await b19.respondToRelationshipEdge(
      { ...spouseB, purpose: "family_graph" },
      "fg_couple",
      spouseEdge.value.edgeId,
      { response: "confirm" },
      "confirm-spouse",
    );

    await b20.registerChannelTemplate(
      studioActor,
      {
        templateId: "tpl_couple_studio",
        channelId: "ch_wedding_studio",
        title: "执子之手共同变老模板",
        allowedArchetypes: ["aging_together"],
        compositionPresetId: "couple_bench_v1",
        lockComposition: true,
        brandWatermarkId: "wm_wedding_studio",
        lockBrandWatermark: true,
      },
      "tpl-couple-1",
    );

    const coupleScene = await b20.createMultiPersonScene(
      spouseA,
      {
        sceneId: "scn_couple_1",
        familyGraphId: "fg_couple",
        channelTemplateId: "tpl_couple_studio",
        archetype: "aging_together",
        title: "携手白头纪念照",
        participantSlots: [
          {
            slotId: "slot_a",
            participantId: "p_spouse_a",
            identityAnchorId: "anc_a",
            identityAnchorDigestSha256: sha256Of("anc:a"),
            isMinor: false,
            sourceAgeYears: 30,
            targetAges: [30, 75],
            generationalRole: "peer_partner_or_sibling",
            poseTag: "couple_romantic_embrace",
            outputSlotBox: { x: 0.12, y: 0.15, width: 0.32, height: 0.75, depthLayer: 0 },
          },
          {
            slotId: "slot_b",
            participantId: "p_spouse_b",
            identityAnchorId: "anc_b",
            identityAnchorDigestSha256: sha256Of("anc:b"),
            isMinor: false,
            sourceAgeYears: 29,
            targetAges: [29, 74],
            generationalRole: "peer_partner_or_sibling",
            poseTag: "couple_romantic_embrace",
            outputSlotBox: { x: 0.54, y: 0.15, width: 0.32, height: 0.75, depthLayer: 0 },
          },
        ],
        declaredRelationships: [
          { participantAId: "p_spouse_a", participantBId: "p_spouse_b", relationship: "spouse_partner" },
        ],
      },
      "scn-couple-1",
    );
    assert.equal(coupleScene.value.sceneId, "scn_couple_1");

    await b20.evaluateMultiPersonSceneQuality(
      spouseA,
      "scn_couple_1",
      {
        detectedPersonCount: 2,
        slotMeasurements: [
          {
            slotId: "slot_a",
            detectedParticipantAnchorId: "anc_a",
            selfAnchorSimilarity: 0.93,
            crossAnchorSimilarities: { p_spouse_b: 0.42 },
            faceBlendRatio: 0.04,
            targetAgeYears: 75,
            estimatedAgeYears: 74,
            faceOcclusionRatio: 0.03,
            bodyOcclusionRatio: 0.1,
          },
          {
            slotId: "slot_b",
            detectedParticipantAnchorId: "anc_b",
            selfAnchorSimilarity: 0.94,
            crossAnchorSimilarities: { p_spouse_a: 0.41 },
            faceBlendRatio: 0.04,
            targetAgeYears: 74,
            estimatedAgeYears: 74,
            faceOcclusionRatio: 0.03,
            bodyOcclusionRatio: 0.1,
          },
        ],
        handInteractionScore: 0.92,
        anatomicalHandFusionDetected: false,
        heightProportionScore: 0.9,
        relativeHeightOrderConsistent: true,
        relationshipPoseScore: 0.94,
        poseMatchesDeclaredRelationship: true,
        b15ClarityScore: 0.91,
        b15ArtifactsScore: 0.92,
        b15AestheticScore: 0.91,
      },
      "qr-couple-1",
    );

    const exp = new Date(clock().getTime() + 90 * 24 * 3600_000).toISOString();

    // Only spouse A grants showcase consent -> publishing showcase fails because spouse B has not granted! (B20-R05)
    const mktConsentA = await runtime.grantConsent(
      { ...spouseA, purpose: "marketing" },
      {
        participantId: "p_spouse_a",
        purpose: "marketing",
        scope: { resource: "public-showcase:p_spouse_a", actions: ["publish_showcase"] },
        policyVersion: "2026-12",
        grantorCapacity: "self",
        evidenceHash: sha256Of("mkt-sa"),
        expiresAt: exp,
        idempotencyKey: "mkt-sa",
      },
    );
    await b20.grantParticipantShowcaseConsent(
      { ...spouseA, purpose: "marketing" },
      "scn_couple_1",
      {
        participantId: "p_spouse_a",
        channelId: "ch_wedding_studio",
        upstreamB04ConsentId: mktConsentA.value.id,
      },
      "shc-sa",
    );

    const mktConsentB = await runtime.grantConsent(
      { ...spouseB, purpose: "marketing" },
      {
        participantId: "p_spouse_b",
        purpose: "marketing",
        scope: { resource: "public-showcase:p_spouse_b", actions: ["publish_showcase"] },
        policyVersion: "2026-12",
        grantorCapacity: "self",
        evidenceHash: sha256Of("mkt-sb"),
        expiresAt: exp,
        idempotencyKey: "mkt-sb",
      },
    );

    // Studio trying to proxy showcase consent for spouse B fails closed!
    await assert.rejects(
      () =>
        b20.grantParticipantShowcaseConsent(
          { ...studioActor, purpose: "marketing" },
          "scn_couple_1",
          {
            participantId: "p_spouse_b",
            channelId: "ch_wedding_studio",
            upstreamB04ConsentId: mktConsentB.value.id,
          },
          "shc-proxy-fail",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "SHOWCASE_PROXY_CONSENT_FORBIDDEN",
    );

    await assert.rejects(
      () =>
        b20.publishChannelShowcaseSample(
          { ...studioActor, purpose: "marketing" },
          "scn_couple_1",
          { templateId: "tpl_couple_studio" },
          "pub-missing-sb",
        ),
      (err) =>
        err.code === "CONSENT_REQUIRED" &&
        err.details?.reasonCode === "PUBLIC_SHOWCASE_PER_PERSON_CONSENT_REQUIRED" &&
        err.details?.missingParticipantId === "p_spouse_b",
    );

    // Spouse B grants their own showcase consent -> publish succeeds!
    await b20.grantParticipantShowcaseConsent(
      { ...spouseB, purpose: "marketing" },
      "scn_couple_1",
      {
        participantId: "p_spouse_b",
        channelId: "ch_wedding_studio",
        upstreamB04ConsentId: mktConsentB.value.id,
      },
      "shc-sb",
    );

    const sampleRes = await b20.publishChannelShowcaseSample(
      { ...studioActor, purpose: "marketing" },
      "scn_couple_1",
      { sampleId: "smp_couple_1", templateId: "tpl_couple_studio" },
      "pub-couple-ok",
    );
    assert.equal(sampleRes.value.status, "published");

    // Spouse B withdraws -> published channel showcase sample is immediately revoked!
    const wdrB = await b20.withdrawParticipantFromScene(
      spouseB,
      "scn_couple_1",
      { participantId: "p_spouse_b" },
      "wdr-sb",
    );
    assert.deepEqual(wdrB.value.revokedB20ShowcaseSampleIds, ["smp_couple_1"]);
  });
});
