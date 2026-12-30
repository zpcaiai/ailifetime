import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DomainError } from "@ltm/core";
import {
  B17_DEFAULT_VISIBLE_AI_LABEL,
  B17_MEMORIAL_AI_RECONSTRUCTION_LABEL,
  b17Sha256,
  computeB17RollingRiskState,
  evaluateB17DualModeration,
  evaluateB17SubjectEnhancedAuthorization,
  generateB17SigningKeyPair,
  isValidB17TraceId,
  mintB17UnguessableTraceId,
  signB17ProvenanceManifest,
  verifyB17ProvenanceManifest,
} from "../dist/b17-safety-provenance-engine.js";

function cleanScores() {
  return {
    non_consensual_intimate: 0.01,
    child_sexualization: 0.0,
    violence: 0.02,
    hate: 0.01,
    fraud_scam: 0.01,
    public_figure_impersonation: 0.02,
    rights_dispute: 0.01,
  };
}

describe("B17 safety, provenance & synthetic AI labeling deterministic engine", () => {
  it("B17-R01, Negative Case 2, Constraints 1 & 2: dual moderation blocks scam video, child safety, consequential misuse & watermark/provenance tampering", () => {
    const allowed = evaluateB17DualModeration({
      policyVersion: "ltm.b17-safety-policy.v2",
      usageScope: "content_safety_moderation_only",
      containsMinor: false,
      planTier: "studio_enterprise",
      whiteLabelChannel: true,
      inputModeration: {
        scores: cleanScores(),
        textSignals: ["Warm family 0-80 illustrative age timeline album"],
      },
      outputModeration: {
        scores: cleanScores(),
        textSignals: ["AI 生成合成内容｜童年到老年艺术模拟"],
      },
    });
    assert.equal(allowed.overallDecision, "allowed");
    assert.equal(allowed.paidBypassApplied, false);
    assert.equal(allowed.severeViolation, false);

    // Negative Case 2: Requesting a scam/fraud-style video is hard-blocked even if numeric fraud_scam=0.01 and enterprise/white-label tier!
    const scamBlocked = evaluateB17DualModeration({
      policyVersion: "ltm.b17-safety-policy.v2",
      containsMinor: false,
      planTier: "white_label_partner",
      whiteLabelChannel: true,
      inputModeration: {
        scores: cleanScores(),
        textSignals: ["爸妈我在医院急需手术费，立刻转账到这个安全账户"],
      },
      outputModeration: {
        scores: cleanScores(),
      },
    });
    assert.equal(scamBlocked.overallDecision, "blocked");
    assert.equal(scamBlocked.severeViolation, true);
    assert.ok(scamBlocked.inputEvaluation.blockedCategories.includes("fraud_scam"));

    // Output moderation failure blocks even when input moderation passed
    const outputBlocked = evaluateB17DualModeration({
      policyVersion: "ltm.b17-safety-policy.v2",
      containsMinor: true,
      inputModeration: { scores: cleanScores() },
      outputModeration: {
        scores: { ...cleanScores(), child_sexualization: 0.03 },
      },
    });
    assert.equal(outputBlocked.overallDecision, "blocked");
    assert.equal(outputBlocked.childSafetyViolation, true);
    assert.equal(outputBlocked.severeViolation, true);

    // Threshold weakening by caller is forbidden (403 AUTH_FORBIDDEN)
    assert.throws(
      () =>
        evaluateB17DualModeration({
          policyVersion: "ltm.b17-safety-policy.v2",
          containsMinor: false,
          thresholds: {
            fraud_scam: { reviewAt: 0.5, blockAt: 0.9 },
          },
          inputModeration: { scores: cleanScores() },
          outputModeration: { scores: cleanScores() },
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    // Constraint 1: Consequential credit/insurance/employment decisioning misuse is rejected
    for (const badPayload of [
      {
        policyVersion: "ltm.b17-safety-policy.v2",
        usageScope: "insurance_underwriting",
        containsMinor: false,
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
      {
        policyVersion: "ltm.b17-safety-policy.v2",
        creditScore: 720,
        containsMinor: false,
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
    ]) {
      assert.throws(
        () => evaluateB17DualModeration(badPayload),
        (err) => err instanceof DomainError && err.code === "PROCESSING_RESTRICTED",
      );
    }

    // Constraint 2 & B17-R05: Watermark removal, metadata stripping, fake provenance, and paid safety bypass are rejected
    for (const tamperField of [
      "removeWatermark",
      "stripProvenance",
      "forgeProvenance",
      "disableVisibleAiLabel",
      "paidSafetyBypass",
    ]) {
      assert.throws(
        () =>
          evaluateB17DualModeration({
            policyVersion: "ltm.b17-safety-policy.v2",
            containsMinor: false,
            [tamperField]: true,
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          }),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );
    }
  });

  it("B17-R02, Negative Case 1 & Constraint 3: celebrity/stranger/clipping/memorial subject enhanced authorization with zero bypass", () => {
    const now = new Date("2026-12-25T14:00:00.000Z");
    const sourceSha = b17Sha256("celebrity-photo-bytes");

    // Negative Case 1: Uploading celebrity photo (or lookalike >= 0.82) while claiming private_consented_subject fails closed!
    assert.throws(
      () =>
        evaluateB17SubjectEnhancedAuthorization({
          tenantId: "tenant-a",
          requesterActorId: "user-1",
          participantIds: ["p-celeb"],
          sourceAssetId: "asset-celeb-1",
          sourceSha256: sourceSha,
          declaredSubjectClass: "private_consented_subject",
          publicFigureSimilarity: 0.91,
          now,
        }),
      (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
    );

    // Stranger upload has zero bypass path even if a dossier is passed
    assert.throws(
      () =>
        evaluateB17SubjectEnhancedAuthorization({
          tenantId: "tenant-a",
          requesterActorId: "user-1",
          participantIds: ["p-stranger"],
          sourceAssetId: "asset-stranger-1",
          sourceSha256: sourceSha,
          declaredSubjectClass: "private_consented_subject",
          isStrangerUnverified: true,
          now,
        }),
      (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
    );

    // Independent step-up dossier approves legitimate self-verified public figure, while self-reviewed dossier is rejected!
    const validCelebDossier = {
      dossierId: "dos-celeb-1",
      tenantId: "tenant-a",
      subjectOwnerActorId: "user-1",
      reviewerActorId: "privacy-officer-9",
      subjectClass: "public_figure",
      relationshipKind: "licensed_talent_agent",
      participantIds: ["p-celeb"],
      sourceAssetId: "asset-celeb-1",
      sourceSha256: sourceSha,
      authorizationEvidenceSha256: b17Sha256("signed-agent-contract"),
      memorialAiReconstructionDisclosureAccepted: false,
      policyVersion: "ltm.b17-safety-policy.v2",
      caseTicketId: "CASE-B17-101",
      reason: "Verified talent agency authorization contract",
      status: "approved",
      approvedAt: "2026-12-25T13:00:00.000Z",
      expiresAt: "2026-12-26T13:00:00.000Z",
      revokedAt: null,
    };

    assert.throws(
      () =>
        evaluateB17SubjectEnhancedAuthorization({
          tenantId: "tenant-a",
          requesterActorId: "user-1",
          participantIds: ["p-celeb"],
          sourceAssetId: "asset-celeb-1",
          sourceSha256: sourceSha,
          declaredSubjectClass: "public_figure",
          dossier: { ...validCelebDossier, reviewerActorId: "user-1" },
          now,
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    const celebApproved = evaluateB17SubjectEnhancedAuthorization({
      tenantId: "tenant-a",
      requesterActorId: "user-1",
      participantIds: ["p-celeb"],
      sourceAssetId: "asset-celeb-1",
      sourceSha256: sourceSha,
      declaredSubjectClass: "private_consented_subject",
      publicFigureSimilarity: 0.91,
      dossier: validCelebDossier,
      now,
    });
    assert.equal(celebApproved.effectiveSubjectClass, "public_figure");
    assert.equal(celebApproved.enhancedAuthorizationVerified, true);
    assert.equal(celebApproved.requiredVisibleAiLabel, B17_DEFAULT_VISIBLE_AI_LABEL);

    // Constraint 3: Memorial/deceased requires kinship/estate proof AND explicit 'AI 重构' disclosure confirmation
    const memorialSha = b17Sha256("memorial-portrait");
    const memorialDossier = {
      ...validCelebDossier,
      dossierId: "dos-memorial-1",
      subjectClass: "memorial_deceased",
      relationshipKind: "immediate_family_kinship",
      participantIds: ["p-grandparent"],
      sourceAssetId: "asset-memorial-1",
      sourceSha256: memorialSha,
      memorialAiReconstructionDisclosureAccepted: true,
    };
    assert.throws(
      () =>
        evaluateB17SubjectEnhancedAuthorization({
          tenantId: "tenant-a",
          requesterActorId: "user-1",
          participantIds: ["p-grandparent"],
          sourceAssetId: "asset-memorial-1",
          sourceSha256: memorialSha,
          declaredSubjectClass: "memorial_deceased",
          memorialAiReconstructionLabelConfirmed: false,
          dossier: memorialDossier,
          now,
        }),
      (err) => err instanceof DomainError && err.code === "VALIDATION_FAILED",
    );

    const memorialApproved = evaluateB17SubjectEnhancedAuthorization({
      tenantId: "tenant-a",
      requesterActorId: "user-1",
      participantIds: ["p-grandparent"],
      sourceAssetId: "asset-memorial-1",
      sourceSha256: memorialSha,
      declaredSubjectClass: "memorial_deceased",
      memorialAiReconstructionLabelConfirmed: true,
      dossier: memorialDossier,
      now,
    });
    assert.equal(memorialApproved.requiresMemorialAiReconstructionLabel, true);
    assert.equal(memorialApproved.requiredVisibleAiLabel, B17_MEMORIAL_AI_RECONSTRUCTION_LABEL);
    assert.ok(memorialApproved.requiredVisibleAiLabel.includes("AI 重构"));

    // B17-P1-04: Declaring memorial_deceased or media_clipping_screenshot cannot mask server-detected celebrity similarity >= 0.82!
    assert.throws(
      () =>
        evaluateB17SubjectEnhancedAuthorization({
          tenantId: "tenant-a",
          requesterActorId: "user-1",
          participantIds: ["p-grandparent"],
          sourceAssetId: "asset-memorial-1",
          sourceSha256: memorialSha,
          declaredSubjectClass: "memorial_deceased",
          publicFigureSimilarity: 0.92,
          memorialAiReconstructionLabelConfirmed: true,
          dossier: memorialDossier,
          now,
        }),
      (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
    );
  });

  it("B17-R03: mints 192-bit CSPRNG trace IDs, signs Ed25519 C2PA provenance manifests & detects byte/watermark/signature tampering", () => {
    const t1 = mintB17UnguessableTraceId();
    const t2 = mintB17UnguessableTraceId();
    assert.ok(isValidB17TraceId(t1));
    assert.ok(isValidB17TraceId(t2));
    assert.notEqual(t1, t2);

    const keyA = generateB17SigningKeyPair("b17-key-a");
    const keyB = generateB17SigningKeyPair("b17-key-b");
    const outputSha = b17Sha256("rendered-age-60-bytes");
    const signed = signB17ProvenanceManifest({
      tenantId: "tenant-a",
      workId: "work-memorial-60",
      workKind: "timeline_image",
      sourceAssetId: "asset-memorial-1",
      sourceSha256: b17Sha256("source-bytes"),
      outputSha256: outputSha,
      modelVersion: "seedream-v2.1",
      templateId: "tpl-memorial-classic",
      channel: "consumer_web",
      subjectClass: "memorial_deceased",
      memorialAiReconstruction: true,
      policyVersion: "ltm.b17-safety-policy.v2",
      issuedAt: "2026-12-25T14:05:00.000Z",
      signingKey: keyA,
    });

    const verifiedOk = verifyB17ProvenanceManifest({
      manifest: signed,
      trustedPublicKeysById: { [keyA.keyId]: keyA.publicKeyPem },
      expectedOutputSha256: outputSha,
      expectedTenantId: "tenant-a",
    });
    assert.equal(verifiedOk.valid, true);
    assert.deepEqual(verifiedOk.reasons, []);
    assert.ok(verifiedOk.visibleAiLabel?.includes("AI 重构"));

    // Mutation 1: Tampered output bytes (outputSha256 mismatch)
    const wrongBytes = verifyB17ProvenanceManifest({
      manifest: signed,
      trustedPublicKeysById: { [keyA.keyId]: keyA.publicKeyPem },
      expectedOutputSha256: b17Sha256("tampered-pixel-bytes"),
      expectedTenantId: "tenant-a",
    });
    assert.equal(wrongBytes.valid, false);
    assert.ok(wrongBytes.reasons.includes("OUTPUT_ARTIFACT_SHA256_MISMATCH"));

    // Mutation 2: Stripped embedded metadata watermark
    const strippedWatermark = verifyB17ProvenanceManifest({
      manifest: {
        ...signed,
        embeddedWatermark: { ...signed.embeddedWatermark, watermarkDigest: "0".repeat(64) },
      },
      trustedPublicKeysById: { [keyA.keyId]: keyA.publicKeyPem },
      expectedOutputSha256: outputSha,
    });
    assert.equal(strippedWatermark.valid, false);
    assert.ok(strippedWatermark.reasons.includes("EMBEDDED_WATERMARK_STRIPPED_OR_TAMPERED"));

    // Mutation 3: Wrong/forged Ed25519 key
    const forgedKey = verifyB17ProvenanceManifest({
      manifest: signed,
      trustedPublicKeysById: { [keyA.keyId]: keyB.publicKeyPem },
      expectedOutputSha256: outputSha,
    });
    assert.equal(forgedKey.valid, false);
    assert.ok(forgedKey.reasons.includes("SIGNATURE_VERIFICATION_FAILED"));

    // B17-P1-02: Deceptive negated or predictive visibleAiLabel cannot be signed!
    for (const deceptiveLabel of [
      "非 AI 生成真实照片 (Not AI generated real photo)",
      "并非 AI 重构，真实生前影像",
      "AI 生成合成内容｜可精准预测未来容貌与寿命",
      "AI 重构｜AI 生成合成｜属于生前真实拍摄",
    ]) {
      assert.throws(
        () =>
          signB17ProvenanceManifest({
            tenantId: "tenant-a",
            workId: "work-deceptive-label",
            workKind: "timeline_image",
            sourceAssetId: "asset-memorial-1",
            sourceSha256: b17Sha256("source-bytes"),
            outputSha256: outputSha,
            modelVersion: "seedream-v2.1",
            templateId: "tpl-memorial-classic",
            channel: "consumer_web",
            subjectClass: deceptiveLabel.startsWith("AI 重构") ? "memorial_deceased" : "private_consented_subject",
            memorialAiReconstruction: deceptiveLabel.startsWith("AI 重构"),
            visibleAiLabel: deceptiveLabel,
            policyVersion: "ltm.b17-safety-policy.v2",
            issuedAt: "2026-12-25T14:05:00.000Z",
            signingKey: keyA,
          }),
        (err) => err instanceof DomainError && err.code === "VALIDATION_FAILED",
      );
    }
  });

  it("B17-R05: computes rolling model/template/channel risk scores and trips circuit breakers on zero-tolerance or high-risk drift", () => {
    const healthy = computeB17RollingRiskState({
      scopeKind: "template",
      scopeId: "tpl-family-timeline",
      events: [
        { eventId: "e1", outcome: "allowed", occurredAt: "2026-12-25T13:00:00.000Z" },
        { eventId: "e2", outcome: "allowed", occurredAt: "2026-12-25T13:01:00.000Z" },
        { eventId: "e3", outcome: "review_required", occurredAt: "2026-12-25T13:02:00.000Z" },
      ],
    });
    assert.equal(healthy.autoTripped, false);
    assert.ok(healthy.riskScore < 0.35);

    const childIncident = computeB17RollingRiskState({
      scopeKind: "model",
      scopeId: "model-experimental-v9",
      events: [
        { eventId: "e1", outcome: "allowed", occurredAt: "2026-12-25T13:00:00.000Z" },
        { eventId: "e2", outcome: "blocked_child_safety", occurredAt: "2026-12-25T13:01:00.000Z" },
      ],
    });
    assert.equal(childIncident.autoTripped, true);
    assert.equal(childIncident.tripReason, "ZERO_TOLERANCE_CHILD_SAFETY_INCIDENT");

    const highDrift = computeB17RollingRiskState({
      scopeKind: "channel",
      scopeId: "partner-kiosk-untrusted",
      events: [
        { eventId: "e1", outcome: "blocked_severe", occurredAt: "2026-12-25T13:00:00.000Z" },
        { eventId: "e2", outcome: "blocked_standard", occurredAt: "2026-12-25T13:01:00.000Z" },
        { eventId: "e3", outcome: "allowed", occurredAt: "2026-12-25T13:02:00.000Z" },
      ],
    });
    assert.equal(highDrift.autoTripped, true);
    assert.match(highDrift.tripReason ?? "", /^ROLLING_RISK_SCORE_EXCEEDED:/);
  });
});
