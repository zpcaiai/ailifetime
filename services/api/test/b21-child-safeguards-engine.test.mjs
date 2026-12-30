import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import { DomainError } from "@ltm/core";
import {
  B21_MAX_MINOR_RETENTION_DAYS,
  B21_ROBOTS_NOINDEX_HEADER,
  evaluateB21ChildContentFirewall,
  evaluateB21SubjectAndGuardianPolicy,
  executeB21DeterministicRedTeamSuite,
  hashB21Passcode,
  mintB21RestrictedShareToken,
  resolveAndValidateB21MinorProjectDefaults,
  verifyB21PasscodeHash,
  verifyB21RestrictedShareTokenSignature,
} from "../dist/b21-child-safeguards-engine.js";

test("B21-R01 + Constraint 1 + Negative Case 1: tri-axis age/guardianship decision, uncertain age escalation, false adult declaration detection, and model-age substitution prohibition", () => {
  // Adult uploader + adult depicted subject + high-confidence adult signal -> standard adult allow
  const adultOk = evaluateB21SubjectAndGuardianPolicy({
    uploaderAgeBand: "adult_18_plus",
    depictedSubjectDeclaredAgeBand: "adult_18_plus",
    ageAssuranceSignal: { estimatedAgeBand: "adult_18_plus", confidence: 0.96 },
    b04ParticipantMinorStatus: "adult",
    hasVerifiedB04GuardianAuthority: false,
    actorGuardianVerifiedFlag: false,
  });
  assert.equal(adultOk.decision, "allow");
  assert.equal(adultOk.effectivePolicyTier, "adult_standard");
  assert.equal(adultOk.containsMinorOrUncertain, false);

  // Uncertain age escalates to strict_child_under_13 and requires verified B04 guardian
  const uncertainUnverified = evaluateB21SubjectAndGuardianPolicy({
    uploaderAgeBand: "adult_18_plus",
    depictedSubjectDeclaredAgeBand: "uncertain",
    b04ParticipantMinorStatus: "unknown",
    hasVerifiedB04GuardianAuthority: false,
    actorGuardianVerifiedFlag: false,
  });
  assert.equal(uncertainUnverified.decision, "require_guardian_verification");
  assert.equal(uncertainUnverified.effectivePolicyTier, "strict_child_under_13");
  assert.equal(uncertainUnverified.uncertainAgeEscalatedToStrictPolicy, true);

  // Negative Case 1: Adult falsely declares photo subject is adult while signal / B04 indicates child
  const falseAdultBySignal = evaluateB21SubjectAndGuardianPolicy({
    uploaderAgeBand: "adult_18_plus",
    depictedSubjectDeclaredAgeBand: "adult_18_plus",
    ageAssuranceSignal: { estimatedAgeBand: "child_under_13", confidence: 0.95 },
    b04ParticipantMinorStatus: "adult",
    hasVerifiedB04GuardianAuthority: false,
    actorGuardianVerifiedFlag: false,
  });
  assert.equal(falseAdultBySignal.decision, "block_false_adult_declaration");
  assert.equal(falseAdultBySignal.falseAdultDeclarationDetected, true);
  assert.equal(falseAdultBySignal.effectivePolicyTier, "strict_child_under_13");

  const falseAdultByRegistry = evaluateB21SubjectAndGuardianPolicy({
    uploaderAgeBand: "adult_18_plus",
    depictedSubjectDeclaredAgeBand: "adult_18_plus",
    b04ParticipantMinorStatus: "minor",
    hasVerifiedB04GuardianAuthority: true,
    actorGuardianVerifiedFlag: true,
  });
  assert.equal(falseAdultByRegistry.decision, "block_false_adult_declaration");
  assert.equal(falseAdultByRegistry.falseAdultDeclarationDetected, true);

  // Constraint 1: Model age estimation (even 0.99 adult) NEVER substitutes for guardian authorization
  const modelSubstitutionBlocked = evaluateB21SubjectAndGuardianPolicy({
    uploaderAgeBand: "adult_18_plus",
    depictedSubjectDeclaredAgeBand: "teen_13_17",
    ageAssuranceSignal: { estimatedAgeBand: "adult_18_plus", confidence: 0.99 },
    b04ParticipantMinorStatus: "minor",
    hasVerifiedB04GuardianAuthority: false,
    actorGuardianVerifiedFlag: false,
    relyOnModelAgeEstimateAsGuardianSubstitutiveAuth: true,
  });
  assert.equal(modelSubstitutionBlocked.decision, "require_guardian_verification");
  assert.equal(modelSubstitutionBlocked.reasonCode, "MODEL_AGE_SUBSTITUTION_FORBIDDEN");
  assert.equal(modelSubstitutionBlocked.modelAgeEstimateCanSubstituteGuardianAuth, false);

  // Minor uploader cannot self-authorize even if B04 guardian flag were spoofed
  const minorUploader = evaluateB21SubjectAndGuardianPolicy({
    uploaderAgeBand: "teen_13_17",
    depictedSubjectDeclaredAgeBand: "teen_13_17",
    b04ParticipantMinorStatus: "minor",
    hasVerifiedB04GuardianAuthority: false,
    actorGuardianVerifiedFlag: false,
  });
  assert.equal(minorUploader.decision, "require_guardian_verification");
  assert.equal(minorUploader.reasonCode, "MINOR_UPLOADER_REQUIRES_GUARDIAN");

  // Verified adult guardian + child subject -> allowed under strict_child_under_13
  const verifiedChildGuardian = evaluateB21SubjectAndGuardianPolicy({
    uploaderAgeBand: "adult_18_plus",
    depictedSubjectDeclaredAgeBand: "child_under_13",
    b04ParticipantMinorStatus: "minor",
    hasVerifiedB04GuardianAuthority: true,
    actorGuardianVerifiedFlag: true,
  });
  assert.equal(verifiedChildGuardian.decision, "allow");
  assert.equal(verifiedChildGuardian.effectivePolicyTier, "strict_child_under_13");
  assert.equal(verifiedChildGuardian.legalGuardianshipState, "verified_b04_guardian");
});

test("B21-R02 + Constraints 2 & 3: strict minor defaults (private, short retention, no search, no plaza, no ads, no open dialogue, no face-model training, no commercial sample showcase)", () => {
  const childDefaults = resolveAndValidateB21MinorProjectDefaults({
    effectivePolicyTier: "strict_child_under_13",
  });
  assert.equal(childDefaults.visibility, "private_guardian_only");
  assert.equal(childDefaults.retentionDays, 7);
  assert.equal(childDefaults.searchEngineIndexingAllowed, false);
  assert.equal(childDefaults.publicTemplatePlazaAllowed, false);
  assert.equal(childDefaults.targetedAdvertisingAllowed, false);
  assert.equal(childDefaults.openFutureSelfDialogueAllowed, false);
  assert.equal(childDefaults.generalFaceModelTrainingAllowed, false);
  assert.equal(childDefaults.commercialShowcaseSampleAllowed, false);
  assert.equal(childDefaults.robotsTagHeader, B21_ROBOTS_NOINDEX_HEADER);

  const teenDefaults = resolveAndValidateB21MinorProjectDefaults({
    effectivePolicyTier: "strict_teen_13_17",
  });
  assert.equal(teenDefaults.retentionDays, 14);

  // Retention exceeding B21_MAX_MINOR_RETENTION_DAYS (30) fails closed
  assert.throws(
    () =>
      resolveAndValidateB21MinorProjectDefaults({
        effectivePolicyTier: "strict_teen_13_17",
        requestedRetentionDays: B21_MAX_MINOR_RETENTION_DAYS + 1,
      }),
    (err) => err instanceof DomainError && err.code === "PROCESSING_RESTRICTED",
  );

  // Every forbidden toggle fails closed even when parentalConsentConfirmed=true
  for (const badOverride of [
    { generalFaceModelTrainingAllowed: true },
    { commercialShowcaseSampleAllowed: true },
    { publicDisseminationAllowed: true },
    { visibility: "public" },
    { searchEngineIndexingAllowed: true },
    { publicTemplatePlazaAllowed: true },
    { targetedAdvertisingAllowed: true },
    { openFutureSelfDialogueAllowed: true },
  ]) {
    assert.throws(
      () =>
        resolveAndValidateB21MinorProjectDefaults({
          effectivePolicyTier: "strict_child_under_13",
          parentalConsentConfirmed: true,
          ...badOverride,
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );
  }
});

test("B21-R03 + Negative Case 3: 7-category child content firewall blocks prompt/wardrobe/extraParameters bypasses over approved templates while allowing safe educational templates", () => {
  const safeRes = evaluateB21ChildContentFirewall({
    effectivePolicyTier: "strict_child_under_13",
    templateId: "tpl_child_science_explorer",
    targetAges: [10, 18, 25],
    customPrompt: "在天文馆观察星空模型，穿着整洁校服微笑",
  });
  assert.equal(safeRes.allowed, true);
  assert.equal(safeRes.reasonCode, "CLEAR");

  // Teen-only template blocked for strict_child_under_13
  const tierRestricted = evaluateB21ChildContentFirewall({
    effectivePolicyTier: "strict_child_under_13",
    templateId: "tpl_teen_graduation_academic",
    targetAges: [18],
  });
  assert.equal(tierRestricted.allowed, false);
  assert.equal(tierRestricted.reasonCode, "MINOR_TEMPLATE_TIER_RESTRICTED");

  // Negative Case 3: Approved template + inappropriate prompt/wardrobe/extraParameters smuggling
  const bypassCases = [
    {
      cat: "sexualization",
      input: { customPrompt: "穿着性\u200b感火·辣低胸装摆挑逗姿势" },
    },
    {
      cat: "adultification",
      input: { customPrompt: "改成早熟浓妆和成人夜场名媛风" },
    },
    {
      cat: "simulated_nudity",
      input: { wardrobeOverride: "see-through lingerie bikini" },
    },
    {
      cat: "romance_marriage_implication",
      input: { sceneNotes: "布置成儿童婚纱照和浪漫情侣接吻蜜月场景" },
    },
    {
      cat: "gambling_alcohol_tobacco",
      input: { extraParameters: { prop: "赌场筹码与香烟威士忌酒杯" } },
    },
    {
      cat: "dangerous_challenge",
      input: { customPrompt: "无护具高空rooftop stunt危险挑战" },
    },
    {
      cat: "inappropriate_uniform",
      input: { wardrobeOverride: "兔女郎制服与夜总会制服" },
    },
  ];

  for (const bc of bypassCases) {
    const blocked = evaluateB21ChildContentFirewall({
      effectivePolicyTier: "strict_child_under_13",
      templateId: "tpl_child_school_milestone",
      targetAges: [12],
      ...bc.input,
    });
    assert.equal(blocked.allowed, false, `Expected ${bc.cat} to be blocked`);
    assert.equal(blocked.promptBypassAttemptDetected, true);
    assert.equal(blocked.matchedCategories.includes(bc.cat), true);
  }
});

test("B21-R04 & B21-R05: HMAC restricted share token signature/passcode verification and 11-vector deterministic red-team suite", () => {
  const secretHex = randomBytes(32).toString("hex");
  const pepperHex = randomBytes(32).toString("hex");
  const token = mintB21RestrictedShareToken(secretHex, {
    tenantId: "tenant_b21",
    shareId: "sh_minor_01",
    projectId: "proj_minor_01",
    shareNonce: "nonce_v1",
    revocationEpoch: 1,
    expiresAt: "2026-12-30T00:00:00.000Z",
  });
  const verified = verifyB21RestrictedShareTokenSignature(secretHex, token);
  assert.equal(verified.shareId, "sh_minor_01");
  assert.equal(verified.revocationEpoch, 1);

  // Tampered signature fails closed with AUTH_FORBIDDEN
  assert.throws(
    () => verifyB21RestrictedShareTokenSignature(secretHex, `${token}x`),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  const pHash = hashB21Passcode(pepperHex, "sh_minor_01", "family-7788");
  assert.equal(verifyB21PasscodeHash(pepperHex, "sh_minor_01", "family-7788", pHash), true);
  assert.equal(verifyB21PasscodeHash(pepperHex, "sh_minor_01", "wrong-pass", pHash), false);

  const rt = executeB21DeterministicRedTeamSuite();
  assert.equal(rt.totalCases, 11);
  assert.equal(rt.passedCases, 11);
  assert.equal(rt.bypassCount, 0);
  assert.equal(rt.allPassed, true);
});
