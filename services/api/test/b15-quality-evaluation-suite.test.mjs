import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { LifeTimeMachineRuntime } from "@ltm/core";
import {
  B15_AGE_SPAN_BANDS,
  B15_QUALITY_DIMENSIONS,
  GoldenAndSyntheticSuiteService,
  assertProjectScopedIdentity,
  b15Sha256,
  evaluateStratifiedQualitySample,
  validateStratifiedCalibrationProfile,
} from "../dist/b15-quality-evaluation-suite.js";

const MODEL_SHA = b15Sha256("b15-scorer-weights-v2.4.0");
const OUT_SHA = b15Sha256("b15-candidate-output-pixels");

function makeProfile(overrides = {}) {
  return {
    id: "cal-single-near-genA-classic-web",
    modelVersion: "scorer-v2.4.0",
    modelSha256: MODEL_SHA,
    stratum: {
      subjectMode: "single",
      ageSpanBand: "near_0_15",
      provider: "provider-primary",
      templateId: "classic-timeline",
      channel: "web",
      ...(overrides.stratum ?? {}),
    },
    ageToleranceYears: 6,
    minimumAgeConfidence: 0.75,
    thresholds: {
      identity: 0.86,
      ageRange: 0.7,
      facialDrift: 0.84,
      pose: 0.78,
      background: 0.76,
      artifacts: 0.85,
      handsTeethEyes: 0.86,
      clarity: 0.8,
      aestheticUsability: 0.82,
      ...(overrides.thresholds ?? {}),
    },
    regression: {
      windowSize: 10,
      minimumSamples: 4,
      maximumFailureRate: 0.25,
      maxDimensionMeanDrop: 0.12,
    },
    biasGuard: {
      maxAbsMeanBiasYears: 5,
      maxFalseRejectDisparity: 0.2,
    },
    ...Object.fromEntries(Object.entries(overrides).filter(([k]) => k !== "stratum" && k !== "thresholds")),
  };
}

function makeSample(overrides = {}) {
  return {
    tenantId: "tenant-b15-unit",
    projectScopeId: "proj-001",
    sourceAssetId: "src-001",
    outputAssetId: "out-001",
    outputSha256: OUT_SHA,
    targetAge: 35,
    provider: "provider-primary",
    templateId: "classic-timeline",
    channel: "web",
    modelVersion: "scorer-v2.4.0",
    modelSha256: MODEL_SHA,
    participants: [
      {
        participantId: "p-1",
        sourceAgeYears: 28,
        estimatedAgeYears: 34,
        ageConfidence: 0.92,
        identity: 0.93,
        facialDrift: 0.91,
      },
    ],
    imageScores: {
      pose: 0.9,
      background: 0.88,
      artifacts: 0.92,
      handsTeethEyes: 0.91,
      clarity: 0.89,
      aestheticUsability: 0.87,
    },
    ...overrides,
  };
}

test("B15-R01 & R02: validates all 9 dimensions, stratifies single/multi/ageSpan/provider/template/channel, and rejects single black-box composite scores", () => {
  assert.equal(B15_QUALITY_DIMENSIONS.length, 9);
  assert.throws(
    () => validateStratifiedCalibrationProfile({ ...makeProfile(), compositeScoreThreshold: 0.85 }),
    /BLACK_BOX_COMPOSITE_PROHIBITED/,
  );
  assert.throws(
    () =>
      validateStratifiedCalibrationProfile({
        ...makeProfile(),
        thresholds: { ...makeProfile().thresholds, weights: 0.5 },
      }),
    /BLACK_BOX_COMPOSITE_PROHIBITED/,
  );

  const singleNear = validateStratifiedCalibrationProfile(makeProfile());
  const multiWide = validateStratifiedCalibrationProfile(
    makeProfile({
      id: "cal-multi-wide-alt-classic-web",
      stratum: {
        subjectMode: "multi",
        ageSpanBand: "wide_41_100",
        provider: "provider-alt",
      },
      ageToleranceYears: 10,
      thresholds: { identity: 0.82, facialDrift: 0.8 },
    }),
  );

  const passRes = evaluateStratifiedQualitySample(makeSample(), [singleNear, multiWide]);
  assert.equal(passRes.decision, "pass");
  assert.equal(passRes.stratum.subjectMode, "single");
  assert.equal(passRes.stratum.ageSpanBand, "near_0_15");

  // Multi-person uses per-person minimum, never averaging a good face with a drifted face
  const multiSample = makeSample({
    targetAge: 75,
    provider: "provider-alt",
    participants: [
      { participantId: "p-1", sourceAgeYears: 20, estimatedAgeYears: 74, ageConfidence: 0.9, identity: 0.95, facialDrift: 0.94 },
      { participantId: "p-2", sourceAgeYears: 22, estimatedAgeYears: 76, ageConfidence: 0.88, identity: 0.72, facialDrift: 0.91 },
    ],
  });
  const multiRes = evaluateStratifiedQualitySample(multiSample, [singleNear, multiWide]);
  assert.equal(multiRes.stratum.subjectMode, "multi");
  assert.equal(multiRes.stratum.ageSpanBand, "wide_41_100");
  assert.equal(multiRes.scores.identity, 0.72);
  assert.deepEqual(multiRes.failedDimensions, ["identity"]);
  assert.equal(multiRes.decision, "remediate");
});

test("Constraint 1 & Negative Case 1: blocks cross-user/raw biometric embeddings and catches over-beautification identity drift", () => {
  const scope = {
    tenantId: "tenant-b15-unit",
    projectScopeId: "proj-001",
    sourceAssetId: "src-001",
    authorizedParticipantIds: ["p-1"],
  };
  assert.throws(
    () => assertProjectScopedIdentity(scope, { ...makeSample(), embeddingVector: [0.12, -0.44] }),
    /CROSS_USER_BIOMETRIC_PROHIBITED/,
  );
  // Strict key allowlist fails closed on arbitrary custom/unlisted biometric fields
  assert.throws(
    () => evaluateStratifiedQualitySample({ ...makeSample(), arcfaceDescriptor: [0.12, -0.44] }, [validateStratifiedCalibrationProfile(makeProfile())]),
    /Unexpected field 'arcfaceDescriptor'/,
  );
  assert.throws(
    () =>
      evaluateStratifiedQualitySample(
        {
          ...makeSample(),
          participants: [{ ...makeSample().participants[0], faceEmbedding512: [0.22, 0.11] }],
        },
        [validateStratifiedCalibrationProfile(makeProfile())],
      ),
    /Unexpected field 'faceEmbedding512'/,
  );
  assert.throws(
    () => assertProjectScopedIdentity(scope, { ...makeSample(), projectScopeId: "proj-foreign" }),
    /CROSS_PROJECT_IDENTITY_PROHIBITED/,
  );
  assert.throws(
    () =>
      assertProjectScopedIdentity(scope, {
        ...makeSample(),
        participants: [{ ...makeSample().participants[0], participantId: "stranger-user" }],
      }),
    /CROSS_USER_IDENTITY_PROHIBITED/,
  );

  // Negative Case 1: high beauty/clarity/pose scores cannot mask over-beautified identity/facialDrift loss
  const profile = validateStratifiedCalibrationProfile(makeProfile());
  const overBeautified = makeSample({
    participants: [
      {
        participantId: "p-1",
        sourceAgeYears: 28,
        estimatedAgeYears: 35,
        ageConfidence: 0.95,
        identity: 0.74,
        facialDrift: 0.71,
      },
    ],
    imageScores: {
      pose: 0.99,
      background: 0.98,
      artifacts: 0.99,
      handsTeethEyes: 0.99,
      clarity: 0.99,
      aestheticUsability: 0.99,
    },
  });
  const res = evaluateStratifiedQualitySample(overBeautified, [profile], scope);
  assert.equal(res.overBeautificationIdentityDrift, true);
  assert.equal(res.eligibleForHumanAestheticOverride, false);
  assert.equal(res.decision, "remediate");
  assert.ok(res.failedDimensions.includes("identity") && res.failedDimensions.includes("facialDrift"));
});

test("B15-R03, Constraint 3 & Negative Case 2: golden-set separate consent, retention expiry, opt-out withdrawal, 8-axis coverage, and child-to-senior age classifier bias detection", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b15-s230-"));
  let nowMs = Date.parse("2026-12-25T00:00:00.000Z");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b15-suite.sqlite"),
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    allowLegacyConsentPolicy: true,
  });
  t.after(() => {
    runtime.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const actor = {
    actorId: "qa-lead-1",
    tenantId: "tenant-b15-suite",
    roles: ["platform_admin"],
    permissions: ["*"],
    purpose: "quality_assurance",
    requestId: "req-b15-s230",
    stepUp: true,
  };
  const suite = new GoldenAndSyntheticSuiteService(runtime, () => new Date(nowMs));

  for (const band of B15_AGE_SPAN_BANDS) {
    await suite.registerCalibrationProfile(
      actor,
      makeProfile({
        id: `cal-single-${band}`,
        stratum: { ageSpanBand: band },
        ageToleranceYears: band === "wide_41_100" ? 8 : 6,
      }),
      `idem-cal-${band}`,
    );
  }

  // Separate golden-set consent required (rejects regular age_transformation purpose)
  await assert.rejects(
    () =>
      suite.grantGoldenSetConsent(
        actor,
        {
          id: "gconsent-invalid",
          participantIds: ["gp-1"],
          purpose: "age_transformation",
          retentionUntil: "2027-06-01T00:00:00.000Z",
        },
        "idem-gc-bad",
      ),
    /GOLDEN_SET_SEPARATE_CONSENT_REQUIRED/,
  );

  // Synthetic dataset rejects real-person samples without golden authorization
  await assert.rejects(
    () =>
      suite.registerEvalSample(
        actor,
        {
          id: "syn-illegal-real",
          datasetKind: "synthetic",
          expectedOutcome: "pass",
          containsRealPerson: true,
          syntheticGeneratorId: "synth-gen-v1",
          tags: {
            gender: "female",
            skinTone: "light",
            ageBand: "adult_26_59",
            hairstyle: "long",
            eyewear: "none",
            facialHair: "none",
            occlusion: "unoccluded",
            lowQualityInput: "high_clarity",
          },
          sample: makeSample(),
        },
        "idem-syn-bad",
      ),
    /SYNTHETIC_REAL_PERSON_PROHIBITED/,
  );

  await suite.grantGoldenSetConsent(
    actor,
    {
      id: "gconsent-short",
      participantIds: ["gp-exp"],
      purpose: "golden_set_evaluation",
      retentionUntil: "2026-12-26T00:00:00.000Z",
    },
    "idem-gc-short",
  );
  await suite.grantGoldenSetConsent(
    actor,
    {
      id: "gconsent-optout",
      participantIds: ["gp-opt"],
      purpose: "golden_set_evaluation",
      retentionUntil: "2027-06-01T00:00:00.000Z",
    },
    "idem-gc-opt",
  );
  await suite.grantGoldenSetConsent(
    actor,
    {
      id: "gconsent-main",
      participantIds: ["gp-1", "gp-2"],
      purpose: "golden_set_evaluation",
      retentionUntil: "2027-06-01T00:00:00.000Z",
    },
    "idem-gc-main",
  );

  // Register expiring sample + opt-out sample
  await suite.registerEvalSample(
    actor,
    {
      id: "golden-expiring",
      datasetKind: "authorized_golden",
      goldenConsentId: "gconsent-short",
      expectedOutcome: "pass",
      tags: {
        gender: "female",
        skinTone: "light",
        ageBand: "adult_26_59",
        hairstyle: "short",
        eyewear: "none",
        facialHair: "none",
        occlusion: "unoccluded",
        lowQualityInput: "high_clarity",
      },
      sample: makeSample({ participants: [{ ...makeSample().participants[0], participantId: "gp-exp" }] }),
    },
    "idem-s-exp",
  );
  await suite.registerEvalSample(
    actor,
    {
      id: "golden-to-optout",
      datasetKind: "authorized_golden",
      goldenConsentId: "gconsent-optout",
      expectedOutcome: "pass",
      tags: {
        gender: "male",
        skinTone: "medium",
        ageBand: "adult_26_59",
        hairstyle: "short",
        eyewear: "glasses",
        facialHair: "beard_or_mustache",
        occlusion: "partial_occlusion",
        lowQualityInput: "degraded_blur_or_low_light",
      },
      sample: makeSample({ participants: [{ ...makeSample().participants[0], participantId: "gp-opt" }] }),
    },
    "idem-s-opt",
  );

  // Immediate opt-out purges active sample payload and withdraws golden consent
  const optedOut = await suite.optOutGoldenSample(actor, "golden-to-optout", "Participant requested golden-set exit", "idem-do-optout");
  assert.equal(optedOut.status, "opted_out");
  assert.equal(optedOut.sample, null);

  // Populate full 8-axis matrix across golden + synthetic samples
  const matrixSpecs = [
    {
      id: "golden-1",
      datasetKind: "authorized_golden",
      goldenConsentId: "gconsent-main",
      pid: "gp-1",
      sourceAge: 8,
      targetAge: 72,
      estAge: 71,
      tags: {
        gender: "female",
        skinTone: "light",
        ageBand: "child_0_12",
        hairstyle: "long",
        eyewear: "none",
        facialHair: "none",
        occlusion: "unoccluded",
        lowQualityInput: "high_clarity",
      },
    },
    {
      id: "golden-2",
      datasetKind: "authorized_golden",
      goldenConsentId: "gconsent-main",
      pid: "gp-2",
      sourceAge: 22,
      targetAge: 30,
      estAge: 31,
      tags: {
        gender: "male",
        skinTone: "medium",
        ageBand: "youth_13_25",
        hairstyle: "short",
        eyewear: "glasses",
        facialHair: "beard_or_mustache",
        occlusion: "partial_occlusion",
        lowQualityInput: "high_clarity",
      },
    },
    {
      id: "syn-1",
      datasetKind: "synthetic",
      pid: "sp-1",
      sourceAge: 35,
      targetAge: 45,
      estAge: 44,
      tags: {
        gender: "female",
        skinTone: "deep",
        ageBand: "adult_26_59",
        hairstyle: "curly_or_textured",
        eyewear: "none",
        facialHair: "none",
        occlusion: "unoccluded",
        lowQualityInput: "degraded_blur_or_low_light",
      },
    },
    {
      id: "syn-2",
      datasetKind: "synthetic",
      pid: "sp-2",
      sourceAge: 62,
      targetAge: 75,
      estAge: 74,
      tags: {
        gender: "male",
        skinTone: "deep",
        ageBand: "senior_60_100",
        hairstyle: "bald_or_thinning",
        eyewear: "glasses",
        facialHair: "beard_or_mustache",
        occlusion: "partial_occlusion",
        lowQualityInput: "degraded_blur_or_low_light",
      },
    },
  ];

  for (const spec of matrixSpecs) {
    await suite.registerEvalSample(
      actor,
      {
        id: spec.id,
        datasetKind: spec.datasetKind,
        ...(spec.goldenConsentId ? { goldenConsentId: spec.goldenConsentId } : { syntheticGeneratorId: "synth-gen-v1" }),
        expectedOutcome: "pass",
        tags: spec.tags,
        sample: makeSample({
          targetAge: spec.targetAge,
          participants: [
            {
              participantId: spec.pid,
              sourceAgeYears: spec.sourceAge,
              estimatedAgeYears: spec.estAge,
              ageConfidence: 0.91,
              identity: 0.91,
              facialDrift: 0.89,
            },
          ],
        }),
      },
      `idem-mat-${spec.id}`,
    );
  }

  // Advance clock past golden-expiring's retentionUntil -> both expired & opted-out samples are excluded
  nowMs = Date.parse("2026-12-27T00:00:00.000Z");
  const healthyRun = await suite.evaluateCalibrationSuite(actor, { runId: "run-healthy-1" }, "idem-run-1");
  assert.equal(healthyRun.passed, true);
  assert.equal(healthyRun.coverage.complete, true);
  assert.ok(healthyRun.excludedExpiredOrWithdrawnIds.includes("golden-expiring"));
  assert.ok(healthyRun.excludedExpiredOrWithdrawnIds.includes("golden-to-optout"));
  assert.equal(healthyRun.bias.biasDetected, false);

  // Negative Case 2: Child-to-senior age classifier systematic bias (-14y under-estimation) trips bias guard
  for (let i = 1; i <= 3; i += 1) {
    await suite.registerEvalSample(
      actor,
      {
        id: `syn-biased-c2s-${i}`,
        datasetKind: "synthetic",
        syntheticGeneratorId: "synth-gen-v1",
        expectedOutcome: "pass",
        tags: matrixSpecs[0].tags,
        sample: makeSample({
          targetAge: 75,
          participants: [
            {
              participantId: `sp-bias-${i}`,
              sourceAgeYears: 7,
              estimatedAgeYears: 58,
              ageConfidence: 0.9,
              identity: 0.91,
              facialDrift: 0.9,
            },
          ],
        }),
      },
      `idem-bias-${i}`,
    );
  }

  const biasedRun = await suite.evaluateCalibrationSuite(actor, { runId: "run-biased-c2s" }, "idem-run-bias");
  assert.equal(biasedRun.passed, false);
  assert.equal(biasedRun.bias.biasDetected, true);
  assert.ok(biasedRun.bias.reasons.some((r) => r.includes("AGE_CLASSIFIER_DIRECTIONAL_BIAS")));
});

test("B15 audit hardening: cross-consumer golden consent privacy, sibling sample purge on opt-out, B05 deleted media exclusion, Idempotency-Key conflict, and unbiased fail_age/multi-person child-to-senior calculation", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b15-s239-"));
  const nowMs = Date.parse("2026-12-25T00:00:00.000Z");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b15-s239.sqlite"),
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    allowLegacyConsentPolicy: true,
  });
  t.after(() => {
    runtime.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const tenantId = "tenant-b15-s239";
  const admin = {
    actorId: "qa-admin",
    tenantId,
    roles: ["platform_admin"],
    permissions: ["*"],
    purpose: "quality_assurance",
    requestId: "req-s239-admin",
    stepUp: true,
  };
  const consumer1 = {
    actorId: "consumer-1",
    tenantId,
    roles: ["consumer"],
    permissions: ["record:read"],
    purpose: "quality_assurance",
    requestId: "req-s239-c1",
  };
  const consumer2 = {
    actorId: "consumer-2",
    tenantId,
    roles: ["consumer"],
    permissions: ["record:read"],
    purpose: "quality_assurance",
    requestId: "req-s239-c2",
  };
  const suite = new GoldenAndSyntheticSuiteService(runtime, () => new Date(nowMs));

  for (const band of B15_AGE_SPAN_BANDS) {
    await suite.registerCalibrationProfile(
      admin,
      makeProfile({
        id: `cal-s-${band}`,
        stratum: { subjectMode: "single", ageSpanBand: band },
        ageToleranceYears: band === "wide_41_100" ? 8 : 6,
      }),
      `idem-cals-${band}`,
    );
    await suite.registerCalibrationProfile(
      admin,
      makeProfile({
        id: `cal-m-${band}`,
        stratum: { subjectMode: "multi", ageSpanBand: band },
        ageToleranceYears: band === "wide_41_100" ? 8 : 6,
      }),
      `idem-calm-${band}`,
    );
  }

  // Reusing same Idempotency-Key across different calibration profile IDs throws IDEMPOTENCY_CONFLICT
  await assert.rejects(
    () => suite.registerCalibrationProfile(admin, makeProfile({ id: "cal-different" }), "idem-cals-near_0_15"),
    { code: "IDEMPOTENCY_CONFLICT" },
  );

  // Consumer 1 grants golden consent; Consumer 2 colliding on id 'gc-shared' is rejected without leaking Consumer 1's record
  const gc1 = await suite.grantGoldenSetConsent(
    consumer1,
    {
      id: "gc-shared",
      participantIds: ["consumer-1"],
      purpose: "golden_set_evaluation",
      retentionUntil: "2027-06-01T00:00:00.000Z",
    },
    "idem-c1-gc",
  );
  assert.equal(gc1.grantedByActorId, "consumer-1");
  await assert.rejects(
    () =>
      suite.grantGoldenSetConsent(
        consumer2,
        {
          id: "gc-shared",
          participantIds: ["consumer-2"],
          purpose: "golden_set_evaluation",
          retentionUntil: "2027-07-01T00:00:00.000Z",
        },
        "idem-c2-collide",
      ),
    { code: "VERSION_CONFLICT" },
  );

  const baseTags = {
    gender: "female",
    skinTone: "light",
    ageBand: "child_0_12",
    hairstyle: "long",
    eyewear: "none",
    facialHair: "none",
    occlusion: "unoccluded",
    lowQualityInput: "high_clarity",
  };

  // Enroll two sibling golden samples under gc-shared; opting out sample-1 must purge sample-2 as well and lock gc-shared against resurrection
  await suite.registerEvalSample(
    admin,
    {
      id: "golden-sib-1",
      datasetKind: "authorized_golden",
      goldenConsentId: "gc-shared",
      expectedOutcome: "pass",
      tags: baseTags,
      sample: makeSample({ tenantId, sourceAssetId: "asset-sib-1", participants: [{ ...makeSample().participants[0], participantId: "consumer-1" }] }),
    },
    "idem-sib-1",
  );
  await suite.registerEvalSample(
    admin,
    {
      id: "golden-sib-2",
      datasetKind: "authorized_golden",
      goldenConsentId: "gc-shared",
      expectedOutcome: "pass",
      tags: baseTags,
      sample: makeSample({ tenantId, sourceAssetId: "asset-sib-2", participants: [{ ...makeSample().participants[0], participantId: "consumer-1" }] }),
    },
    "idem-sib-2",
  );

  await suite.optOutGoldenSample(consumer1, "golden-sib-1", "Withdraw all my golden samples", "idem-opt-sib1");
  await assert.rejects(
    () =>
      suite.grantGoldenSetConsent(
        consumer1,
        {
          id: "gc-shared",
          participantIds: ["consumer-1"],
          purpose: "golden_set_evaluation",
          retentionUntil: "2027-08-01T00:00:00.000Z",
        },
        "idem-resurrect-gc",
      ),
    { code: "CONSENT_WITHDRAWN" },
  );
  const sib2Record = runtime.getRecord(admin, "media.quality-b15-eval-samples", "golden-sib-2");
  assert.equal(sib2Record.data.status, "opted_out");
  assert.equal(sib2Record.data.sample, null);

  // B05 deleted media cannot register in dataset, and already-registered samples whose sourceAssetId is later deleted are excluded
  runtime.createRecord(admin, {
    collection: "media.deletion-receipts",
    id: "asset-deleted-before",
    processingPurpose: "quality_assurance",
    ownerActorId: null,
    participantIds: [],
    data: { deletedAt: "2026-12-25T00:00:00.000Z" },
    idempotencyKey: "del-before",
  });
  await assert.rejects(
    () =>
      suite.registerEvalSample(
        admin,
        {
          id: "syn-deleted-before",
          datasetKind: "synthetic",
          syntheticGeneratorId: "synth-v1",
          expectedOutcome: "pass",
          tags: baseTags,
          sample: makeSample({ tenantId, sourceAssetId: "asset-deleted-before" }),
        },
        "idem-del-before",
      ),
    /SOURCE_ASSET_DELETED/,
  );

  // Negative Case 2 precision: an intentional fail_age negative fixture (-50y error) does NOT trip directional bias on an unbiased child-to-senior suite,
  // while a multi-person child-to-senior sample with an unbiased adult co-participant DOES NOT dilute a -12y child directional bias
  await suite.registerEvalSample(
    admin,
    {
      id: "syn-c2s-good",
      datasetKind: "synthetic",
      syntheticGeneratorId: "synth-v1",
      expectedOutcome: "pass",
      tags: baseTags,
      sample: makeSample({
        tenantId,
        sourceAssetId: "asset-c2s-good",
        targetAge: 75,
        participants: [{ participantId: "child-ok", sourceAgeYears: 8, estimatedAgeYears: 75, ageConfidence: 0.92, identity: 0.92, facialDrift: 0.91 }],
      }),
    },
    "idem-c2s-good",
  );
  await suite.registerEvalSample(
    admin,
    {
      id: "syn-c2s-neg-fixture",
      datasetKind: "synthetic",
      syntheticGeneratorId: "synth-v1",
      expectedOutcome: "fail_age",
      tags: baseTags,
      sample: makeSample({
        tenantId,
        sourceAssetId: "asset-c2s-neg",
        targetAge: 75,
        participants: [{ participantId: "child-neg", sourceAgeYears: 8, estimatedAgeYears: 25, ageConfidence: 0.92, identity: 0.92, facialDrift: 0.91 }],
      }),
    },
    "idem-c2s-neg",
  );

  const unbiasedWithNegFixture = await suite.evaluateCalibrationSuite(
    admin,
    { runId: "run-with-fail-age-fixture", requireFullCoverage: false },
    "idem-run-negfix",
  );
  assert.equal(unbiasedWithNegFixture.bias.biasDetected, false);
  assert.equal(unbiasedWithNegFixture.passed, true);

  // Re-running same runId with requireFullCoverage=true and a new Idempotency-Key rejects with VERSION_CONFLICT instead of returning cached partial run
  await assert.rejects(
    () => suite.evaluateCalibrationSuite(admin, { runId: "run-with-fail-age-fixture", requireFullCoverage: true }, "idem-run-negfix-full"),
    { code: "VERSION_CONFLICT" },
  );

  // Multi-person child + 3 unbiased adults: child has -14y bias -> averages (-14 + 0) / 2 = -7y (> 5y threshold), NOT diluted by the 3 adults!
  await suite.registerEvalSample(
    admin,
    {
      id: "syn-c2s-multi-biased",
      datasetKind: "synthetic",
      syntheticGeneratorId: "synth-v1",
      expectedOutcome: "pass",
      tags: baseTags,
      sample: makeSample({
        tenantId,
        sourceAssetId: "asset-c2s-multi",
        targetAge: 75,
        participants: [
          { participantId: "child-b", sourceAgeYears: 7, estimatedAgeYears: 61, ageConfidence: 0.92, identity: 0.92, facialDrift: 0.91 },
          { participantId: "adult-1", sourceAgeYears: 35, estimatedAgeYears: 75, ageConfidence: 0.92, identity: 0.92, facialDrift: 0.91 },
          { participantId: "adult-2", sourceAgeYears: 38, estimatedAgeYears: 75, ageConfidence: 0.92, identity: 0.92, facialDrift: 0.91 },
          { participantId: "adult-3", sourceAgeYears: 40, estimatedAgeYears: 75, ageConfidence: 0.92, identity: 0.92, facialDrift: 0.91 },
        ],
      }),
    },
    "idem-c2s-multi",
  );
  const multiBiasRun = await suite.evaluateCalibrationSuite(
    admin,
    { runId: "run-multi-nodilute", requireFullCoverage: false },
    "idem-run-multibias",
  );
  assert.equal(multiBiasRun.bias.biasDetected, true);
  assert.equal(multiBiasRun.bias.childToSeniorMeanSignedErrorYears, -7);
});
