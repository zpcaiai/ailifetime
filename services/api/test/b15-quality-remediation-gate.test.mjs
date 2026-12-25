import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { LifeTimeMachineRuntime, QUALITY_CONTROLS } from "@ltm/core";
import {
  B15_QUALITY_DIMENSIONS,
  b15Sha256,
  validateStratifiedCalibrationProfile,
} from "../dist/b15-quality-evaluation-suite.js";
import {
  ANTI_DOWNLOAD_PREVIEW_HEADERS,
  QualityRemediationAndGateService,
} from "../dist/b15-quality-remediation-gate.js";

const MODEL_SHA = b15Sha256("b15-scorer-weights-v2.4.0");

function makeProfile(overrides = {}) {
  return validateStratifiedCalibrationProfile({
    id: "cal-single-near-primary-classic-web",
    modelVersion: "scorer-v2.4.0",
    modelSha256: MODEL_SHA,
    stratum: {
      subjectMode: "single",
      ageSpanBand: "near_0_15",
      provider: "provider-primary",
      templateId: "classic-timeline",
      channel: "web",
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
    },
    baselineMeans: {
      identity: 0.92,
      aestheticUsability: 0.88,
    },
    regression: {
      windowSize: 4,
      minimumSamples: 3,
      maximumFailureRate: 0.5,
      maxDimensionMeanDrop: 0.12,
    },
    biasGuard: {
      maxAbsMeanBiasYears: 5,
      maxFalseRejectDisparity: 0.2,
    },
    ...overrides,
  });
}

function makeBudget(overrides = {}) {
  return {
    maxTotalAttempts: 4,
    maxTotalCostMinor: 260,
    paths: {
      auto_retry: { maxAttempts: 2, maxCostMinor: 100, unitCostMinor: 50 },
      alternate_provider: {
        maxAttempts: 1,
        maxCostMinor: 90,
        unitCostMinor: 90,
        alternateProviders: ["provider-backup-a"],
      },
      local_repair: { maxAttempts: 1, maxCostMinor: 40, unitCostMinor: 40 },
      human_review: { maxAttempts: 1, maxCostMinor: 30, unitCostMinor: 30 },
    },
    ...overrides,
  };
}

function makeSample(tag, overrides = {}) {
  return {
    tenantId: "tenant-b15-s231",
    projectScopeId: `proj-${tag}`,
    sourceAssetId: `src-${tag}`,
    outputAssetId: `out-${tag}`,
    outputSha256: b15Sha256(`pixels:${tag}`),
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
        estimatedAgeYears: 35,
        ageConfidence: 0.93,
        identity: 0.92,
        facialDrift: 0.91,
      },
    ],
    imageScores: {
      pose: 0.9,
      background: 0.89,
      artifacts: 0.92,
      handsTeethEyes: 0.91,
      clarity: 0.9,
      aestheticUsability: 0.89,
    },
    ...overrides,
  };
}

test("B15-R04: routes localized defects to local_repair and identity failures across auto_retry -> alternate_provider while strictly enforcing per-path and cumulative cost & attempt caps", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b15-s231-r04-"));
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b15-r04.sqlite"),
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    allowLegacyConsentPolicy: true,
  });
  t.after(() => {
    runtime.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const worker = {
    actorId: "b15-worker",
    tenantId: "tenant-b15-s231",
    roles: ["service_account"],
    permissions: ["*"],
    purpose: "quality_assurance",
    requestId: "req-r04",
  };
  const profile = makeProfile({
    regression: { windowSize: 20, minimumSamples: 15, maximumFailureRate: 0.8, maxDimensionMeanDrop: 0.25 },
  });
  const svc = new QualityRemediationAndGateService(runtime);

  // 1. Localized hand/artifact failure with healthy identity routes to local_repair first
  const localCase = await svc.evaluateAndRoute(
    worker,
    {
      caseId: "case-local-1",
      sample: makeSample("local-1", {
        imageScores: {
          pose: 0.9,
          background: 0.89,
          artifacts: 0.91,
          handsTeethEyes: 0.62,
          clarity: 0.9,
          aestheticUsability: 0.88,
        },
      }),
      budgetPolicy: makeBudget(),
      profiles: [profile],
    },
    "idem-local-eval",
  );
  assert.equal(localCase.remediationCase.recommendedPath, "local_repair");
  const afterRepair = await svc.dispatchRemediationAttempt(
    worker,
    { caseId: "case-local-1", path: "local_repair" },
    "idem-local-d1",
  );
  assert.equal(afterRepair.pathLedger.local_repair.attemptsUsed, 1);
  assert.equal(afterRepair.totalCostMinorSpent, 40);
  // Idempotent replay does not double-spend or double-count
  const replayRepair = await svc.dispatchRemediationAttempt(
    worker,
    { caseId: "case-local-1", path: "local_repair" },
    "idem-local-d1",
  );
  assert.equal(replayRepair.totalCostMinorSpent, 40);
  // Second local_repair attempt exceeds maxAttempts=1 and cascades recommendation to auto_retry
  await assert.rejects(
    () => svc.dispatchRemediationAttempt(worker, { caseId: "case-local-1", path: "local_repair" }, "idem-local-d2"),
    /REMEDIATION_CAP_EXCEEDED/,
  );

  // 2. Identity drift routes auto_retry (x2) -> alternate_provider (x1) -> budget exhaustion
  const idFail = await svc.evaluateAndRoute(
    worker,
    {
      caseId: "case-id-drift",
      sample: makeSample("id-drift", {
        participants: [
          {
            participantId: "p-1",
            sourceAgeYears: 28,
            estimatedAgeYears: 35,
            ageConfidence: 0.92,
            identity: 0.7,
            facialDrift: 0.72,
          },
        ],
      }),
      budgetPolicy: makeBudget({ maxTotalCostMinor: 190, maxTotalAttempts: 3 }),
      profiles: [profile],
    },
    "idem-id-eval",
  );
  assert.equal(idFail.remediationCase.recommendedPath, "auto_retry");
  await svc.dispatchRemediationAttempt(worker, { caseId: "case-id-drift" }, "idem-id-r1");
  const afterR2 = await svc.dispatchRemediationAttempt(worker, { caseId: "case-id-drift" }, "idem-id-r2");
  assert.equal(afterR2.totalCostMinorSpent, 100);
  assert.equal(afterR2.recommendedPath, "alternate_provider");

  // Rejects primary provider masquerading as alternate_provider
  await assert.rejects(
    () =>
      svc.dispatchRemediationAttempt(
        worker,
        { caseId: "case-id-drift", path: "alternate_provider", alternateProvider: "provider-primary" },
        "idem-alt-bad",
      ),
    /ALTERNATE_PROVIDER_INVALID/,
  );

  const afterAlt = await svc.dispatchRemediationAttempt(
    worker,
    { caseId: "case-id-drift", path: "alternate_provider", alternateProvider: "provider-backup-a" },
    "idem-alt-ok",
  );
  assert.equal(afterAlt.totalCostMinorSpent, 190);
  assert.equal(afterAlt.recommendedPath, null);
  assert.equal(afterAlt.state, "exhausted_rejected");

  // Next dispatch hits cumulative cap and rejects with REMEDIATION_CAP_EXCEEDED
  await assert.rejects(
    () => svc.dispatchRemediationAttempt(worker, { caseId: "case-id-drift", path: "local_repair" }, "idem-over-cap"),
    /REMEDIATION_CAP_EXCEEDED/,
  );

  // Aesthetic case whose budget is exhausted by local_repair transitions to exhausted_rejected and blocks human_review bypass
  const reviewer = {
    actorId: "mod-cap-check",
    tenantId: "tenant-b15-s231",
    roles: ["moderator"],
    permissions: ["*"],
    purpose: "quality_assurance",
    requestId: "req-r04-rev",
    stepUp: true,
  };
  await svc.evaluateAndRoute(
    worker,
    {
      caseId: "case-aes-tight-budget",
      sample: makeSample("aes-tight", {
        imageScores: {
          pose: 0.9,
          background: 0.89,
          artifacts: 0.92,
          handsTeethEyes: 0.91,
          clarity: 0.9,
          aestheticUsability: 0.74,
        },
      }),
      budgetPolicy: makeBudget({
        maxTotalAttempts: 1,
        maxTotalCostMinor: 40,
        paths: {
          auto_retry: { maxAttempts: 0, maxCostMinor: 0, unitCostMinor: 50 },
          alternate_provider: { maxAttempts: 0, maxCostMinor: 0, unitCostMinor: 90, alternateProviders: ["provider-backup-a"] },
          local_repair: { maxAttempts: 1, maxCostMinor: 40, unitCostMinor: 40 },
          human_review: { maxAttempts: 1, maxCostMinor: 30, unitCostMinor: 30 },
        },
      }),
      profiles: [profile],
    },
    "idem-aes-tight-eval",
  );
  const afterLocalExhaust = await svc.dispatchRemediationAttempt(
    worker,
    { caseId: "case-aes-tight-budget", path: "local_repair" },
    "idem-aes-tight-local",
  );
  assert.equal(afterLocalExhaust.state, "exhausted_rejected");
  await svc.recordReviewPreview(reviewer, "case-aes-tight-budget");
  const verTight = runtime.getRecord(worker, "media.quality-b15-remediations", "case-aes-tight-budget").version;
  await assert.rejects(
    () =>
      svc.decideHumanReview(
        reviewer,
        "case-aes-tight-budget",
        {
          action: "propose",
          decision: "approve",
          expectedVersion: verTight,
          reason: "Attempting human review after total budget was spent",
          ticket: "QA-CAP-1",
          confirmNoIdentityDrift: true,
        },
        "idem-aes-tight-bypass",
      ),
    /REMEDIATION_CAP_EXCEEDED/,
  );
});

test("Constraint 2, Negative Case 3 & B15-R05: anti-download review headers, reviewer mis-click prevention & retract, two-person override publish gate, and automatic regression traffic stop + resume", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b15-s231-r05-"));
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b15-r05.sqlite"),
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    allowLegacyConsentPolicy: true,
  });
  t.after(() => {
    runtime.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const tenantId = "tenant-b15-s231-r05";
  const worker = {
    actorId: "b15-worker",
    tenantId,
    roles: ["service_account"],
    permissions: ["*"],
    purpose: "quality_assurance",
  };
  const reviewerA = {
    actorId: "mod-alice",
    tenantId,
    roles: ["moderator"],
    permissions: ["*"],
    purpose: "quality_assurance",
    stepUp: true,
  };
  const reviewerB = {
    actorId: "mod-bob",
    tenantId,
    roles: ["platform_admin"],
    permissions: ["*"],
    purpose: "quality_assurance",
    stepUp: true,
  };
  const noStepUpReviewer = { ...reviewerA, actorId: "mod-weak", stepUp: false };

  const profile = makeProfile({
    regression: { windowSize: 4, minimumSamples: 3, maximumFailureRate: 0.66, maxDimensionMeanDrop: 0.25 },
  });
  const svc = new QualityRemediationAndGateService(runtime);

  // Case A: Aesthetic-only deficit -> human_review
  await svc.evaluateAndRoute(
    worker,
    {
      caseId: "case-aesthetic-1",
      sample: {
        ...makeSample("aes-1", {
          imageScores: {
            pose: 0.9,
            background: 0.89,
            artifacts: 0.92,
            handsTeethEyes: 0.91,
            clarity: 0.9,
            aestheticUsability: 0.75,
          },
        }),
        tenantId,
      },
      budgetPolicy: makeBudget(),
      profiles: [profile],
    },
    "idem-aes-1",
  );

  await assert.rejects(() => svc.listMinimizedReviews(noStepUpReviewer), /HUMAN_STEP_UP_REQUIRED/);
  const queue = await svc.listMinimizedReviews(reviewerA);
  assert.equal(queue.length, 1);
  assert.equal(queue[0].downloadAllowed, false);
  assert.equal("outputAssetId" in queue[0], false);

  // Negative Case 3a: Blind mis-click approve BEFORE viewing inline preview is rejected!
  await assert.rejects(
    () =>
      svc.decideHumanReview(
        reviewerA,
        "case-aesthetic-1",
        {
          action: "propose",
          decision: "approve",
          expectedVersion: queue[0].version,
          reason: "Warm vintage lighting composition is acceptable",
          ticket: "QA-901",
          confirmNoIdentityDrift: true,
        },
        "idem-blind-click",
      ),
    /REVIEW_PREVIEW_REQUIRED/,
  );

  // Preview returns strict anti-download headers and records inspection
  const preview = await svc.recordReviewPreview(reviewerA, "case-aesthetic-1");
  assert.equal(preview.headers["content-disposition"], "inline");
  assert.equal(preview.headers["x-ltm-download-policy"], ANTI_DOWNLOAD_PREVIEW_HEADERS["x-ltm-download-policy"]);
  assert.match(preview.headers["cache-control"], /no-store/);

  const afterPreviewVersion = (await svc.listMinimizedReviews(reviewerA))[0].version;

  // Negative Case 3b: Missing explicit confirmNoIdentityDrift flag is rejected!
  await assert.rejects(
    () =>
      svc.decideHumanReview(
        reviewerA,
        "case-aesthetic-1",
        {
          action: "propose",
          decision: "approve",
          expectedVersion: afterPreviewVersion,
          reason: "Warm vintage lighting composition is acceptable",
          ticket: "QA-901",
        },
        "idem-no-flag",
      ),
    /MISCLICK_CONFIRMATION_REQUIRED/,
  );

  // Negative Case 3c: Reviewer A mis-clicks propose, immediately retracts before Reviewer B confirms!
  const firstProp = await svc.decideHumanReview(
    reviewerA,
    "case-aesthetic-1",
    {
      action: "propose",
      decision: "approve",
      expectedVersion: afterPreviewVersion,
      reason: "Accidental misclick on wrong queue row",
      ticket: "QA-901",
      confirmNoIdentityDrift: true,
    },
    "idem-prop-misclick",
  );
  assert.equal(firstProp.state, "human_proposed");
  const retracted = await svc.decideHumanReview(
    reviewerA,
    "case-aesthetic-1",
    {
      action: "retract",
      expectedVersion: firstProp.version,
      reason: "Retracting accidental click",
    },
    "idem-retract-1",
  );
  assert.equal(retracted.state, "awaiting_human_review");
  assert.equal(retracted.retractionCount, 1);

  // Proper two-person propose + second-reviewer preview + confirm
  const prop2 = await svc.decideHumanReview(
    reviewerA,
    "case-aesthetic-1",
    {
      action: "propose",
      decision: "approve",
      expectedVersion: retracted.version,
      reason: "Composition verified natural; all facial identity dimensions passed",
      ticket: "QA-902",
      confirmNoIdentityDrift: true,
    },
    "idem-prop-real",
  );
  await assert.rejects(
    () =>
      svc.decideHumanReview(
        reviewerA,
        "case-aesthetic-1",
        {
          action: "confirm",
          decision: "approve",
          expectedVersion: prop2.version,
          reason: "Self confirm attempt",
          ticket: "QA-902",
          confirmNoIdentityDrift: true,
        },
        "idem-self-confirm",
      ),
    /TWO_PERSON_REVIEW_REQUIRED/,
  );
  await svc.recordReviewPreview(reviewerB, "case-aesthetic-1");
  const afterBobPreviewVer = (await svc.listMinimizedReviews(reviewerB))[0].version;
  const approved = await svc.decideHumanReview(
    reviewerB,
    "case-aesthetic-1",
    {
      action: "confirm",
      decision: "approve",
      expectedVersion: afterBobPreviewVer,
      reason: "Second reviewer verified composition and zero identity drift",
      ticket: "QA-902",
      confirmNoIdentityDrift: true,
    },
    "idem-bob-confirm",
  );
  assert.equal(approved.state, "human_approved");
  assert.equal(approved.totalAttemptsUsed, 1);
  assert.equal(approved.totalCostMinorSpent, 30);

  // B15-R05 Publish Gate records every dimension, modelVersion, and overrideReason
  const gate = await svc.evaluatePublishGate(
    worker,
    { gateId: "gate-aes-1", caseId: "case-aesthetic-1" },
    "idem-gate-1",
  );
  assert.equal(gate.decision, "published");
  assert.equal(gate.overridden, true);
  assert.equal(gate.modelVersion, "scorer-v2.4.0");
  assert.equal(gate.overrideReason, "Composition verified natural; all facial identity dimensions passed");
  for (const dim of B15_QUALITY_DIMENSIONS) {
    assert.equal(typeof gate.scores[dim], "number");
    assert.equal(typeof gate.thresholds[dim], "number");
  }

  // Negative Case 3d: Over-beautified identity drift can NEVER be approved by human review
  await svc.evaluateAndRoute(
    worker,
    {
      caseId: "case-critical-drift",
      sample: {
        ...makeSample("crit-1", {
          participants: [
            {
              participantId: "p-1",
              sourceAgeYears: 28,
              estimatedAgeYears: 35,
              ageConfidence: 0.94,
              identity: 0.68,
              facialDrift: 0.7,
            },
          ],
          imageScores: {
            pose: 0.99,
            background: 0.99,
            artifacts: 0.99,
            handsTeethEyes: 0.99,
            clarity: 0.99,
            aestheticUsability: 0.99,
          },
        }),
        tenantId,
      },
      budgetPolicy: makeBudget(),
      profiles: [profile],
    },
    "idem-crit-1",
  );
  await svc.recordReviewPreview(reviewerA, "case-critical-drift");
  await assert.rejects(
    () =>
      svc.decideHumanReview(
        reviewerA,
        "case-critical-drift",
        {
          action: "propose",
          decision: "approve",
          expectedVersion: 2,
          reason: "Looks super pretty even though face changed",
          ticket: "QA-903",
          confirmNoIdentityDrift: true,
        },
        "idem-crit-approve",
      ),
    /CRITICAL_DIMENSION_OVERRIDE_FORBIDDEN/,
  );
  await assert.rejects(
    () => svc.evaluatePublishGate(worker, { gateId: "gate-crit", caseId: "case-critical-drift" }, "idem-gate-crit"),
    /PUBLISH_GATE_BLOCKED/,
  );

  // P0-1a: Reusing existing published gateId ('gate-aes-1') for unpublishable 'case-critical-drift' MUST reject with PUBLISH_GATE_COLLISION
  await assert.rejects(
    () => svc.evaluatePublishGate(worker, { gateId: "gate-aes-1", caseId: "case-critical-drift" }, "idem-gate-collision"),
    /PUBLISH_GATE_COLLISION/,
  );

  // P0-1b: Duplicate caseId with different Idempotency-Key and failing outputAssetId rejects BEFORE polluting/tripping traffic window!
  const beforeDupCtrl = (await svc.listTrafficControls(reviewerA))[0];
  await assert.rejects(
    () =>
      svc.evaluateAndRoute(
        worker,
        {
          caseId: "case-critical-drift",
          sample: {
            ...makeSample("dup-pollute", {
              outputAssetId: "out-dup-pollute",
              outputSha256: b15Sha256("pixels:dup-pollute"),
              imageScores: {
                pose: 0.9,
                background: 0.89,
                artifacts: 0.5,
                handsTeethEyes: 0.9,
                clarity: 0.9,
                aestheticUsability: 0.88,
              },
            }),
            tenantId,
          },
          budgetPolicy: makeBudget(),
          profiles: [profile],
        },
        "idem-dup-case-pollute",
      ),
    { code: "VERSION_CONFLICT" },
  );
  const afterDupCtrl = (await svc.listTrafficControls(reviewerA))[0];
  assert.equal(afterDupCtrl.sampleCount, beforeDupCtrl.sampleCount);
  assert.equal(afterDupCtrl.state, "active");

  // B15-R05: 3rd failed observation in window of 3 (failureRate 3/3 >= 0.66) automatically stops model/template traffic!
  const thirdObs = await svc.evaluateAndRoute(
    worker,
    {
      caseId: "case-trip-stop",
      sample: {
        ...makeSample("trip-3", {
          imageScores: {
            pose: 0.9,
            background: 0.89,
            artifacts: 0.6,
            handsTeethEyes: 0.9,
            clarity: 0.9,
            aestheticUsability: 0.88,
          },
        }),
        tenantId,
      },
      budgetPolicy: makeBudget(),
      profiles: [profile],
    },
    "idem-trip-3",
  );
  assert.equal(thirdObs.trafficControl.state, "stopped");

  // Subsequent evaluations and publish gates for that model/template are blocked!
  await assert.rejects(
    () =>
      svc.evaluateAndRoute(
        worker,
        {
          caseId: "case-blocked-after-stop",
          sample: { ...makeSample("after-stop"), tenantId },
          budgetPolicy: makeBudget(),
          profiles: [profile],
        },
        "idem-after-stop",
      ),
    /QUALITY_REGRESSION_TRAFFIC_STOPPED/,
  );

  // Two-person human step-up resumes traffic and advances epoch
  const controls = await svc.listTrafficControls(reviewerA);
  assert.equal(controls.length, 1);
  assert.equal(controls[0].state, "stopped");
  const resProp = await svc.resumeTrafficControl(
    reviewerA,
    controls[0].id,
    {
      action: "propose",
      expectedVersion: controls[0].version,
      reason: "Rolled back degraded prompt weights and verified golden set",
      ticket: "INC-515",
    },
    "idem-res-prop",
  );
  const resConf = await svc.resumeTrafficControl(
    reviewerB,
    controls[0].id,
    {
      action: "confirm",
      expectedVersion: resProp.version,
      reason: "Confirmed fix on canary",
      ticket: "INC-515",
    },
    "idem-res-conf",
  );
  assert.equal(resConf.state, "active");
  assert.equal(resConf.epoch, 1);

  // Cross-check P1-2: A stopped record in @ltm/core QUALITY_CONTROLS also blocks QualityRemediationAndGateService
  runtime.createRecord(
    { ...worker, purpose: "age_transformation", requestId: "req-core-ctrl" },
    {
      collection: QUALITY_CONTROLS,
      id: "core-stop-1",
      processingPurpose: "age_transformation",
      ownerActorId: null,
      participantIds: [],
      data: {
        state: "stopped",
        modelVersion: "scorer-v2.4.0",
        context: {
          provider: "provider-primary",
          templateId: "classic-timeline",
          channel: "web",
          subjectMode: "single",
          operation: "age",
        },
      },
      idempotencyKey: "core-stop-1",
    },
  );
  await assert.rejects(
    () =>
      svc.evaluateAndRoute(
        worker,
        {
          caseId: "case-blocked-by-core-stop",
          sample: { ...makeSample("core-stop"), tenantId },
          budgetPolicy: makeBudget(),
          profiles: [profile],
        },
        "idem-blocked-core-stop",
      ),
    /QUALITY_REGRESSION_TRAFFIC_STOPPED/,
  );
});
