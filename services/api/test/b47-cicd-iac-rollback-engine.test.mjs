import assert from "node:assert/strict";
import test from "node:test";

import {
  B47DomainError,
  B47_REQUIRED_CI_GATES,
  evaluateB47CiPipeline,
  evaluateB47IacCompliance,
  evaluateB47MigrationGate,
  evaluateB47ProgressiveRollout,
  sha256Hex,
  signB47ArtifactManifest,
  verifyB47ArtifactPromotion,
} from "../dist/b47-cicd-iac-rollback-engine.js";

test("B47-R01: CI gate rejects skipped gates and poisoned dependency digests", () => {
  const allGreen = B47_REQUIRED_CI_GATES.map((gate) => ({
    gate,
    status: "passed",
    durationMs: 120,
  }));
  const good = evaluateB47CiPipeline(allGreen, [
    { packageName: "pg", expectedSha256: sha256Hex("pg@8.16.3"), actualSha256: sha256Hex("pg@8.16.3") },
  ]);
  assert.equal(good.passed, true);

  const poisoned = evaluateB47CiPipeline(
    allGreen.map((g) => (g.gate === "sbom" ? { ...g, status: "skipped" } : g)),
    [{ packageName: "evil-pkg", expectedSha256: sha256Hex("good"), actualSha256: sha256Hex("poisoned") }],
  );
  assert.equal(poisoned.passed, false);
  assert.deepEqual(poisoned.skippedGates, ["sbom"]);
  assert.deepEqual(poisoned.poisonedDependencies, ["evil-pkg"]);
});

test("B47-R02: artifact promotion enforces signature, digest parity, and B49 certificate for production", () => {
  const secret = "b47-artifact-signing-secret";
  const digest = sha256Hex("ltm-artifact-v1");
  const unsigned = {
    artifactId: "art-1",
    commitSha: "61b081db4b1a681505608ce307017d515e8da83f",
    digestSha256: digest,
    sbomSha256: sha256Hex("sbom-v1"),
    provenanceSha256: sha256Hex("prov-v1"),
    reproducible: true,
    b49CertificateId: null,
  };
  const sig = signB47ArtifactManifest(unsigned, secret);
  const manifest = { ...unsigned, signatureHex: sig };

  // Staging allowed without B49 certificate
  verifyB47ArtifactPromotion({
    manifest,
    signingSecret: secret,
    targetStage: "staging",
    expectedDigestSha256: digest,
  });

  // Production blocked without B49 certificate
  assert.throws(
    () =>
      verifyB47ArtifactPromotion({
        manifest,
        signingSecret: secret,
        targetStage: "production",
        expectedDigestSha256: digest,
      }),
    (err) => err instanceof B47DomainError && err.code === "B47_B49_CERTIFICATE_REQUIRED",
  );

  // Rebuilt/mismatched digest blocked
  assert.throws(
    () =>
      verifyB47ArtifactPromotion({
        manifest,
        signingSecret: secret,
        targetStage: "canary",
        expectedDigestSha256: sha256Hex("rebuilt-different"),
      }),
    (err) => err instanceof B47DomainError && err.code === "B47_ARTIFACT_DIGEST_MISMATCH",
  );

  // With B49 certificate production succeeds
  const prodUnsigned = { ...unsigned, b49CertificateId: "b49-cert-20261231" };
  verifyB47ArtifactPromotion({
    manifest: { ...prodUnsigned, signatureHex: signB47ArtifactManifest(prodUnsigned, secret) },
    signingSecret: secret,
    targetStage: "production",
    expectedDigestSha256: digest,
  });
});

test("B47-R03: IaC compliance rejects unrecorded production drift and AI agent permanent admin keys", () => {
  const res = evaluateB47IacCompliance([
    {
      resourceKind: "database",
      resourceId: "pg-prod-primary",
      declaredHash: sha256Hex("v1"),
      observedHash: sha256Hex("v2-console-edit"),
      driftChangeTicketId: null,
      aiAgentHasPermanentAdminKey: false,
    },
    {
      resourceKind: "iam",
      resourceId: "agent-prod-role",
      declaredHash: sha256Hex("iam-v1"),
      observedHash: sha256Hex("iam-v1"),
      driftChangeTicketId: null,
      aiAgentHasPermanentAdminKey: true,
    },
  ]);
  assert.equal(res.compliant, false);
  assert.deepEqual(res.unrecordedDriftIds, ["pg-prod-primary"]);
  assert.deepEqual(res.permanentAgentKeyViolations, ["agent-prod-role"]);
});

test("B47-R04: migration gate rejects forward-only irreversible migrations without backup and approval", () => {
  const blocked = evaluateB47MigrationGate({
    migrationId: "m-2026-drop-col",
    phase: "contract",
    backwardCompatible: false,
    reversible: false,
    backupVerified: false,
    explicitApprovalActorId: null,
    rollbackScriptPresent: false,
  });
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.reasonCodes.includes("NOT_BACKWARD_COMPATIBLE"));
  assert.ok(blocked.reasonCodes.includes("IRREVERSIBLE_MIGRATION_REQUIRES_BACKUP"));
  assert.ok(blocked.reasonCodes.includes("IRREVERSIBLE_MIGRATION_REQUIRES_EXPLICIT_APPROVAL"));

  const ok = evaluateB47MigrationGate({
    migrationId: "m-2026-expand",
    phase: "expand",
    backwardCompatible: true,
    reversible: true,
    backupVerified: true,
    explicitApprovalActorId: "ops-admin-1",
    rollbackScriptPresent: true,
  });
  assert.equal(ok.allowed, true);
});

test("B47-R05: rollout holds on tiny canary traffic, auto-rollbacks on SLO breach, and forbids resurrecting revoked consent", () => {
  // Tiny canary traffic blind spot -> HOLD
  const hold = evaluateB47ProgressiveRollout({
    currentStage: "canary",
    targetStage: "production",
    canaryTrafficPercent: 1,
    minCanaryTrafficPercent: 10,
    canarySampleRequests: 20,
    minCanarySampleRequests: 500,
    errorRateBps: 5,
    maxErrorRateBps: 100,
    p95LatencyMs: 120,
    maxP95LatencyMs: 400,
    costDeltaBps: 0,
    maxCostDeltaBps: 1000,
    qualityScoreBps: 9800,
    minQualityScoreBps: 9000,
    revokedConsentIds: ["c-1"],
    deletedAssetIds: ["a-1"],
  });
  assert.equal(hold.action, "hold");
  assert.ok(hold.reasonCodes.includes("CANARY_TRAFFIC_BELOW_MINIMUM"));
  assert.ok(hold.reasonCodes.includes("CANARY_SAMPLES_BELOW_MINIMUM"));

  // SLO breach -> ROLLBACK to staging
  const rb = evaluateB47ProgressiveRollout({
    currentStage: "canary",
    targetStage: "production",
    canaryTrafficPercent: 15,
    minCanaryTrafficPercent: 10,
    canarySampleRequests: 1000,
    minCanarySampleRequests: 500,
    errorRateBps: 350,
    maxErrorRateBps: 100,
    p95LatencyMs: 120,
    maxP95LatencyMs: 400,
    costDeltaBps: 0,
    maxCostDeltaBps: 1000,
    qualityScoreBps: 9800,
    minQualityScoreBps: 9000,
    revokedConsentIds: ["c-1"],
    deletedAssetIds: ["a-1"],
  });
  assert.equal(rb.action, "rollback");
  assert.equal(rb.targetStage, "staging");
  assert.ok(rb.reasonCodes.includes("SLO_ERROR_RATE_BREACH"));

  // Rollback attempting to resurrect revoked consent -> 409 error
  assert.throws(
    () =>
      evaluateB47ProgressiveRollout({
        currentStage: "canary",
        targetStage: "production",
        canaryTrafficPercent: 15,
        minCanaryTrafficPercent: 10,
        canarySampleRequests: 1000,
        minCanarySampleRequests: 500,
        errorRateBps: 350,
        maxErrorRateBps: 100,
        p95LatencyMs: 120,
        maxP95LatencyMs: 400,
        costDeltaBps: 0,
        maxCostDeltaBps: 1000,
        qualityScoreBps: 9800,
        minQualityScoreBps: 9000,
        revokedConsentIds: ["c-1"],
        deletedAssetIds: ["a-1"],
        restoredConsentIds: ["c-1"],
      }),
    (err) => err instanceof B47DomainError && err.code === "B47_ROLLBACK_RESURRECTION_FORBIDDEN",
  );
});
