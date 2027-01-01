import assert from "node:assert/strict";
import test from "node:test";

import {
  B119DomainError,
  auditB119RotationAndDrift,
  evaluateB119HighRiskChange,
  evaluateB119TenantOverride,
  resolveB119LayeredConfig,
  validateB119SecretAndEnvBinding,
} from "../dist/b119-config-secrets-governance-engine.js";

test("B119 blocks test secrets in production, blocks tenant hiding AI label, and detects worker rotation desync", () => {
  assert.throws(
    () =>
      validateB119SecretAndEnvBinding({
        targetEnv: "production",
        secretReferences: ["secret-manager:ltm/test/stripe-key"],
        containsPlaintextSecretInRepoOrLogs: false,
      }),
    (err) => err instanceof B119DomainError && err.code === "B119_WRONG_ENV_SECRET_FORBIDDEN",
  );

  assert.throws(
    () => evaluateB119TenantOverride({ enforceVisibleAiLabel: false }),
    (err) => err instanceof B119DomainError && err.code === "B119_IMMUTABLE_SAFETY_FLAG_OVERRIDE",
  );

  assert.throws(
    () =>
      auditB119RotationAndDrift({
        declaredConfigHash: "h1",
        observedConfigHash: "h1",
        apiSecretGeneration: 4,
        workerSecretGeneration: 3,
        credentialExpiresAtMs: 2_000_000,
        nowMs: 1_000_000,
      }),
    (err) => err instanceof B119DomainError && err.code === "B119_WORKER_ROTATION_OUT_OF_SYNC",
  );
});

test("B119 resolves 5-layer config and enforces 2-person approval & auto-rollback on high-risk change", () => {
  const merged = resolveB119LayeredConfig({
    codeDefaults: { timeoutMs: 3000, locale: "en-US" },
    envConfig: { timeoutMs: 5000 },
    regionConfig: { locale: "ja-JP" },
    tenantOverrides: { brandDisplayName: "Tokyo Studio" },
    dynamicFlags: { canaryEnabled: true },
  });
  assert.equal(merged.timeoutMs, 5000);
  assert.equal(merged.locale, "ja-JP");

  const rolledBack = evaluateB119HighRiskChange({
    impactPreviewGenerated: true,
    proposerActorId: "ops-1",
    secondApproverActorId: "ops-2",
    canaryRolloutPercent: 10,
    errorRateBreached: true,
  });
  assert.equal(rolledBack.outcome, "auto_rolled_back");
});
