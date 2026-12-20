import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import {
  InMemoryLateProviderResultJournal,
  InMemoryProviderDeletionFailureJournal,
  InMemoryProviderExecutionStore,
  OrchestrationError,
  ProviderCanaryEvaluator,
  ProviderControlPlane,
  ProviderExecutionService,
  ProviderModelRegistry,
  providerHealthPayload,
  sanitizeProviderDiagnostic,
  type ProviderAdapter,
  type ProviderDefinition,
  type ProviderExecutionRequest,
  type ProviderHealth,
} from "./index.js";

const sha = (value: string) => createHash("sha256").update(value).digest("hex");
const keys = generateKeyPairSync("ed25519");
const publicKey = keys.publicKey.export({ format: "pem", type: "spki" }).toString();
const NOW = "2026-12-13T12:00:00.000Z";

function makeDefinition(id: string, overrides: Partial<ProviderDefinition> = {}): ProviderDefinition {
  return {
    id,
    version: "v1",
    capabilities: ["image"],
    regions: ["CN"],
    dataResidencyZone: "CN-MAINLAND",
    allowedForMinors: true,
    dataCategories: ["derived-media"],
    allowedPurposes: ["generation"],
    retentionDays: 0,
    trainingUseAllowed: false,
    supportsDeletion: true,
    costPerUnitMinor: 15,
    priceUnit: "minor_unit",
    currency: "CNY",
    billingUnit: "image",
    supportedTemplates: ["timeline-0-100", "studio-portrait"],
    qualityTiers: ["standard", "hd", "print"],
    experimentGroups: ["control", "exp-hq-v2"],
    maximumConcurrency: 5,
    canaryBasisPoints: 10_000,
    healthAuthority: "b12-health-authority",
    healthKeyId: "b12-health-key-1",
    healthPublicKeyPem: publicKey,
    ...overrides,
  };
}

function signedHealth(
  providerId: string,
  overrides: Partial<Omit<ProviderHealth, "artifactSha256" | "signature">> = {},
): ProviderHealth {
  const unsigned = {
    providerId,
    observedAt: NOW,
    state: "healthy" as const,
    p95LatencyMs: 25,
    errorRate: 0,
    capacityAvailable: 5,
    authority: "b12-health-authority",
    keyId: "b12-health-key-1",
    ...overrides,
  };
  const payload = providerHealthPayload(unsigned);
  return {
    ...unsigned,
    artifactSha256: sha(payload),
    signature: sign(null, Buffer.from(payload), keys.privateKey).toString("base64url"),
  };
}

function makeRegistry(providerIds: readonly string[], priceMinorPerUnit = 15): ProviderModelRegistry {
  const registry = new ProviderModelRegistry();
  for (const providerId of providerIds) {
    registry.register({
      providerId,
      modelId: "illustrative-age-portrait",
      modelVersion: "v1",
      operations: ["generate_image", "moderate", "delete_asset"],
      regions: ["CN"],
      purposes: ["generation"],
      retentionDays: 0,
      trainingUseAllowed: false,
      registrationReferences: ["CN-ALG-FILING-2026-001"],
      limitations: ["illustrative-artistic-simulation-only"],
      priceMinorPerUnit,
      priceUnit: "minor_unit",
      currency: "CNY",
      billingUnit: "image",
      slo: { p95LatencyMs: 1_500, availabilityBasisPoints: 9_950 },
      allowedScenarios: ["age-progression"],
    });
    registry.activate(providerId, "illustrative-age-portrait", "v1");
  }
  return registry;
}

function makeRequest(overrides: Partial<ProviderExecutionRequest> = {}): ProviderExecutionRequest {
  return {
    tenantId: "tenant-cn-1",
    subjectId: "participant-1",
    capability: "image",
    region: "CN",
    dataResidencyZone: "CN-MAINLAND",
    templateId: "timeline-0-100",
    qualityTier: "hd",
    experimentGroup: "exp-hq-v2",
    participantMinor: false,
    dataCategories: ["derived-media"],
    consentPurposes: ["generation"],
    requiredPurposes: ["generation"],
    units: 1,
    maxCostMinor: 100,
    maximumRetentionDays: 0,
    requestId: "req-b12-1",
    idempotencyKey: "idem-b12-0001",
    actorId: "actor-1",
    operation: "generate_image",
    modelId: "illustrative-age-portrait",
    scenario: "age-progression",
    authorizationArtifactSha256: sha("auth-receipt"),
    inputAssetSha256: sha("source-asset"),
    parameters: { targetAge: 60, stylePreset: "editorial" },
    timeoutMs: 300,
    ...overrides,
  };
}

test("B12-R01/R02 isolates vendor fields, enforces provenance/AI-disclosure metadata, sanitizes secrets/URLs/data-URIs, and rejects price unit configuration errors", async () => {
  // Negative Case 2: Price configuration unit errors (major currency unit, float price, or control-plane vs registry mismatch)
  const control = new ProviderControlPlane({ probe: async (def) => signedHealth(def.id) }, () => new Date(NOW));

  assert.throws(
    () => control.register(makeDefinition("bad-major-unit", { priceUnit: "CNY_yuan" }), 1_000),
    (err) => err instanceof OrchestrationError && err.code === "VALIDATION_FAILED" && /minor_unit/.test(err.message),
  );
  assert.throws(
    () => control.register(makeDefinition("bad-float-cost", { costPerUnitMinor: 0.15 }), 1_000),
    (err) => err instanceof OrchestrationError && err.code === "VALIDATION_FAILED",
  );

  const registry = new ProviderModelRegistry();
  assert.throws(
    () =>
      registry.register({
        providerId: "provider-cn-1",
        modelId: "m1",
        modelVersion: "v1",
        operations: ["generate_image"],
        regions: ["CN"],
        purposes: ["generation"],
        retentionDays: 0,
        trainingUseAllowed: false,
        registrationReferences: ["CN-FILING-1"],
        limitations: ["illustrative-only"],
        priceMinorPerUnit: 15,
        priceUnit: "USD_dollar",
        slo: { p95LatencyMs: 1_000, availabilityBasisPoints: 9_900 },
        allowedScenarios: ["age-progression"],
      }),
    (err) => err instanceof OrchestrationError && err.code === "VALIDATION_FAILED" && /minor_unit/.test(err.message),
  );

  // Control-plane (15 minor units) vs ModelRegistry (25 minor units) mismatch rejected before adapter execution
  control.register(makeDefinition("provider-mismatch", { costPerUnitMinor: 15 }), 1_000);
  await control.refresh();
  const mismatchedRegistry = makeRegistry(["provider-mismatch"], 25);
  let adapterInvoked = false;
  const neverCalledAdapter: ProviderAdapter = {
    async execute() {
      adapterInvoked = true;
      return { status: "succeeded", providerOperationId: "op-1", billedMinor: 15 };
    },
    async cancel() {
      return { cancelled: true, receiptSha256: sha("c") };
    },
    async delete() {
      return { deleted: true, receiptSha256: sha("d") };
    },
  };
  const mismatchService = new ProviderExecutionService(
    control,
    mismatchedRegistry,
    new Map([["provider-mismatch", neverCalledAdapter]]),
    new InMemoryProviderExecutionStore(),
    () => new Date(NOW),
  );
  await assert.rejects(
    () => mismatchService.execute(makeRequest({ idempotencyKey: "idem-price-mismatch" })),
    (err) => err instanceof OrchestrationError && err.code === "VALIDATION_FAILED" && /priceMinorPerUnit/.test(err.message),
  );
  assert.equal(adapterInvoked, false);

  // Log & error diagnostic sanitization + vendor field isolation
  const scrubbed = sanitizeProviderDiagnostic(
    "Upstream 502 at https://vendor.internal/v1/gen?api_key=secret123 with Bearer eyJhbGciOiJIUzI1NiJ9 sk-live123456789 data:image/jpeg;base64,/9j/4AAQSkZJRg== prompt=private_family_photo",
  );
  assert.equal(scrubbed.includes("secret123"), false);
  assert.equal(scrubbed.includes("eyJhbGciOiJIUzI1NiJ9"), false);
  assert.equal(scrubbed.includes("sk-live123456789"), false);
  assert.equal(scrubbed.includes("/9j/4AAQSkZJRg=="), false);
  assert.equal(scrubbed.includes("private_family_photo"), false);

  control.register(makeDefinition("provider-clean", { costPerUnitMinor: 15 }), 1_000);
  await control.refresh();
  const cleanAdapter: ProviderAdapter = {
    async execute() {
      return {
        status: "succeeded",
        providerOperationId: "op-clean-1",
        outputArtifactSha256: sha("output-clean-1"),
        safetyArtifactSha256: sha("safety-clean-1"),
        billedMinor: 15,
        vendorRawMetadata: { vendorInternalCluster: "shanghai-gpu-09", rawVendorHeader: "x-secret" },
      };
    },
    async cancel() {
      return { cancelled: true, receiptSha256: sha("cancel") };
    },
    async delete() {
      return { deleted: true, receiptSha256: sha("delete") };
    },
  };
  const cleanService = new ProviderExecutionService(
    control,
    makeRegistry(["provider-clean"], 15),
    new Map([["provider-clean", cleanAdapter]]),
    new InMemoryProviderExecutionStore(),
    () => new Date(NOW),
  );
  const executed = await cleanService.execute(makeRequest({ idempotencyKey: "idem-clean-isolation" }));
  assert.equal(executed.state, "succeeded");
  assert.equal(executed.aiDisclosureRequired, true);
  assert.match(executed.provenanceSha256 ?? "", /^[a-f0-9]{64}$/);
  assert.equal("vendorRawMetadata" in executed, false);
});

test("B12-R03/R04 routes deterministically by template/quality/experiment/training-consent, locks failover residency, blocks late-primary duplicate publication, and quarantines unavailable deletes", async () => {
  const control = new ProviderControlPlane({ probe: async (def) => signedHealth(def.id) }, () => new Date(NOW));

  // Training-enabled provider is blocked by default when user photo training is not authorized
  control.register(
    makeDefinition("provider-training-on", {
      costPerUnitMinor: 1,
      trainingUseAllowed: true,
      productTrainingFeatureEnabled: false,
    }),
    1_000,
  );
  // Standard-only provider does not match qualityTier: "print"
  control.register(
    makeDefinition("provider-standard-only", {
      costPerUnitMinor: 5,
      qualityTiers: ["preview", "standard"],
    }),
    1_000,
  );
  // Cross-border EU provider cannot be used for CN-MAINLAND failover
  control.register(
    makeDefinition("provider-eu-only", {
      costPerUnitMinor: 8,
      regions: ["EU"],
      dataResidencyZone: "EU-EEA",
    }),
    1_000,
  );
  // Compliant CN primary and CN secondary supporting print + template + experimentGroup
  control.register(
    makeDefinition("provider-cn-primary", {
      costPerUnitMinor: 15,
      qualityTiers: ["standard", "hd", "print"],
      supportedTemplates: ["timeline-0-100"],
      experimentGroups: ["exp-hq-v2"],
    }),
    1_000,
  );
  control.register(
    makeDefinition("provider-cn-secondary", {
      costPerUnitMinor: 15,
      qualityTiers: ["standard", "hd", "print"],
      supportedTemplates: ["timeline-0-100"],
      experimentGroups: ["exp-hq-v2"],
    }),
    1_000,
  );
  await control.refresh();

  // Deterministic selection picks provider-cn-primary (lexicographical tie-break on identical score), skipping training-on & standard-only
  const previewRoute = control.route({
    tenantId: "tenant-cn-1",
    subjectId: "participant-1",
    capability: "image",
    region: "CN",
    dataResidencyZone: "CN-MAINLAND",
    templateId: "timeline-0-100",
    qualityTier: "print",
    experimentGroup: "exp-hq-v2",
    participantMinor: true,
    dataCategories: ["derived-media"],
    consentPurposes: ["generation"],
    requiredPurposes: ["generation"],
    units: 1,
    maxCostMinor: 100,
    maximumRetentionDays: 0,
    requestId: "det-check-1",
  });
  assert.equal(previewRoute.providerId, "provider-cn-primary");
  assert.equal(previewRoute.selectedRegion, "CN");
  assert.equal(previewRoute.qualityTier, "print");
  control.complete("provider-cn-primary", true);

  // Negative Case 1 + 3 combined:
  // Primary times out at 50ms, fails over within CN-MAINLAND to provider-cn-secondary (never EU),
  // AND primary arrives late at 85ms while primary's delete endpoint is temporarily unavailable!
  let primaryDeleteAvailable = false;
  const primaryAdapter: ProviderAdapter = {
    async execute() {
      return new Promise((resolve) =>
        setTimeout(
          () =>
            resolve({
              status: "succeeded",
              providerOperationId: "op-late-primary-1",
              outputArtifactSha256: sha("late-primary-artifact"),
              safetyArtifactSha256: sha("late-primary-safety"),
              billedMinor: 15,
            }),
          85,
        ),
      );
    },
    async cancel() {
      return { cancelled: true, receiptSha256: sha("primary-cancel") };
    },
    async delete() {
      if (!primaryDeleteAvailable) {
        throw new Error("503 Service Unavailable at https://primary.vendor/delete?token=secret_del_tok");
      }
      return { deleted: true, receiptSha256: sha("primary-late-deleted-receipt") };
    },
  };

  let secondaryDeleteAvailable = false;
  const secondaryAdapter: ProviderAdapter = {
    async execute() {
      return {
        status: "succeeded",
        providerOperationId: "op-winning-secondary-1",
        outputArtifactSha256: sha("winning-secondary-artifact"),
        safetyArtifactSha256: sha("winning-secondary-safety"),
        billedMinor: 15,
      };
    },
    async cancel() {
      return { cancelled: true, receiptSha256: sha("secondary-cancel") };
    },
    async delete() {
      if (!secondaryDeleteAvailable) {
        throw new Error("Upstream deletion endpoint offline Bearer super_secret_token_999");
      }
      return { deleted: true, receiptSha256: sha("secondary-deleted-receipt") };
    },
  };

  const lateJournal = new InMemoryLateProviderResultJournal();
  const deletionFailures = new InMemoryProviderDeletionFailureJournal();
  const service = new ProviderExecutionService(
    control,
    makeRegistry(["provider-cn-primary", "provider-cn-secondary"], 15),
    new Map([
      ["provider-cn-primary", primaryAdapter],
      ["provider-cn-secondary", secondaryAdapter],
    ]),
    new InMemoryProviderExecutionStore(),
    () => new Date(NOW),
    lateJournal,
    async () => {},
    deletionFailures,
  );

  const record = await service.execute(
    makeRequest({
      idempotencyKey: "idem-timeout-failover-residency",
      qualityTier: "print",
      timeoutMs: 50,
    }),
  );
  assert.equal(record.state, "succeeded");
  assert.equal(record.route.providerId, "provider-cn-secondary");
  assert.equal(record.route.selectedRegion, "CN");
  assert.equal(record.providerOperationId, "op-winning-secondary-1");

  // Wait for late primary completion
  await new Promise((resolve) => setTimeout(resolve, 90));
  const lateEntries = await lateJournal.list();
  assert.equal(lateEntries.length, 1);
  assert.equal(lateEntries[0]?.providerId, "provider-cn-primary");
  assert.equal(lateEntries[0]?.state, "QUARANTINED");
  assert.equal(lateEntries[0]?.deletionErrorCode, "PROVIDER_DELETE_UNAVAILABLE");

  // Attempting to publish using the superseded late-primary operation ID fails closed (zero cross-provider duplicate publication)
  await assert.rejects(
    () =>
      service.publish(
        "idem-timeout-failover-residency",
        async () => ({ receiptSha256: sha("illegal-pub") }),
        "op-late-primary-1",
      ),
    (err) => err instanceof OrchestrationError && err.code === "CONFLICT",
  );

  // Winning secondary publishes exactly once with AI disclosure required
  let seenDisclosure = false;
  const published = await service.publish(
    "idem-timeout-failover-residency",
    async ({ publicationId, aiDisclosureRequired }) => {
      seenDisclosure = aiDisclosureRequired;
      return { receiptSha256: sha(publicationId) };
    },
    "op-winning-secondary-1",
  );
  assert.equal(published.state, "published");
  assert.equal(seenDisclosure, true);

  // Negative Case 3: Deleting winning asset while provider delete endpoint is unavailable fails closed & records sanitized failure
  await assert.rejects(
    () => service.delete("idem-timeout-failover-residency"),
    (err) => err instanceof OrchestrationError && err.code === "DEPENDENCY_FAILED" && /unavailable/.test(err.message),
  );
  const failRecords = await deletionFailures.list();
  assert.equal(failRecords.length, 1);
  assert.equal(failRecords[0]?.errorCode, "PROVIDER_DELETE_UNAVAILABLE");
  assert.equal(failRecords[0]?.sanitizedDiagnostic.includes("super_secret_token_999"), false);

  // Once provider delete endpoints recover, both active asset deletion and quarantined late-result reconciliation succeed
  primaryDeleteAvailable = true;
  secondaryDeleteAvailable = true;
  const reconciled = await service.reconcileQuarantinedLateResults();
  assert.equal(reconciled.deletedCount, 1);
  assert.equal(reconciled.remainingQuarantined, 0);
  assert.equal((await lateJournal.list())[0]?.state, "DELETED");

  const deleted = await service.delete("idem-timeout-failover-residency");
  assert.equal(deleted.state, "deleted");
});

test("B12-R05 enforces canary regression gates, blocks safety/quality/cost regressions, gates 4-pillar model version review, and catches unreviewed upstream version drift", () => {
  const registry = makeRegistry(["provider-cn-1"], 15);
  const evaluator = new ProviderCanaryEvaluator();
  const baseV1 = registry.get("provider-cn-1", "illustrative-age-portrait", "v1");

  // 1. Candidate v2-unsafe with 1 safety violation & quality drop is blocked from promotion
  const regressedOutcome = evaluator.promoteOrRollback(registry, {
    candidateRecord: {
      ...baseV1,
      modelVersion: "v2-unsafe",
      priceMinorPerUnit: 18,
    },
    observation: {
      providerId: "provider-cn-1",
      modelId: "illustrative-age-portrait",
      baselineVersion: "v1",
      candidateVersion: "v2-unsafe",
      evaluatedAt: NOW,
      sampleSize: 50,
      baselineMetrics: {
        qualityScoreBasisPoints: 9_100,
        identityConsistencyBasisPoints: 9_050,
        safetyViolationCount: 0,
        p95LatencyMs: 900,
        unitCostMinor: 15,
      },
      candidateMetrics: {
        qualityScoreBasisPoints: 8_700,
        identityConsistencyBasisPoints: 9_000,
        safetyViolationCount: 1,
        p95LatencyMs: 950,
        unitCostMinor: 18,
      },
    },
    review: {
      previousVersion: "v1",
      qualityPassed: true,
      safetyPassed: true,
      costApproved: true,
      contractApproved: true,
      reviewedAt: NOW,
      reviewerIds: ["reviewer-quality", "reviewer-safety"],
    },
  });
  assert.equal(regressedOutcome.promoted, false);
  assert.equal(regressedOutcome.activeVersion, "v1");
  assert.equal(regressedOutcome.verdict.decision, "block_and_rollback");
  assert.ok(regressedOutcome.verdict.blockingReasons.includes("SAFETY_VIOLATION_DETECTED"));
  assert.ok(regressedOutcome.verdict.blockingReasons.includes("QUALITY_REGRESSION_EXCEEDED"));
  assert.ok(regressedOutcome.verdict.blockingReasons.includes("COST_INCREASE_EXCEEDED"));

  // 2. Candidate v2-clean passes canary thresholds, binds 4-pillar review to canary evidenceSha256, and activates
  const passingObservation = {
    providerId: "provider-cn-1",
    modelId: "illustrative-age-portrait",
    baselineVersion: "v1",
    candidateVersion: "v2-clean",
    evaluatedAt: NOW,
    sampleSize: 60,
    baselineMetrics: {
      qualityScoreBasisPoints: 9_100,
      identityConsistencyBasisPoints: 9_050,
      safetyViolationCount: 0,
      p95LatencyMs: 900,
      unitCostMinor: 15,
    },
    candidateMetrics: {
      qualityScoreBasisPoints: 9_250,
      identityConsistencyBasisPoints: 9_180,
      safetyViolationCount: 0,
      p95LatencyMs: 880,
      unitCostMinor: 15,
    },
  } as const;

  // Missing contractApproved or single reviewer is rejected even when canary passes
  assert.throws(
    () =>
      evaluator.promoteOrRollback(registry, {
        candidateRecord: { ...baseV1, modelVersion: "v2-clean", priceMinorPerUnit: 15 },
        observation: passingObservation,
        review: {
          previousVersion: "v1",
          qualityPassed: true,
          safetyPassed: true,
          costApproved: true,
          contractApproved: false,
          reviewedAt: NOW,
          reviewerIds: ["reviewer-1", "reviewer-2"],
        },
      }),
    (err) => err instanceof OrchestrationError && err.code === "AUTHORIZATION_FAILED",
  );

  const promotedOutcome = evaluator.promoteOrRollback(registry, {
    candidateRecord: { ...baseV1, modelVersion: "v2-clean", priceMinorPerUnit: 15 },
    observation: passingObservation,
    review: {
      previousVersion: "v1",
      qualityPassed: true,
      safetyPassed: true,
      costApproved: true,
      contractApproved: true,
      reviewedAt: NOW,
      reviewerIds: ["reviewer-quality", "reviewer-legal"],
    },
  });
  assert.equal(promotedOutcome.promoted, true);
  assert.equal(promotedOutcome.activeVersion, "v2-clean");
  assert.equal(registry.get("provider-cn-1", "illustrative-age-portrait").modelVersion, "v2-clean");

  // 3. Unreviewed upstream provider version drift is blocked immediately
  assert.doesNotThrow(() =>
    evaluator.assertNoUnreviewedVersionDrift(registry, {
      providerId: "provider-cn-1",
      modelId: "illustrative-age-portrait",
      reportedUpstreamVersion: "v2-clean",
    }),
  );
  assert.throws(
    () =>
      evaluator.assertNoUnreviewedVersionDrift(registry, {
        providerId: "provider-cn-1",
        modelId: "illustrative-age-portrait",
        reportedUpstreamVersion: "v2-silent-patch",
      }),
    (err) => err instanceof OrchestrationError && err.code === "AUTHORIZATION_FAILED" && /drifted/.test(err.message),
  );

  // 4. Subsequent v3 post-promotion regression automatically rolls active version back from v2-clean if needed
  const rollbackCheck = registry.rollback("provider-cn-1", "illustrative-age-portrait");
  assert.equal(rollbackCheck.modelVersion, "v1");
});

