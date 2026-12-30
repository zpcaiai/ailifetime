import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  PostgresLifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  B15_AGE_SPAN_BANDS,
  B15_QUALITY_DIMENSIONS,
  b15Sha256,
} from "../dist/b15-quality-evaluation-suite.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const MODEL_SHA = b15Sha256("b15-pg17-scorer-weights-v2.5.0");

const TOKENS = {
  modAlice: "b15-pg-moderator-alice-token-001",
  adminBob: "b15-pg-admin-bob-token-000000002",
  weakMod: "b15-pg-no-stepup-mod-token-00003",
  worker: "b15-pg-pipeline-worker-token-004",
  consumer1: "b15-pg-consumer-one-token-000005",
  consumer2: "b15-pg-consumer-two-token-000006",
  otherTenantAdmin: "b15-pg-other-tenant-admin-000007",
};

function sha256Hex(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function buildAcceptedB07MediaInput(assetId, participantIds) {
  const sourceSha256 = sha256Hex(`source:${assetId}`);
  const canonicalSha256 = sha256Hex(`canonical:${assetId}`);
  return {
    assetId,
    mimeType: "image/jpeg",
    byteLength: 24_576,
    faceCount: participantIds.length,
    participantIds,
    magicVerified: true,
    metadataStripped: true,
    malwareState: "clean",
    sourceSha256,
    canonicalSha256,
    lineageSha256: sha256Hex(`ltm-media-lineage-v1\n${sourceSha256}\n${canonicalSha256}\n`),
    scanEvidenceId: `scan-${assetId}`,
    scannerProvider: "trusted-media-scanner",
    scanAssessedAt: "2026-12-20T00:00:00.000Z",
    participantMappingEvidenceId: `participant-map-${assetId}`,
    participantMappingProvider: "trusted-participant-mapper",
    participantMappingAssessedAt: "2026-12-20T00:00:01.000Z",
    participantMapComplete: true,
    qualityDimensions: { width: 1536, height: 1536 },
  };
}

function makeCalibration(id, overrides = {}) {
  return {
    id,
    modelVersion: "scorer-v2.5.0",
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
    baselineMeans: {
      identity: 0.92,
      aestheticUsability: 0.88,
    },
    regression: {
      windowSize: 6,
      minimumSamples: 5,
      maximumFailureRate: 0.8,
      maxDimensionMeanDrop: 0.2,
      ...(overrides.regression ?? {}),
    },
    biasGuard: {
      maxAbsMeanBiasYears: 5,
      maxFalseRejectDisparity: 0.2,
    },
    ...Object.fromEntries(
      Object.entries(overrides).filter(([k]) => !["stratum", "thresholds", "regression"].includes(k)),
    ),
  };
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

test(
  "B15 PostgreSQL 17 FORCE RLS + HTTP E2E: stratified 9-dimension gates, project-scoped identity isolation, 8-axis golden+synthetic suite with separate consent/retention/opt-out, child-to-senior bias guard, bounded 4-path remediation, anti-misclick/anti-download review, publish gate, auto traffic stop & restart persistence",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B15 PostgreSQL 17 HTTP verification");

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const trustedEvidenceKey = {
      keyId: `b15-id-key-${randomUUID().slice(0, 8)}`,
      issuer: "identity-verifier",
      provider: "identity-registry",
      algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
      allowedScopes: ["identity.*"],
      allowedEnvironments: ["sandbox"],
    };

    const connectRuntime = (appName) =>
      PostgresLifeTimeMachineRuntime.connect({
        connectionString,
        allowLegacyConsentPolicy: true,
        applicationName: appName,
        trustedEvidenceKeys: [trustedEvidenceKey],
        evidencePolicy: "development",
        evidenceEnvironment: "sandbox",
      });

    let runtime = await connectRuntime("ltm-b15-pg17-primary");
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b15-a-${randomUUID()}`;
    const tenantB = `tenant-b15-b-${randomUUID()}`;
    let nowMs = Date.now();
    const clock = () => new Date(nowMs);
    const future12h = () => new Date(Date.now() + 12 * 3600_000).toISOString();

    const CONSUMER_1 = "b15-consumer-1";
    const CONSUMER_2 = "b15-consumer-2";

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.modAlice,
        actorId: "b15-mod-alice",
        tenantId: tenantA,
        roles: ["moderator"],
        permissions: ["*"],
        allowedPurposes: ["quality_assurance", "age_transformation"],
        stepUp: true,
      },
      {
        token: TOKENS.adminBob,
        actorId: "b15-admin-bob",
        tenantId: tenantA,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["quality_assurance", "age_transformation"],
        stepUp: true,
      },
      {
        token: TOKENS.weakMod,
        actorId: "b15-mod-nostepup",
        tenantId: tenantA,
        roles: ["moderator"],
        permissions: ["*"],
        allowedPurposes: ["quality_assurance"],
        stepUp: false,
      },
      {
        token: TOKENS.worker,
        actorId: "b15-quality-worker",
        tenantId: tenantA,
        roles: ["service_account"],
        permissions: ["*"],
        allowedPurposes: ["quality_assurance", "age_transformation"],
      },
      {
        token: TOKENS.consumer1,
        actorId: CONSUMER_1,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["quality_assurance", "age_transformation"],
      },
      {
        token: TOKENS.consumer2,
        actorId: CONSUMER_2,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["quality_assurance", "age_transformation"],
      },
      {
        token: TOKENS.otherTenantAdmin,
        actorId: "b15-tenant-b-admin",
        tenantId: tenantB,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["quality_assurance"],
        stepUp: true,
      },
    ]);

    let server;
    async function startServer() {
      server = createApiServer({
        runtime,
        authenticator,
        capabilityRegistry: registry,
        staticDirectory: null,
        appEnvironment: "test",
        clock,
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const address = server.address();
      assert.ok(address && typeof address === "object");
      return `http://127.0.0.1:${address.port}`;
    }
    let base = await startServer();

    t.after(async () => {
      server?.closeAllConnections?.();
      server?.close();
      await once(server, "close").catch(() => undefined);
      await runtime.close();
    });

    async function api(path, { method = "GET", token = TOKENS.adminBob, idem, body, purpose = "quality_assurance" } = {}) {
      const headers = {
        authorization: `Bearer ${token}`,
        "x-purpose": purpose,
      };
      if (idem !== undefined) headers["idempotency-key"] = idem;
      if (body !== undefined) headers["content-type"] = "application/json";
      const res = await fetch(`${base}${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      return { status: res.status, headers: res.headers, json: await res.json() };
    }

    const registeredParticipants = new Set();
    async function registerParticipant(tenantId, participantId, ownerActorId) {
      const key = `${tenantId}:${participantId}`;
      if (registeredParticipants.has(key)) return;
      const sys = {
        actorId: "b15-identity-seeder",
        tenantId,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        purpose: "age_transformation",
        requestId: `req-${participantId}`,
        operationId: `op-${participantId}`,
      };
      const expiresAt = future12h();
      const mutation = {
        operation: "participant.register",
        tenantId,
        participantId,
        ownerActorId,
        minorStatus: "adult",
        expiresAt,
        expectedVersion: null,
      };
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: `ev-${participantId}-${randomUUID().slice(0, 8)}`,
          tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: "f".repeat(64),
          issuedAt: new Date(Date.now() - 30_000).toISOString(),
          expiresAt,
          nonce: `nonce-${randomUUID()}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
      );
      await runtime.registerExternalEvidence(sys, { evidence: ev, idempotencyKey: `idem-ev-${ev.evidenceId}` });
      await runtime.registerParticipant(sys, {
        participantId,
        ownerActorId,
        minorStatus: "adult",
        expiresAt,
        expectedVersion: null,
        evidenceId: ev.evidenceId,
        idempotencyKey: `idem-part-${participantId}`,
      });
      registeredParticipants.add(key);
    }

    let assetSeq = 0;
    async function seedConsentedPhoto(ownerActorId, participantIds = [ownerActorId]) {
      assetSeq += 1;
      const assetId = `asset-b15-${assetSeq}-${randomUUID().slice(0, 8)}`;
      for (const pid of participantIds) {
        await registerParticipant(tenantA, pid, ownerActorId);
        await runtime.grantConsent(
          {
            actorId: ownerActorId,
            tenantId: tenantA,
            roles: ["consumer"],
            purpose: "age_transformation",
            requestId: `c-age-${assetId}-${pid}`,
          },
          {
            participantId: pid,
            grantorCapacity: "self",
            purpose: "age_transformation",
            scope: { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] },
            policyVersion: "privacy-v2",
            evidenceHash: "a".repeat(64),
            idempotencyKey: `idem-cage-${assetId}-${pid}`,
          },
        );
      }
      const qaConsents = [];
      for (const pid of participantIds) {
        const c = (
          await runtime.grantConsent(
            {
              actorId: ownerActorId,
              tenantId: tenantA,
              roles: ["consumer"],
              purpose: "quality_assurance",
              requestId: `c-qa-${assetId}-${pid}`,
            },
            {
              participantId: pid,
              grantorCapacity: "self",
              purpose: "quality_assurance",
              scope: { resource: `media.asset:${assetId}`, actions: ["process"] },
              policyVersion: "privacy-v2",
              evidenceHash: "b".repeat(64),
              idempotencyKey: `idem-cqa-${assetId}-${pid}`,
            },
          )
        ).value;
        qaConsents.push(c);
      }
      await registry.execute(runtime, "B07", {
        actor: {
          actorId: ownerActorId,
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: `b07-${assetId}`,
          operationId: `b07-op-${assetId}`,
        },
        idempotencyKey: `idem-b07-${assetId}`,
        input: buildAcceptedB07MediaInput(assetId, participantIds),
      });
      return { assetId, qaConsents };
    }

    function buildSample(assetId, tag, overrides = {}) {
      return {
        projectScopeId: `proj-${tag}`,
        sourceAssetId: assetId,
        outputAssetId: `out-${tag}`,
        outputSha256: b15Sha256(`pixels:${tag}`),
        targetAge: 35,
        provider: "provider-primary",
        templateId: "classic-timeline",
        channel: "web",
        modelVersion: "scorer-v2.5.0",
        modelSha256: MODEL_SHA,
        participants: [
          {
            participantId: CONSUMER_1,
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

    // ---- 1. RBAC, Purpose & Stratified Calibrations (B15-R02: no single black-box score) ------------
    assert.equal(
      (await api("/v1/quality/b15/calibrations", { token: TOKENS.adminBob, purpose: "age_transformation" })).status,
      403,
      "unrelated X-Purpose header on B15 quality gate route must fail closed",
    );
    assert.equal(
      (await api("/v1/quality/b15/calibrations", { method: "POST", token: TOKENS.consumer1, idem: "cal-c1-deny", body: makeCalibration("cal-x") })).status,
      403,
    );
    assert.equal(
      (await api("/v1/quality/b15/calibrations", { method: "POST", token: TOKENS.weakMod, idem: "cal-weak-deny", body: makeCalibration("cal-x") })).status,
      403,
    );
    const blackBoxAttempt = await api("/v1/quality/b15/calibrations", {
      method: "POST",
      idem: "cal-blackbox-reject",
      body: { ...makeCalibration("cal-blackbox"), compositeScoreThreshold: 0.85 },
    });
    assert.equal(blackBoxAttempt.status, 422);
    assert.match(blackBoxAttempt.json.error.message, /BLACK_BOX_COMPOSITE_PROHIBITED/);

    for (const band of B15_AGE_SPAN_BANDS) {
      const r = await api("/v1/quality/b15/calibrations", {
        method: "POST",
        idem: `cal-single-${band}-idem`,
        body: makeCalibration(`cal-single-${band}`, {
          stratum: { subjectMode: "single", ageSpanBand: band },
          ageToleranceYears: band === "wide_41_100" ? 8 : 6,
        }),
      });
      assert.equal(r.status, 201, JSON.stringify(r.json));
    }
    assert.equal(
      (
        await api("/v1/quality/b15/calibrations", {
          method: "POST",
          idem: "cal-multi-near-idem",
          body: makeCalibration("cal-multi-near", {
            stratum: { subjectMode: "multi", ageSpanBand: "near_0_15" },
          }),
        })
      ).status,
      201,
    );
    // Dedicated tight-window template to test automatic regression traffic stop cleanly
    assert.equal(
      (
        await api("/v1/quality/b15/calibrations", {
          method: "POST",
          idem: "cal-canary-stop-idem",
          body: makeCalibration("cal-canary-stop", {
            stratum: { templateId: "canary-stop-template" },
            regression: { windowSize: 3, minimumSamples: 2, maximumFailureRate: 0.5, maxDimensionMeanDrop: 0.15 },
          }),
        })
      ).status,
      201,
    );

    // Cross-tenant FORCE RLS check: tenantB sees 0 calibrations
    const tenantBCals = await api("/v1/quality/b15/calibrations", { token: TOKENS.otherTenantAdmin });
    assert.equal(tenantBCals.status, 200);
    assert.equal(tenantBCals.json.data.profiles.length, 0);

    // ---- 2. Golden Set Separate Consent, Retention, Self-Service Opt-Out, 8-Axis Suite & Bias -------
    const wrongPurposeConsent = await api("/v1/quality/b15/datasets/golden-consents", {
      method: "POST",
      token: TOKENS.consumer1,
      idem: "gconsent-wrong-purpose",
      body: {
        id: "gc-wrong",
        participantIds: [CONSUMER_1],
        purpose: "age_transformation",
        retentionUntil: new Date(nowMs + 60 * 86_400_000).toISOString(),
      },
    });
    assert.ok([403, 409, 422].includes(wrongPurposeConsent.status));
    assert.match(wrongPurposeConsent.json.error.message, /GOLDEN_SET_SEPARATE_CONSENT_REQUIRED/);

    // Consumer1 self-grants golden consent; Consumer2 colliding on 'gc-consumer-1' is rejected without leaking Consumer1's record
    assert.equal(
      (
        await api("/v1/quality/b15/datasets/golden-consents", {
          method: "POST",
          token: TOKENS.consumer1,
          idem: "gconsent-c1-idem",
          body: {
            id: "gc-consumer-1",
            participantIds: [CONSUMER_1],
            purpose: "golden_set_evaluation",
            retentionUntil: new Date(nowMs + 90 * 86_400_000).toISOString(),
          },
        })
      ).status,
      201,
    );
    const c2CollideConsent = await api("/v1/quality/b15/datasets/golden-consents", {
      method: "POST",
      token: TOKENS.consumer2,
      idem: "gconsent-c2-collide-c1",
      body: {
        id: "gc-consumer-1",
        participantIds: [CONSUMER_2],
        purpose: "golden_set_evaluation",
        retentionUntil: new Date(nowMs + 95 * 86_400_000).toISOString(),
      },
    });
    assert.equal(c2CollideConsent.status, 409);
    assert.equal(c2CollideConsent.json.data, undefined);
    // Reusing Consumer1's Idempotency-Key with a different golden consent ID fails with 409 IDEMPOTENCY_CONFLICT
    const c1IdemConflict = await api("/v1/quality/b15/datasets/golden-consents", {
      method: "POST",
      token: TOKENS.consumer1,
      idem: "gconsent-c1-idem",
      body: {
        id: "gc-consumer-1-other",
        participantIds: [CONSUMER_1],
        purpose: "golden_set_evaluation",
        retentionUntil: new Date(nowMs + 90 * 86_400_000).toISOString(),
      },
    });
    assert.equal(c1IdemConflict.status, 409);
    assert.equal(c1IdemConflict.json.error.code, "IDEMPOTENCY_CONFLICT");
    assert.equal(
      (
        await api("/v1/quality/b15/datasets/golden-consents", {
          method: "POST",
          token: TOKENS.consumer2,
          idem: "gconsent-c2-idem",
          body: {
            id: "gc-consumer-2-short",
            participantIds: [CONSUMER_2],
            purpose: "golden_set_evaluation",
            retentionUntil: new Date(nowMs + 2 * 86_400_000).toISOString(),
          },
        })
      ).status,
      201,
    );
    assert.equal(
      (
        await api("/v1/quality/b15/datasets/golden-consents", {
          method: "POST",
          token: TOKENS.adminBob,
          idem: "gconsent-admin-idem",
          body: {
            id: "gc-golden-pool",
            participantIds: ["golden-subj-1", "golden-subj-2"],
            purpose: "golden_set_evaluation",
            retentionUntil: new Date(nowMs + 120 * 86_400_000).toISOString(),
          },
        })
      ).status,
      201,
    );

    const baseTags = {
      gender: "female",
      skinTone: "light",
      ageBand: "adult_26_59",
      hairstyle: "long",
      eyewear: "none",
      facialHair: "none",
      occlusion: "unoccluded",
      lowQualityInput: "high_clarity",
    };

    // Register TWO sibling golden samples for Consumer1 + Consumer2's short-retention golden sample
    assert.equal(
      (
        await api("/v1/quality/b15/datasets/samples", {
          method: "POST",
          idem: "sample-c1-optout-idem",
          body: {
            id: "golden-c1-optout",
            datasetKind: "authorized_golden",
            goldenConsentId: "gc-consumer-1",
            expectedOutcome: "pass",
            tags: baseTags,
            sample: buildSample("golden-src-c1", "gc1"),
          },
        })
      ).status,
      201,
    );
    assert.equal(
      (
        await api("/v1/quality/b15/datasets/samples", {
          method: "POST",
          idem: "sample-c1-sibling-idem",
          body: {
            id: "golden-c1-sibling",
            datasetKind: "authorized_golden",
            goldenConsentId: "gc-consumer-1",
            expectedOutcome: "pass",
            tags: baseTags,
            sample: buildSample("golden-src-c1-sib", "gc1-sib"),
          },
        })
      ).status,
      201,
    );
    assert.equal(
      (
        await api("/v1/quality/b15/datasets/samples", {
          method: "POST",
          idem: "sample-c2-exp-idem",
          body: {
            id: "golden-c2-expiring",
            datasetKind: "authorized_golden",
            goldenConsentId: "gc-consumer-2-short",
            expectedOutcome: "pass",
            tags: baseTags,
            sample: buildSample("golden-src-c2", "gc2", {
              participants: [
                {
                  participantId: CONSUMER_2,
                  sourceAgeYears: 30,
                  estimatedAgeYears: 35,
                  ageConfidence: 0.91,
                  identity: 0.91,
                  facialDrift: 0.9,
                },
              ],
            }),
          },
        })
      ).status,
      201,
    );

    // Consumer2 cannot opt out Consumer1's golden sample (404), while Consumer1 self-service opts out cleanly!
    assert.equal(
      (
        await api("/v1/quality/b15/datasets/samples/golden-c1-optout/opt-out", {
          method: "POST",
          token: TOKENS.consumer2,
          idem: "evil-optout-c2",
          body: { reason: "Trying to delete someone else's golden sample" },
        })
      ).status,
      404,
    );
    const selfOptOut = await api("/v1/quality/b15/datasets/samples/golden-c1-optout/opt-out", {
      method: "POST",
      token: TOKENS.consumer1,
      idem: "self-optout-c1",
      body: { reason: "Exercising golden-set exit right" },
    });
    assert.equal(selfOptOut.status, 200);
    assert.equal(selfOptOut.json.data.sample.status, "opted_out");
    assert.equal(selfOptOut.json.data.sample.sample, null);
    // Re-granting withdrawn golden consent 'gc-consumer-1' fails closed with CONSENT_WITHDRAWN
    const resurrectGc = await api("/v1/quality/b15/datasets/golden-consents", {
      method: "POST",
      token: TOKENS.consumer1,
      idem: "gconsent-c1-resurrect",
      body: {
        id: "gc-consumer-1",
        participantIds: [CONSUMER_1],
        purpose: "golden_set_evaluation",
        retentionUntil: new Date(nowMs + 100 * 86_400_000).toISOString(),
      },
    });
    assert.ok([403, 409].includes(resurrectGc.status));
    assert.equal(resurrectGc.json.error.code, "CONSENT_WITHDRAWN");

    // Populate full 8-axis golden + synthetic coverage matrix
    const suiteMatrix = [
      {
        id: "g-mat-1",
        datasetKind: "authorized_golden",
        goldenConsentId: "gc-golden-pool",
        pid: "golden-subj-1",
        srcAge: 9,
        tgtAge: 74,
        estAge: 73,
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
        id: "g-mat-2",
        datasetKind: "authorized_golden",
        goldenConsentId: "gc-golden-pool",
        pid: "golden-subj-2",
        srcAge: 21,
        tgtAge: 32,
        estAge: 33,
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
        id: "s-mat-1",
        datasetKind: "synthetic",
        syntheticGeneratorId: "synth-face-rig-v2",
        pid: "syn-subj-1",
        srcAge: 34,
        tgtAge: 46,
        estAge: 45,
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
        id: "s-mat-2",
        datasetKind: "synthetic",
        syntheticGeneratorId: "synth-face-rig-v2",
        pid: "syn-subj-2",
        srcAge: 65,
        tgtAge: 78,
        estAge: 77,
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

    for (const item of suiteMatrix) {
      const r = await api("/v1/quality/b15/datasets/samples", {
        method: "POST",
        idem: `reg-${item.id}-idem`,
        body: {
          id: item.id,
          datasetKind: item.datasetKind,
          ...(item.goldenConsentId
            ? { goldenConsentId: item.goldenConsentId }
            : { syntheticGeneratorId: item.syntheticGeneratorId }),
          expectedOutcome: "pass",
          tags: item.tags,
          sample: buildSample(`src-${item.id}`, item.id, {
            targetAge: item.tgtAge,
            participants: [
              {
                participantId: item.pid,
                sourceAgeYears: item.srcAge,
                estimatedAgeYears: item.estAge,
                ageConfidence: 0.91,
                identity: 0.91,
                facialDrift: 0.89,
              },
            ],
          }),
        },
      });
      assert.equal(r.status, 201, JSON.stringify(r.json));
    }

    // Advance clock +3 days so golden-c2-expiring passes retentionUntil -> both expired & opted-out excluded!
    nowMs += 3 * 86_400_000;
    const evalSuiteOk = await api("/v1/quality/b15/datasets/evaluate", {
      method: "POST",
      idem: "eval-suite-ok-1",
      body: { runId: "suite-run-healthy-1" },
    });
    assert.equal(evalSuiteOk.status, 200, JSON.stringify(evalSuiteOk.json));
    assert.equal(evalSuiteOk.json.data.report.passed, true);
    assert.equal(evalSuiteOk.json.data.report.coverage.complete, true);
    assert.ok(evalSuiteOk.json.data.report.excludedExpiredOrWithdrawnIds.includes("golden-c1-optout"));
    assert.ok(evalSuiteOk.json.data.report.excludedExpiredOrWithdrawnIds.includes("golden-c1-sibling"));
    assert.ok(evalSuiteOk.json.data.report.excludedExpiredOrWithdrawnIds.includes("golden-c2-expiring"));

    // Negative Case 2 over HTTP: Child-to-senior age classifier systematic bias trips bias guard
    for (let i = 1; i <= 3; i += 1) {
      await api("/v1/quality/b15/datasets/samples", {
        method: "POST",
        idem: `reg-c2s-bias-${i}-idem`,
        body: {
          id: `s-c2s-bias-${i}`,
          datasetKind: "synthetic",
          syntheticGeneratorId: "synth-face-rig-v2",
          expectedOutcome: "pass",
          tags: suiteMatrix[0].tags,
          sample: buildSample(`src-bias-${i}`, `bias-${i}`, {
            targetAge: 76,
            participants: [
              {
                participantId: `syn-bias-${i}`,
                sourceAgeYears: 6,
                estimatedAgeYears: 56,
                ageConfidence: 0.9,
                identity: 0.91,
                facialDrift: 0.9,
              },
            ],
          }),
        },
      });
    }
    const evalSuiteBiased = await api("/v1/quality/b15/datasets/evaluate", {
      method: "POST",
      idem: "eval-suite-biased-1",
      body: { runId: "suite-run-biased-1" },
    });
    assert.equal(evalSuiteBiased.status, 200);
    assert.equal(evalSuiteBiased.json.data.report.passed, false);
    assert.equal(evalSuiteBiased.json.data.report.bias.biasDetected, true);

    // ---- 3. Runtime Evaluation, Constraint 1, Multi-Person, Negative Case 1 & R04 4-Path Caps -------
    const { assetId: assetSingle } = await seedConsentedPhoto(CONSUMER_1);
    const { assetId: assetMulti } = await seedConsentedPhoto(CONSUMER_1, [CONSUMER_1, CONSUMER_2]);

    // Constraint 1: Raw biometric embedding vector rejected over HTTP!
    const embedAttempt = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-raw-embedding-reject",
      body: {
        caseId: "case-raw-embed",
        ownerActorId: CONSUMER_1,
        sample: { ...buildSample(assetSingle, "raw-embed"), embeddingVector: [0.11, -0.32, 0.77] },
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(embedAttempt.status, 409);
    assert.match(embedAttempt.json.error.message, /CROSS_USER_BIOMETRIC_PROHIBITED/);

    // P2-1: Unlisted/custom biometric field fails closed with 422 VALIDATION_FAILED
    const customBiometricAttempt = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-custom-arcface-reject",
      body: {
        caseId: "case-custom-arcface",
        ownerActorId: CONSUMER_1,
        sample: { ...buildSample(assetSingle, "custom-arcface"), arcfaceDescriptor: [0.15, -0.42] },
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(customBiometricAttempt.status, 422);
    assert.match(customBiometricAttempt.json.error.message, /Unexpected field 'arcfaceDescriptor'/);

    // P2-3: Generic /v1/commands and /v1/queries fencing on media.quality-b15-* collections
    for (const fencedCol of [
      "media.quality-b15-calibrations",
      "media.quality-b15-golden-consents",
      "media.quality-b15-remediations",
      "media.quality-b15-publish-gates",
      "media.quality-b15-traffic-controls",
    ]) {
      const cmdRes = await api("/v1/commands", {
        method: "POST",
        token: TOKENS.adminBob,
        idem: `fence-cmd-${fencedCol}`,
        body: {
          command: "record.create",
          input: { collection: fencedCol, id: "forged-1", data: { forged: true } },
        },
      });
      assert.equal(cmdRes.status, 403, `Expected /v1/commands create on ${fencedCol} to be fenced (got ${cmdRes.status})`);
      const qryRes = await api("/v1/queries", {
        method: "POST",
        token: TOKENS.adminBob,
        body: { query: "record.list", input: { collection: fencedCol, limit: 10 } },
      });
      assert.equal(qryRes.status, 403, `Expected /v1/queries list on ${fencedCol} to be fenced (got ${qryRes.status})`);
    }

    // Multi-person evaluation uses per-person minimum (person 2 drifted -> fails identity)
    const multiEval = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-multi-drift-1",
      body: {
        caseId: "case-multi-drift",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetMulti, "multi-1", {
          participants: [
            { participantId: CONSUMER_1, sourceAgeYears: 28, estimatedAgeYears: 35, ageConfidence: 0.92, identity: 0.95, facialDrift: 0.93 },
            { participantId: CONSUMER_2, sourceAgeYears: 30, estimatedAgeYears: 35, ageConfidence: 0.91, identity: 0.73, facialDrift: 0.9 },
          ],
        }),
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(multiEval.status, 201, JSON.stringify(multiEval.json));
    assert.equal(multiEval.json.data.remediationCase.evaluation.stratum.subjectMode, "multi");
    assert.equal(multiEval.json.data.remediationCase.evaluation.scores.identity, 0.73);
    assert.equal(multiEval.json.data.remediationCase.recommendedPath, "auto_retry");

    // Negative Case 1 + R04 caps: Over-beautification identity drift -> auto_retry(x2) -> alternate_provider(x1) -> exhausted
    const overBeauty = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-overbeauty-1",
      body: {
        caseId: "case-overbeauty",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetSingle, "overbeauty", {
          participants: [
            { participantId: CONSUMER_1, sourceAgeYears: 28, estimatedAgeYears: 35, ageConfidence: 0.95, identity: 0.71, facialDrift: 0.69 },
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
        budgetPolicy: makeBudget({ maxTotalAttempts: 3, maxTotalCostMinor: 190 }),
      },
    });
    assert.equal(overBeauty.status, 201);
    assert.equal(overBeauty.json.data.remediationCase.evaluation.overBeautificationIdentityDrift, true);
    assert.equal(overBeauty.json.data.remediationCase.evaluation.eligibleForHumanAestheticOverride, false);

    // Concurrent same-key dispatch burst serializes via in_flight lock, increments attempt count ONCE, and returns 200 to all callers!
    const obBurst = await Promise.all(
      [1, 2, 3].map(() =>
        api("/v1/quality/b15/remediations/case-overbeauty/dispatch", {
          method: "POST",
          token: TOKENS.worker,
          idem: "disp-ob-r1",
          body: { path: "auto_retry" },
        }),
      ),
    );
    assert.ok(obBurst.every((r) => r.status === 200), JSON.stringify(obBurst.map((r) => r.status)));
    assert.equal(obBurst[0].json.data.remediationCase.totalAttemptsUsed, 1);
    await api("/v1/quality/b15/remediations/case-overbeauty/dispatch", {
      method: "POST",
      token: TOKENS.worker,
      idem: "disp-ob-r2",
      body: { path: "auto_retry" },
    });
    const altStep = await api("/v1/quality/b15/remediations/case-overbeauty/dispatch", {
      method: "POST",
      token: TOKENS.worker,
      idem: "disp-ob-alt",
      body: { path: "alternate_provider", alternateProvider: "provider-backup-a" },
    });
    assert.equal(altStep.status, 200);
    assert.equal(altStep.json.data.remediationCase.totalCostMinorSpent, 190);
    assert.equal(altStep.json.data.remediationCase.state, "exhausted_rejected");
    const overCap = await api("/v1/quality/b15/remediations/case-overbeauty/dispatch", {
      method: "POST",
      token: TOKENS.worker,
      idem: "disp-ob-overcap",
      body: { path: "local_repair" },
    });
    assert.equal(overCap.status, 409);
    assert.match(overCap.json.error.message, /REMEDIATION_CAP_EXCEEDED/);

    // Localized hand defect -> local_repair path cap verified
    const localEval = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-local-hand-1",
      body: {
        caseId: "case-local-hand",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetSingle, "local-hand", {
          imageScores: {
            pose: 0.9,
            background: 0.89,
            artifacts: 0.91,
            handsTeethEyes: 0.65,
            clarity: 0.9,
            aestheticUsability: 0.88,
          },
        }),
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(localEval.json.data.remediationCase.recommendedPath, "local_repair");
    const repair1 = await api("/v1/quality/b15/remediations/case-local-hand/dispatch", {
      method: "POST",
      token: TOKENS.worker,
      idem: "disp-lh-1",
      body: { path: "local_repair" },
    });
    assert.equal(repair1.status, 200);
    assert.equal(repair1.json.data.remediationCase.pathLedger.local_repair.attemptsUsed, 1);

    // ---- 4. Constraint 2, Negative Case 3 & B15-R05 Publish Gate ------------------------------------
    const aesEval = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-aesthetic-review-1",
      body: {
        caseId: "case-aes-review",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetSingle, "aes-review", {
          imageScores: {
            pose: 0.91,
            background: 0.9,
            artifacts: 0.92,
            handsTeethEyes: 0.92,
            clarity: 0.91,
            aestheticUsability: 0.74,
          },
        }),
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(aesEval.status, 201);
    assert.equal(aesEval.json.data.remediationCase.state, "awaiting_human_review");

    const queueRes = await api("/v1/quality/b15/reviews", { token: TOKENS.modAlice });
    assert.equal(queueRes.status, 200);
    const aesItem = queueRes.json.data.reviews.find((r) => r.caseId === "case-aes-review");
    assert.ok(aesItem);
    assert.equal(aesItem.downloadAllowed, false);
    assert.equal("sourceAssetId" in aesItem, false);

    // Negative Case 3a: Blind approve without preview fails closed!
    const blindClick = await api("/v1/quality/b15/reviews/case-aes-review/decisions", {
      method: "POST",
      token: TOKENS.modAlice,
      idem: "rev-blind-click-1",
      body: {
        action: "propose",
        decision: "approve",
        expectedVersion: aesItem.version,
        reason: "Approve without opening preview",
        ticket: "QA-701",
        confirmNoIdentityDrift: true,
      },
    });
    assert.equal(blindClick.status, 422);
    assert.match(blindClick.json.error.message, /REVIEW_PREVIEW_REQUIRED/);

    // Constraint 2: Preview sets anti-download headers
    const previewAlice = await api("/v1/quality/b15/reviews/case-aes-review/preview", { token: TOKENS.modAlice });
    assert.equal(previewAlice.status, 200);
    assert.equal(previewAlice.headers.get("content-disposition"), "inline");
    assert.equal(previewAlice.headers.get("x-ltm-download-policy"), "prohibited-inline-review-only");
    assert.equal(previewAlice.headers.get("x-frame-options"), "DENY");
    assert.match(previewAlice.headers.get("cache-control") ?? "", /no-store/);

    const verAfterAlicePreview = (await api("/v1/quality/b15/reviews", { token: TOKENS.modAlice })).json.data.reviews.find(
      (r) => r.caseId === "case-aes-review",
    ).version;

    // Negative Case 3b: Alice mis-clicks propose, then immediately retracts!
    const misclickProp = await api("/v1/quality/b15/reviews/case-aes-review/decisions", {
      method: "POST",
      token: TOKENS.modAlice,
      idem: "rev-misclick-prop-1",
      body: {
        action: "propose",
        decision: "approve",
        expectedVersion: verAfterAlicePreview,
        reason: "Accidental click on wrong item",
        ticket: "QA-701",
        confirmNoIdentityDrift: true,
      },
    });
    assert.equal(misclickProp.status, 200);
    const retracted = await api("/v1/quality/b15/reviews/case-aes-review/decisions", {
      method: "POST",
      token: TOKENS.modAlice,
      idem: "rev-retract-1",
      body: {
        action: "retract",
        expectedVersion: misclickProp.json.data.review.version,
        reason: "Undo accidental click",
      },
    });
    assert.equal(retracted.status, 200);
    assert.equal(retracted.json.data.review.state, "awaiting_human_review");

    // Proper two-person propose (Alice) + preview & confirm (Bob) -> Publish Gate
    const validProp = await api("/v1/quality/b15/reviews/case-aes-review/decisions", {
      method: "POST",
      token: TOKENS.modAlice,
      idem: "rev-valid-prop-1",
      body: {
        action: "propose",
        decision: "approve",
        expectedVersion: retracted.json.data.review.version,
        reason: "Soft film grain is artistic; identity & age dimensions all passed",
        ticket: "QA-702",
        confirmNoIdentityDrift: true,
      },
    });
    assert.equal(validProp.status, 200);
    await api("/v1/quality/b15/reviews/case-aes-review/preview", { token: TOKENS.adminBob });
    const verAfterBobPreview = (await api("/v1/quality/b15/reviews", { token: TOKENS.adminBob })).json.data.reviews.find(
      (r) => r.caseId === "case-aes-review",
    ).version;
    const confirmed = await api("/v1/quality/b15/reviews/case-aes-review/decisions", {
      method: "POST",
      token: TOKENS.adminBob,
      idem: "rev-bob-confirm-1",
      body: {
        action: "confirm",
        decision: "approve",
        expectedVersion: verAfterBobPreview,
        reason: "Confirmed artistic composition and intact facial identity",
        ticket: "QA-702",
        confirmNoIdentityDrift: true,
      },
    });
    assert.equal(confirmed.status, 200);
    assert.equal(confirmed.json.data.review.state, "human_approved");

    const pubGate = await api("/v1/quality/b15/publish-gates", {
      method: "POST",
      token: TOKENS.worker,
      idem: "pubgate-aes-1",
      body: { gateId: "pgate-aes-1", caseId: "case-aes-review" },
    });
    assert.equal(pubGate.status, 201, JSON.stringify(pubGate.json));
    const gateData = pubGate.json.data.publishGate;
    assert.equal(gateData.decision, "published");
    assert.equal(gateData.overridden, true);
    assert.equal(gateData.modelVersion, "scorer-v2.5.0");
    assert.equal(gateData.overrideReason, "Soft film grain is artistic; identity & age dimensions all passed");
    for (const dim of B15_QUALITY_DIMENSIONS) {
      assert.equal(typeof gateData.scores[dim], "number");
      assert.equal(typeof gateData.thresholds[dim], "number");
    }

    // P0-1 & P2-3 over PG17 HTTP:
    // 1) Reusing Idempotency-Key 'pubgate-aes-1' for a different caseId returns 409 IDEMPOTENCY_CONFLICT
    const pubGateIdemConflict = await api("/v1/quality/b15/publish-gates", {
      method: "POST",
      token: TOKENS.worker,
      idem: "pubgate-aes-1",
      body: { gateId: "pgate-aes-1", caseId: "case-overbeauty" },
    });
    assert.equal(pubGateIdemConflict.status, 409);
    assert.equal(pubGateIdemConflict.json.error.code, "IDEMPOTENCY_CONFLICT");

    // 2) Reusing gateId 'pgate-aes-1' with a NEW Idempotency-Key for unpublishable 'case-overbeauty' returns 409 PUBLISH_GATE_COLLISION (never 201!)
    const pubGateCollision = await api("/v1/quality/b15/publish-gates", {
      method: "POST",
      token: TOKENS.worker,
      idem: "pubgate-collision-attempt",
      body: { gateId: "pgate-aes-1", caseId: "case-overbeauty" },
    });
    assert.equal(pubGateCollision.status, 409);
    assert.match(pubGateCollision.json.error.message, /PUBLISH_GATE_COLLISION/);

    // 3) Duplicate caseId evaluation returns 409 VERSION_CONFLICT without polluting traffic controls
    const ctrlsBeforeDup = (await api("/v1/quality/b15/traffic-controls", { token: TOKENS.modAlice })).json.data.controls;
    const primaryCtrlBefore = ctrlsBeforeDup.find((c) => c.templateId === "classic-timeline" && c.subjectMode === "single");
    const dupCaseEval = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-dup-case-pollute-attempt",
      body: {
        caseId: "case-overbeauty",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetSingle, "dup-pollute-new-pixels", {
          imageScores: {
            pose: 0.5,
            background: 0.5,
            artifacts: 0.5,
            handsTeethEyes: 0.5,
            clarity: 0.5,
            aestheticUsability: 0.5,
          },
        }),
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(dupCaseEval.status, 409);
    const ctrlsAfterDup = (await api("/v1/quality/b15/traffic-controls", { token: TOKENS.modAlice })).json.data.controls;
    const primaryCtrlAfter = ctrlsAfterDup.find((c) => c.templateId === "classic-timeline" && c.subjectMode === "single");
    assert.equal(primaryCtrlAfter.sampleCount, primaryCtrlBefore.sampleCount);

    // ---- 5. Consent withdrawal & deleted source asset block B15 evaluation AND filter review queue ---
    const { assetId: assetRevoke, qaConsents: revokeConsents } = await seedConsentedPhoto(CONSUMER_1);
    // Create a pending review case BEFORE withdrawing consent, then verify withdrawal hides it from GET /v1/quality/b15/reviews
    const preWithdrawReview = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-pre-withdraw-queue",
      body: {
        caseId: "case-queue-withdraw-filter",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetRevoke, "queue-withdraw", {
          imageScores: {
            pose: 0.91,
            background: 0.9,
            artifacts: 0.92,
            handsTeethEyes: 0.92,
            clarity: 0.91,
            aestheticUsability: 0.73,
          },
        }),
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(preWithdrawReview.status, 201);
    assert.ok(
      (await api("/v1/quality/b15/reviews", { token: TOKENS.modAlice })).json.data.reviews.some(
        (r) => r.caseId === "case-queue-withdraw-filter",
      ),
    );
    await runtime.withdrawConsent(
      {
        actorId: CONSUMER_1,
        tenantId: tenantA,
        roles: ["consumer"],
        purpose: "quality_assurance",
        requestId: "withdraw-b15-qa",
      },
      {
        consentId: revokeConsents[0].id,
        expectedVersion: revokeConsents[0].version,
        reason: "Withdrew quality assurance consent",
        idempotencyKey: "idem-withdraw-b15-qa",
      },
    );
    assert.equal(
      (await api("/v1/quality/b15/reviews", { token: TOKENS.modAlice })).json.data.reviews.some(
        (r) => r.caseId === "case-queue-withdraw-filter",
      ),
      false,
      "Withdrawn quality_assurance consent must immediately remove pending case from review queue",
    );
    const evalRevoked = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-after-withdraw-1",
      body: {
        caseId: "case-revoked",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetRevoke, "revoked"),
        budgetPolicy: makeBudget(),
      },
    });
    assert.ok([403, 409].includes(evalRevoked.status));

    const { assetId: assetDeleted } = await seedConsentedPhoto(CONSUMER_1);
    await runtime.createRecord(
      {
        actorId: "b05-del-seeder",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        purpose: "product_operation",
        requestId: "del-b15-asset",
        stepUp: true,
      },
      {
        collection: "media.deletion-receipts",
        id: assetDeleted,
        processingPurpose: "product_operation",
        ownerActorId: CONSUMER_1,
        participantIds: [],
        data: { assetId: assetDeleted, deletedAt: clock().toISOString() },
        idempotencyKey: `del-b15-${assetDeleted}`,
      },
    );
    const evalDeleted = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-after-delete-1",
      body: {
        caseId: "case-deleted",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetDeleted, "deleted"),
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(evalDeleted.status, 409);
    assert.match(evalDeleted.json.error.message, /SOURCE_ASSET_DELETED/);

    // Dataset registration also rejects B05-deleted media
    const dsDeleted = await api("/v1/quality/b15/datasets/samples", {
      method: "POST",
      idem: "reg-deleted-sample-1",
      body: {
        id: "s-deleted-asset",
        datasetKind: "synthetic",
        syntheticGeneratorId: "synth-face-rig-v2",
        expectedOutcome: "pass",
        tags: baseTags,
        sample: buildSample(assetDeleted, "ds-del", {
          participants: [
            { participantId: "syn-del-1", sourceAgeYears: 25, estimatedAgeYears: 35, ageConfidence: 0.9, identity: 0.9, facialDrift: 0.9 },
          ],
        }),
      },
    });
    assert.equal(dsDeleted.status, 409);
    assert.match(dsDeleted.json.error.message, /SOURCE_ASSET_DELETED/);

    // ---- 6. B15-R05 Auto Regression Traffic Stop + Full PG17 Pool Restart + Two-Person Resume -------
    for (const idx of [1, 2]) {
      const tripRes = await api("/v1/quality/b15/evaluations", {
        method: "POST",
        token: TOKENS.worker,
        idem: `eval-canary-trip-${idx}`,
        body: {
          caseId: `case-canary-trip-${idx}`,
          ownerActorId: CONSUMER_1,
          sample: buildSample(assetSingle, `canary-trip-${idx}`, {
            templateId: "canary-stop-template",
            imageScores: {
              pose: 0.9,
              background: 0.89,
              artifacts: 0.55,
              handsTeethEyes: 0.9,
              clarity: 0.9,
              aestheticUsability: 0.88,
            },
          }),
          budgetPolicy: makeBudget(),
        },
      });
      assert.equal(tripRes.status, 201);
      if (idx === 2) {
        assert.equal(tripRes.json.data.trafficControl.state, "stopped");
      }
    }

    // Close HTTP server AND close PostgresLifeTimeMachineRuntime pool, reconnect fresh PG17 pool!
    server.closeAllConnections?.();
    server.close();
    await once(server, "close");
    await runtime.close();
    runtime = await connectRuntime("ltm-b15-pg17-restarted");
    base = await startServer();

    // Stopped latch and published gate record survive full PG17 restart!
    const persistedGate = await api("/v1/quality/b15/publish-gates/pgate-aes-1", { token: TOKENS.worker });
    assert.equal(persistedGate.status, 200);
    assert.equal(persistedGate.json.data.publishGate.overrideReason, "Soft film grain is artistic; identity & age dimensions all passed");

    const blockedAfterRestart = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-canary-blocked-after-restart",
      body: {
        caseId: "case-canary-blocked",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetSingle, "canary-blocked", { templateId: "canary-stop-template" }),
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(blockedAfterRestart.status, 409);
    assert.match(blockedAfterRestart.json.error.message, /QUALITY_REGRESSION_TRAFFIC_STOPPED/);

    // P1-2 over PG17 HTTP: B15 regression stop on 'canary-stop-template' ALSO blocks B14 AgeTimelineOrchestratorService (/v1/timelines/projects)!
    const blockedB14Timeline = await api("/v1/timelines/projects", {
      method: "POST",
      token: TOKENS.consumer1,
      purpose: "age_transformation",
      idem: "b14-proj-blocked-by-b15-stop",
      body: {
        projectId: "proj-b14-blocked-canary",
        sourceAssetId: assetSingle,
        participantIds: [CONSUMER_1],
        currentAge: 28,
        targetAges: [35, 50],
        seed: "seed-canary-stop-test",
        promptPolicyVersion: "prompt-v1",
        templateId: "canary-stop-template",
      },
    });
    assert.equal(blockedB14Timeline.status, 409, JSON.stringify(blockedB14Timeline.json));
    assert.equal(blockedB14Timeline.json.error.code, "PROCESSING_RESTRICTED");

    const ctrls = (await api("/v1/quality/b15/traffic-controls", { token: TOKENS.modAlice })).json.data.controls;
    const stoppedCtrl = ctrls.find((c) => c.templateId === "canary-stop-template");
    assert.ok(stoppedCtrl);
    assert.equal(stoppedCtrl.state, "stopped");

    const resProp = await api(`/v1/quality/b15/traffic-controls/${stoppedCtrl.id}/resume`, {
      method: "POST",
      token: TOKENS.modAlice,
      idem: "b15-resume-prop-1",
      body: {
        action: "propose",
        expectedVersion: stoppedCtrl.version,
        reason: "Canary template prompt defect rolled back and re-verified",
        ticket: "INC-1501",
      },
    });
    assert.equal(resProp.status, 200);

    const resConf = await api(`/v1/quality/b15/traffic-controls/${stoppedCtrl.id}/resume`, {
      method: "POST",
      token: TOKENS.adminBob,
      idem: "b15-resume-conf-1",
      body: {
        action: "confirm",
        expectedVersion: resProp.json.data.control.version,
        reason: "Second operator verified canary metrics",
        ticket: "INC-1501",
      },
    });
    assert.equal(resConf.status, 200);
    assert.equal(resConf.json.data.control.state, "active");
    assert.equal(resConf.json.data.control.epoch, 1);

    // Resumed stream accepts healthy evaluation and publishes natively (overrideReason === null)
    const resumedEval = await api("/v1/quality/b15/evaluations", {
      method: "POST",
      token: TOKENS.worker,
      idem: "eval-canary-healthy-after-resume",
      body: {
        caseId: "case-canary-healthy",
        ownerActorId: CONSUMER_1,
        sample: buildSample(assetSingle, "canary-healthy", { templateId: "canary-stop-template" }),
        budgetPolicy: makeBudget(),
      },
    });
    assert.equal(resumedEval.status, 201);
    assert.equal(resumedEval.json.data.remediationCase.state, "passed_ready");

    const nativeGate = await api("/v1/quality/b15/publish-gates", {
      method: "POST",
      token: TOKENS.worker,
      idem: "pubgate-canary-native-1",
      body: { gateId: "pgate-canary-native-1", caseId: "case-canary-healthy" },
    });
    assert.equal(nativeGate.status, 201);
    assert.equal(nativeGate.json.data.publishGate.overridden, false);
    assert.equal(nativeGate.json.data.publishGate.overrideReason, null);

    // And B14 AgeTimelineOrchestratorService (/v1/timelines/projects) succeeds again for 'canary-stop-template' after B15 traffic resume!
    const resumedB14Timeline = await api("/v1/timelines/projects", {
      method: "POST",
      token: TOKENS.consumer1,
      purpose: "age_transformation",
      idem: "b14-proj-allowed-after-b15-resume",
      body: {
        projectId: "proj-b14-resumed-canary",
        sourceAssetId: assetSingle,
        participantIds: [CONSUMER_1],
        currentAge: 28,
        targetAges: [35, 50],
        seed: "seed-canary-resume-test",
        promptPolicyVersion: "prompt-v1",
        templateId: "canary-stop-template",
      },
    });
    assert.equal(resumedB14Timeline.status, 201, JSON.stringify(resumedB14Timeline.json));
  },
);
