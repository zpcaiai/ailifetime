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
import { B17_RISK_CIRCUITS_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  financeAdmin1: "b18-pg-finance-admin-one-0000001",
  financeAdmin2: "b18-pg-finance-admin-two-0000002",
  weakFinanceNoStepUp: "b18-pg-finance-nostepup-00000003",
  worker1: "b18-pg-media-worker-one-00000004",
  consumerAlice: "b18-pg-consumer-alice-0000000005",
  consumerBob: "b18-pg-consumer-bob-000000000006",
  otherTenantAdmin: "b18-pg-tenant-b-admin-0000000007",
  otherTenantUser: "b18-pg-tenant-b-user-00000000008",
};

function sha256Hex(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function canonicalStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalStringify(v)).join(",")}]`;
  return `{${Object.entries(value)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`)
    .join(",")}}`;
}

test(
  "B18 PostgreSQL 17 FORCE RLS + HTTP E2E: explainable cost estimation & reservation, sudden provider pricing-spike quarantine, multi-level quotas & free-preview hard guard, cancellation quota release, PII-free subject-scoped safe cache, step-level cost to order/refund reconciliation, P50/P95/P99 compliant routing & pool restart durability",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B18 PostgreSQL 17 HTTP verification");

    let currentNow = new Date("2026-08-22T10:00:00.000Z");
    const clock = () => currentNow;

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b18-pg17-key-${randomUUID().slice(0, 8)}`,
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
        poolMax: 20,
        connectionTimeoutMs: 30_000,
        allowLegacyConsentPolicy: true,
        applicationName: appName,
        trustedEvidenceKeys: [trustedEvidenceKey],
        evidencePolicy: "development",
        evidenceEnvironment: "sandbox",
        clock: { now: clock },
      });

    let runtime = await connectRuntime("ltm-b18-pg17-primary");
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b18-a-${randomUUID()}`;
    const tenantB = `tenant-b18-b-${randomUUID()}`;
    const ALICE_ID = "b18-consumer-alice";
    const BOB_ID = "b18-consumer-bob";
    const TENANT_B_USER_ID = "b18-tenant-b-user";

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.financeAdmin1,
        actorId: "b18-finance-admin-1",
        tenantId: tenantA,
        roles: ["platform_admin", "finance_operator"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.financeAdmin2,
        actorId: "b18-finance-admin-2",
        tenantId: tenantA,
        roles: ["platform_admin", "finance_operator"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.weakFinanceNoStepUp,
        actorId: "b18-finance-nostepup",
        tenantId: tenantA,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation"],
        stepUp: false,
      },
      {
        token: TOKENS.worker1,
        actorId: "b18-media-worker-1",
        tenantId: tenantA,
        roles: ["service_account"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.consumerAlice,
        actorId: ALICE_ID,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.consumerBob,
        actorId: BOB_ID,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.otherTenantAdmin,
        actorId: "b18-tenant-b-admin",
        tenantId: tenantB,
        roles: ["platform_admin", "finance_operator"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.otherTenantUser,
        actorId: TENANT_B_USER_ID,
        tenantId: tenantB,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
    ]);

    let server;
    let baseUrl;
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
      baseUrl = `http://127.0.0.1:${server.address().port}`;
    }

    async function stopServer() {
      if (server) {
        server.close();
        await once(server, "close");
        server = undefined;
      }
    }

    t.after(async () => {
      await stopServer();
      if (runtime) await runtime.close();
    });

    await startServer();

    async function callApi(
      method,
      path,
      { token = TOKENS.consumerAlice, purpose = "age_transformation", idem, body } = {},
    ) {
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "x-purpose": purpose,
          ...(idem === undefined ? {} : { "idempotency-key": idem }),
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const text = await res.text();
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        json: text ? JSON.parse(text) : null,
      };
    }

    const registeredParticipantKeys = new Set();

    async function seedIntakeAndConsent({
      tenantId = tenantA,
      ownerActorId = ALICE_ID,
      ownerToken = TOKENS.consumerAlice,
      participantId,
      sourceAssetId,
      canonicalSha256 = sha256Hex(`canonical:${sourceAssetId}`),
      containsMinor = false,
    }) {
      const sys = {
        actorId: "b18-pg17-seeder",
        tenantId,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        guardianVerified: true,
        permissions: ["*"],
        purpose: "age_transformation",
        requestId: `req-seed-${sourceAssetId}`,
        stepUp: true,
      };

      const pKey = `${tenantId}::${participantId}`;
      if (!registeredParticipantKeys.has(pKey)) {
        const evExpiresAt = "2026-08-24T00:00:00.000Z";
        const mutation = {
          operation: "participant.register",
          tenantId,
          participantId,
          ownerActorId,
          minorStatus: "adult",
          expiresAt: evExpiresAt,
          expectedVersion: null,
        };
        const evidenceId = `ev-${participantId}-${sourceAssetId}`;
        const ev = signExternalEvidence(
          {
            version: "ltm.external-evidence.v1",
            evidenceId,
            tenantId,
            issuer: trustedEvidenceKey.issuer,
            provider: trustedEvidenceKey.provider,
            environment: "sandbox",
            scope: participantEvidenceScope(mutation),
            artifactSha256: sha256Hex(canonicalStringify(mutation)),
            issuedAt: currentNow.toISOString(),
            expiresAt: evExpiresAt,
            nonce: `nonce-${evidenceId}`,
            replayPolicy: "single_use",
            algorithm: "Ed25519",
            keyId: trustedEvidenceKey.keyId,
          },
          privatePem,
        );
        await runtime.registerExternalEvidence(
          { ...sys, operationId: `op-ev-${evidenceId}` },
          { evidence: ev, idempotencyKey: `idem-ev-${evidenceId}` },
        );
        await runtime.registerParticipant(
          { ...sys, operationId: `op-part-${evidenceId}` },
          {
            participantId,
            ownerActorId,
            minorStatus: "adult",
            expiresAt: evExpiresAt,
            expectedVersion: null,
            evidenceId,
            idempotencyKey: `idem-part-${evidenceId}`,
          },
        );
        registeredParticipantKeys.add(pKey);
      }

      const grantRes = await callApi("POST", "/v1/commands", {
        token: ownerToken,
        idem: `idem-consent-${sourceAssetId}`,
        body: {
          command: "consent.grant",
          input: {
            participantId,
            grantorCapacity: "self",
            purpose: "age_transformation",
            scope: { resource: `media.asset:${sourceAssetId}`, actions: ["ingest", "process", "transform"] },
            policyVersion: "consent-v1",
            evidenceHash: "e".repeat(64),
          },
        },
      });
      assert.equal(grantRes.status, 200);
      const consentRecord = grantRes.json.data.value ?? grantRes.json.data;

      const rawSourceSha256 = sha256Hex(`raw:${sourceAssetId}`);
      await runtime.createRecord(sys, {
        collection: "media.intake-results",
        id: sourceAssetId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor,
        data: {
          assetId: sourceAssetId,
          mimeType: "image/jpeg",
          byteLength: 32_768,
          faceCount: 1,
          participantIds: [participantId],
          containsMinor,
          executionState: "persisted",
          malwareState: "clean",
          magicVerified: true,
          metadataStripped: true,
          sourceSha256: rawSourceSha256,
          canonicalSha256,
          lineageSha256: sha256Hex(`ltm-media-lineage-v1\n${rawSourceSha256}\n${canonicalSha256}\n`),
          qualityDimensions: { width: 1536, height: 1536 },
        },
        idempotencyKey: `idem-intake-${sourceAssetId}`,
      });

      return { canonicalSha256, consentRecord };
    }

    let aliceCacheKey;
    let aliceSettlementId;

    await t.test(
      "1. B18-R01, B18-R02, Constraint 1 & Negative Cases 1 & 3: policy contract, provider pricing catalog, sudden pricing-spike quarantine + SoD override, free-preview hard guard, multi-level quota degradation/queueing & idempotent cancellation release",
      async () => {
        const policyRes = await callApi("GET", "/v1/cost/b18/policy");
        assert.equal(policyRes.status, 200);
        assert.equal(policyRes.json.data.unit, "minor");
        assert.equal(policyRes.json.data.invariants.freePreviewHardBudgetAndAntiAbuse, true);
        assert.equal(policyRes.json.data.invariants.cacheKeyZeroPlaintextPii, true);

        await seedIntakeAndConsent({
          participantId: "part-pg-alice-1",
          sourceAssetId: "src-pg-alice-1",
        });

        // Weak finance role without step-up cannot mutate pricing profiles -> 403 AUTH_FORBIDDEN
        const noStepUp = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.weakFinanceNoStepUp,
          idem: "idem-pg-price-nostepup",
          body: {
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            pricingVersion: "v2026.08.1",
            rates: {
              currency: "CNY",
              nodeRenderBaseMinor: 100,
              tokenPerMillionMinor: 500,
              videoSecondBaseMinor: 200,
              storagePerMbMinor: 2,
              egressPerMbMinor: 3,
              qualityGatePerNodeMinor: 10,
              humanReviewUnitMinor: 200,
              retryFactorBps: 5_000,
            },
            caseTicketId: "FIN-PG-001",
            reason: "Should fail without step-up",
          },
        });
        assert.equal(noStepUp.status, 403);

        const basePrice = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.financeAdmin1,
          idem: "idem-pg-price-base-1",
          body: {
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            pricingVersion: "v2026.08.1",
            rates: {
              currency: "CNY",
              nodeRenderBaseMinor: 100,
              tokenPerMillionMinor: 500,
              videoSecondBaseMinor: 200,
              storagePerMbMinor: 2,
              egressPerMbMinor: 3,
              qualityGatePerNodeMinor: 10,
              humanReviewUnitMinor: 200,
              retryFactorBps: 5_000,
            },
            maxAllowedUnitDriftBps: 2_000,
            caseTicketId: "FIN-PG-001",
            reason: "Approved baseline pricing for seedream-age-v2.1",
          },
        });
        assert.equal(basePrice.status, 201);
        assert.equal(basePrice.json.data.pricingProfile.spikeStatus, "normal");

        // Configure free_preview hard guard (max 300 minor/day, max 2/hour burst)
        const fpPol = await callApi("POST", "/v1/cost/b18/quota-policies", {
          token: TOKENS.financeAdmin1,
          idem: "idem-pg-qpol-fp",
          body: {
            scopeKind: "free_preview_guard",
            scopeId: tenantA,
            policyVersion: "ltm.b18-cost-policy.v1",
            maxConcurrent: 4,
            maxRequestsPerMinute: 10,
            dailyBudgetMinor: 300,
            softDegradeThresholdBps: 10_000,
            maxQueueDepth: 0,
            freePreviewConfig: {
              maxFreePreviewDailyMinor: 300,
              maxFreePreviewDailyCount: 2,
              maxFreePreviewHourlyBurstCount: 2,
              maxFreePreviewNodesPerJob: 3,
              maxFreePreviewResolutionTier: "preview_512",
              allowFreePreviewVideo: false,
            },
            caseTicketId: "FIN-PG-FP",
            reason: "Hard free preview daily budget and anti-abuse cap",
          },
        });
        assert.equal(fpPol.status, 201);

        // Constraint 1: Free preview within budget succeeds (201)
        const fpRes1 = await callApi("POST", "/v1/cost/b18/reservations", {
          idem: "idem-pg-fp-res-1",
          body: {
            reservationId: "res-pg-fp-1",
            sourceAssetId: "src-pg-alice-1",
            participantIds: ["part-pg-alice-1"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            planTier: "free_preview",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 3,
            resolutionTier: "preview_512",
            videoDurationSeconds: 0,
            estimatedPromptTokens: 2_000,
            estimatedStorageMb: 2,
            estimatedEgressMb: 2,
            retryBudget: 0,
            deviceFingerprint: "fp-device-pg-001",
          },
        });
        assert.equal(fpRes1.status, 201);
        assert.equal(fpRes1.headers["x-ltm-cost-currency"], "CNY");
        assert.equal(fpRes1.headers["x-ltm-cost-unit"], "minor");
        assert.equal(fpRes1.json.data.reservation.reservedDirectCostMinor, 191);

        // Second free preview exceeding 300 minor daily cap -> 429 QUOTA_EXCEEDED
        const fpRes2Blocked = await callApi("POST", "/v1/cost/b18/reservations", {
          idem: "idem-pg-fp-res-2-over",
          body: {
            reservationId: "res-pg-fp-2-over",
            sourceAssetId: "src-pg-alice-1",
            participantIds: ["part-pg-alice-1"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            planTier: "free_preview",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 3,
            resolutionTier: "preview_512",
            videoDurationSeconds: 0,
            estimatedPromptTokens: 2_000,
            estimatedStorageMb: 2,
            estimatedEgressMb: 2,
            retryBudget: 0,
            deviceFingerprint: "fp-device-pg-001",
          },
        });
        assert.equal(fpRes2Blocked.status, 429);
        assert.equal(fpRes2Blocked.json.error.details.catalogCode, "QUOTA_EXCEEDED");

        // Negative Case 3: Cancel res-pg-fp-1 twice with different idempotency keys -> releases 191 minor once, no double release!
        const cancelFp1 = await callApi("POST", "/v1/cost/b18/reservations/res-pg-fp-1/cancel", {
          idem: "idem-pg-cancel-fp-1a",
          body: { reason: "Customer cancelled free preview" },
        });
        assert.equal(cancelFp1.status, 200);
        assert.equal(cancelFp1.json.data.reservation.status, "cancelled_released");
        assert.equal(cancelFp1.json.data.reservation.releasedMinorOnCancelOrSettle, 191);

        const cancelFp1Dup = await callApi("POST", "/v1/cost/b18/reservations/res-pg-fp-1/cancel", {
          idem: "idem-pg-cancel-fp-1b",
          body: { reason: "Duplicate client cancel retry" },
        });
        assert.equal(cancelFp1Dup.status, 200);
        assert.equal(cancelFp1Dup.json.data.reservation.status, "cancelled_released");

        // Configure user quota for Alice (dailyBudgetMinor: 4_200, maxConcurrent: 1, maxQueueDepth: 2)
        const userPol = await callApi("POST", "/v1/cost/b18/quota-policies", {
          token: TOKENS.financeAdmin1,
          idem: "idem-pg-qpol-user-alice",
          body: {
            scopeKind: "user",
            scopeId: ALICE_ID,
            policyVersion: "ltm.b18-cost-policy.v1",
            maxConcurrent: 1,
            maxRequestsPerMinute: 12,
            dailyBudgetMinor: 4_200,
            softDegradeThresholdBps: 7_500,
            maxQueueDepth: 2,
            caseTicketId: "FIN-PG-U1",
            reason: "Alice PG17 multi-level quota cap",
          },
        });
        assert.equal(userPol.status, 201);

        // Request ultra_4k exceeding 4_200 minor -> automatically degrades to standard_1024 (201, degraded_safe_profile)
        const paidDegraded = await callApi("POST", "/v1/cost/b18/reservations", {
          idem: "idem-pg-paid-deg-1",
          body: {
            reservationId: "res-pg-paid-1",
            sourceAssetId: "src-pg-alice-1",
            participantIds: ["part-pg-alice-1"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            campaignId: "camp-autumn-2026",
            planTier: "paid_pro",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 10,
            resolutionTier: "ultra_4k",
            videoDurationSeconds: 4,
            estimatedPromptTokens: 6_000,
            estimatedStorageMb: 12,
            estimatedEgressMb: 16,
            retryBudget: 1,
            channelRevenueShareBps: 1_200,
            quotedGrossOrderMinor: 6_800,
            allowCompliantDegradation: true,
          },
        });
        assert.equal(paidDegraded.status, 201);
        assert.equal(paidDegraded.headers["x-ltm-admission-decision"], "degraded_safe_profile");
        assert.equal(paidDegraded.json.data.reservation.estimate.resolutionTier, "standard_1024");

        // Concurrent second paid job while maxConcurrent=1 is occupied -> 202 queued_backpressure!
        const paidQueued = await callApi("POST", "/v1/cost/b18/reservations", {
          idem: "idem-pg-paid-queued-2",
          body: {
            reservationId: "res-pg-paid-queued-2",
            sourceAssetId: "src-pg-alice-1",
            participantIds: ["part-pg-alice-1"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            planTier: "paid_standard",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 4,
            resolutionTier: "standard_1024",
            videoDurationSeconds: 0,
            retryBudget: 0,
            allowCompliantDegradation: false,
          },
        });
        assert.equal(paidQueued.status, 202);
        assert.equal(paidQueued.json.data.reservation.status, "queued_backpressure");
        assert.equal(paidQueued.json.data.reservation.queuePosition, 1);

        const cancelQueued = await callApi("POST", "/v1/cost/b18/reservations/res-pg-paid-queued-2/cancel", {
          idem: "idem-pg-cancel-queued-2",
          body: { reason: "Release queued job" },
        });
        assert.equal(cancelQueued.status, 200);

        // Negative Case 1: Sudden +300% provider pricing spike is quarantined and blocks new reservations (409 PRICE_QUOTE_EXPIRED)
        const spikeFeed = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.financeAdmin1,
          idem: "idem-pg-price-spike-1",
          body: {
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            pricingVersion: "v2026.08.2-spiked",
            rates: {
              currency: "CNY",
              nodeRenderBaseMinor: 420,
              tokenPerMillionMinor: 500,
              videoSecondBaseMinor: 850,
              storagePerMbMinor: 2,
              egressPerMbMinor: 3,
              qualityGatePerNodeMinor: 10,
              humanReviewUnitMinor: 200,
              retryFactorBps: 5_000,
            },
            maxAllowedUnitDriftBps: 2_000,
            caseTicketId: "FIN-PG-SPIKE",
            reason: "Upstream vendor rate card spiked +320%",
          },
        });
        assert.equal(spikeFeed.status, 201);
        assert.equal(spikeFeed.json.data.pricingProfile.spikeStatus, "spike_quarantined");

        const spikeBlocked = await callApi("POST", "/v1/cost/b18/reservations", {
          idem: "idem-pg-res-spike-blocked",
          body: {
            reservationId: "res-pg-spike-blocked",
            sourceAssetId: "src-pg-alice-1",
            participantIds: ["part-pg-alice-1"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            planTier: "paid_pro",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 2,
            resolutionTier: "standard_1024",
          },
        });
        assert.equal(spikeBlocked.status, 409);
        assert.equal(spikeBlocked.json.error.details.catalogCode, "PRICE_QUOTE_EXPIRED");

        // Same financeAdmin1 cannot self-override quarantined spike -> 403 AUTH_FORBIDDEN
        const selfOverrideBlocked = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.financeAdmin1,
          idem: "idem-pg-price-self-override",
          body: {
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            pricingVersion: "v2026.08.2-spiked",
            rates: spikeFeed.json.data.pricingProfile.rates,
            maxAllowedUnitDriftBps: 2_000,
            approvedSpikeOverride: true,
            caseTicketId: "FIN-PG-SELF-OVR",
            reason: "Attempting unilateral override",
          },
        });
        assert.equal(selfOverrideBlocked.status, 403);

        // Distinct financeAdmin2 restores healthy negotiated baseline rates
        const restorePrice = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.financeAdmin2,
          idem: "idem-pg-price-restore-normal",
          body: {
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            pricingVersion: "v2026.08.3",
            rates: basePrice.json.data.pricingProfile.rates,
            maxAllowedUnitDriftBps: 2_000,
            caseTicketId: "FIN-PG-RESTORE",
            reason: "Vendor rolled back price spike to contracted baseline",
          },
        });
        assert.equal(restorePrice.status, 201);
        assert.equal(restorePrice.json.data.pricingProfile.spikeStatus, "normal");
      },
    );

    await t.test(
      "2. B18-R04 & Constraint 2: step-level actual cost ledger (tokens/image/video/storage/bandwidth/human_review), order revenue settlement & post-settlement refund reconciliation",
      async () => {
        const steps = [
          { stepId: "st-tok", category: "tokens", currency: "CNY", quantity: 5_800, unitCostMinor: 1, actualCostMinor: 3 },
          { stepId: "st-img", category: "image_render", currency: "CNY", quantity: 10, unitCostMinor: 100, actualCostMinor: 1_000 },
          { stepId: "st-vid", category: "video_transcode", currency: "CNY", quantity: 4, unitCostMinor: 200, actualCostMinor: 800 },
          { stepId: "st-obj", category: "object_storage", currency: "CNY", quantity: 12, unitCostMinor: 2, actualCostMinor: 24 },
          { stepId: "st-cdn", category: "egress_bandwidth", currency: "CNY", quantity: 16, unitCostMinor: 3, actualCostMinor: 48 },
          { stepId: "st-rev", category: "human_review", currency: "CNY", quantity: 1, unitCostMinor: 200, actualCostMinor: 200 },
        ];
        for (const s of steps) {
          const stepRes = await callApi("POST", "/v1/cost/b18/reservations/res-pg-paid-1/step-usage", {
            token: TOKENS.worker1,
            idem: `idem-pg-step-${s.stepId}`,
            body: s,
          });
          assert.equal(stepRes.status, 201);
        }

        // Duplicate stepId with a different Idempotency-Key -> 409 VERSION_CONFLICT
        const dupStep = await callApi("POST", "/v1/cost/b18/reservations/res-pg-paid-1/step-usage", {
          token: TOKENS.worker1,
          idem: "idem-pg-step-dup-conflict",
          body: steps[0],
        });
        assert.equal(dupStep.status, 409);

        // Settle reservation against order revenue in matching CNY minor units
        aliceSettlementId = "settle-pg-alice-1";
        const settleRes = await callApi("POST", "/v1/cost/b18/reservations/res-pg-paid-1/settle", {
          token: TOKENS.worker1,
          idem: "idem-pg-settle-1",
          body: {
            settlementId: aliceSettlementId,
            orderId: "ord-pg-20260822-001",
            currency: "CNY",
            grossOrderRevenueMinor: 6_800,
            refundedAmountMinor: 0,
            channelRevenueShareMinor: 816,
            taxWithheldMinor: 385,
            policyVersion: "ltm.b18-cost-policy.v1",
          },
        });
        assert.equal(settleRes.status, 201);
        assert.equal(settleRes.json.data.settlement.reconciliation.actualTotalCostMinor, 2_075);
        assert.equal(settleRes.json.data.settlement.reconciliation.netRecognizedRevenueMinor, 5_599);
        assert.equal(settleRes.json.data.settlement.reconciliation.netContributionMarginMinor, 3_524);

        // Attribute a partial customer refund and verify net contribution updates cleanly
        const refundRes = await callApi("POST", `/v1/cost/b18/settlements/${aliceSettlementId}/refunds`, {
          token: TOKENS.financeAdmin1,
          idem: "idem-pg-refund-1",
          body: {
            refundEventId: "ref-pg-001",
            currency: "CNY",
            addedRefundMinor: 2_000,
            reason: "Approved partial refund on delayed delivery",
          },
        });
        assert.equal(refundRes.status, 200);
        assert.equal(refundRes.json.data.settlement.reconciliation.refundedAmountMinor, 2_000);
        assert.equal(refundRes.json.data.settlement.reconciliation.netContributionMarginMinor, 1_524);
        assert.equal(refundRes.json.data.settlement.reconciliation.lossMakingAlert, true);
      },
    );

    await t.test(
      "3. B18-R03, Constraint 3 & Negative Case 2: PII-free HMAC safe intermediate cache, zero cross-user & zero cross-tenant face cache hits on identical photo SHA-256",
      async () => {
        const identicalPortraitSha = sha256Hex("shared-identical-portrait-bytes-across-users-and-tenants");
        await seedIntakeAndConsent({
          ownerActorId: ALICE_ID,
          ownerToken: TOKENS.consumerAlice,
          participantId: "part-pg-cache-alice",
          sourceAssetId: "src-pg-cache-alice",
          canonicalSha256: identicalPortraitSha,
        });
        await seedIntakeAndConsent({
          ownerActorId: BOB_ID,
          ownerToken: TOKENS.consumerBob,
          participantId: "part-pg-cache-bob",
          sourceAssetId: "src-pg-cache-bob",
          canonicalSha256: identicalPortraitSha,
        });
        await seedIntakeAndConsent({
          tenantId: tenantB,
          ownerActorId: TENANT_B_USER_ID,
          ownerToken: TOKENS.otherTenantUser,
          participantId: "part-pg-cache-tenantb",
          sourceAssetId: "src-pg-cache-tenantb",
          canonicalSha256: identicalPortraitSha,
        });

        // Reject unsafe final_face_render stage -> 409 PROCESSING_RESTRICTED
        const unsafeStage = await callApi("POST", "/v1/cost/b18/cache/store", {
          idem: "idem-pg-cache-unsafe-stage",
          body: {
            sourceAssetId: "src-pg-cache-alice",
            participantIds: ["part-pg-cache-alice"],
            artifactStage: "final_face_render",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
            artifactSha256: sha256Hex("unsafe-final-face"),
            objectKey: "cas/b18/unsafe/face",
            byteLength: 1024,
          },
        });
        assert.equal(unsafeStage.status, 409);

        // Store Alice's safe intermediate conditioning latents
        const storeRes = await callApi("POST", "/v1/cost/b18/cache/store", {
          idem: "idem-pg-cache-store-alice",
          body: {
            sourceAssetId: "src-pg-cache-alice",
            participantIds: ["part-pg-cache-alice"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
            artifactSha256: sha256Hex("alice-pg-latent-tensor"),
            objectKey: "cas/b18/12/34/567890abcdef",
            byteLength: 131_072,
            savedComputeMinor: 150,
            ttlSeconds: 7_200,
          },
        });
        assert.equal(storeRes.status, 201);
        aliceCacheKey = storeRes.json.data.cacheEntry.cacheKey;
        assert.match(aliceCacheKey, /^b18chk_[a-f0-9]{64}$/u);
        assert.equal(aliceCacheKey.includes("alice"), false);
        assert.equal(aliceCacheKey.includes(tenantA), false);

        // Alice same subject + same policy -> cacheHit: true
        const aliceHit = await callApi("POST", "/v1/cost/b18/cache/lookup", {
          body: {
            sourceAssetId: "src-pg-cache-alice",
            participantIds: ["part-pg-cache-alice"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
          },
        });
        assert.equal(aliceHit.status, 200);
        assert.equal(aliceHit.json.data.cacheHit, true);

        // Negative Case 2a: Bob in same tenant with IDENTICAL photo SHA-256 + stolen requestedCacheKey -> cacheHit: false!
        const bobStolenProbe = await callApi("POST", "/v1/cost/b18/cache/lookup", {
          token: TOKENS.consumerBob,
          body: {
            sourceAssetId: "src-pg-cache-bob",
            participantIds: ["part-pg-cache-bob"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
            requestedCacheKey: aliceCacheKey,
          },
        });
        assert.equal(bobStolenProbe.status, 200);
        assert.equal(bobStolenProbe.json.data.cacheHit, false);
        assert.equal(bobStolenProbe.json.data.missReason, "CROSS_USER_SUBJECT_ISOLATION_MISMATCH");
        assert.equal(bobStolenProbe.json.data.entry, null);

        // Negative Case 2b: Tenant B user with IDENTICAL photo SHA-256 + stolen requestedCacheKey -> PG17 FORCE RLS blocks cross-tenant hit!
        const tenantBProbe = await callApi("POST", "/v1/cost/b18/cache/lookup", {
          token: TOKENS.otherTenantUser,
          body: {
            sourceAssetId: "src-pg-cache-tenantb",
            participantIds: ["part-pg-cache-tenantb"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
            requestedCacheKey: aliceCacheKey,
          },
        });
        assert.equal(tenantBProbe.status, 200);
        assert.equal(tenantBProbe.json.data.cacheHit, false);
        assert.equal(tenantBProbe.json.data.entry, null);
      },
    );

    await t.test(
      "4. B18-R05, Security Fences (/v1/capabilities/B18 & media.b18-*), Cross-Tenant FORCE RLS 404, PG17 Pool Restart Durability & B05 Deletion Cascade",
      async () => {
        await seedIntakeAndConsent({
          participantId: "part-pg-minor-rt",
          sourceAssetId: "src-pg-minor-rt",
          containsMinor: true,
        });

        // Register foreign-region route, B17-circuit-open route, slow/cost-regressed route, and healthy compliant route
        const routes = [
          {
            routeId: "pg-rt-foreign",
            provider: "foreign-cloud",
            modelVersion: "fast-us-v1",
            region: "eu-west-1",
            resolutionTier: "hd_2048",
            currency: "CNY",
            baselineUnitCostMinor: 35,
            certifiedQualityScore: 0.96,
            supportsMinorSafeMode: true,
            caseTicketId: "PG-RT-1",
            reason: "Out-of-region route",
          },
          {
            routeId: "pg-rt-b17-open",
            provider: "seedream-cloud",
            modelVersion: "pg-model-b17-open",
            region: "cn-north-1",
            resolutionTier: "hd_2048",
            currency: "CNY",
            baselineUnitCostMinor: 50,
            certifiedQualityScore: 0.95,
            supportsMinorSafeMode: true,
            caseTicketId: "PG-RT-2",
            reason: "B17 circuit open route",
          },
          {
            routeId: "pg-rt-regressed",
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.0",
            region: "cn-north-1",
            resolutionTier: "hd_2048",
            currency: "CNY",
            baselineUnitCostMinor: 100,
            certifiedQualityScore: 0.91,
            supportsMinorSafeMode: true,
            caseTicketId: "PG-RT-3",
            reason: "Regressed latency and cost route",
          },
          {
            routeId: "pg-rt-healthy",
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            region: "cn-north-1",
            resolutionTier: "hd_2048",
            currency: "CNY",
            baselineUnitCostMinor: 105,
            certifiedQualityScore: 0.93,
            supportsMinorSafeMode: true,
            caseTicketId: "PG-RT-4",
            reason: "Healthy compliant CN route",
          },
        ];
        for (const r of routes) {
          const rRes = await callApi("POST", "/v1/cost/b18/routes", {
            token: TOKENS.financeAdmin1,
            idem: `idem-pg-rt-${r.routeId}`,
            body: r,
          });
          assert.equal(rRes.status, 201);
        }

        const sysSeed = {
          actorId: "b18-b17-circuit-seeder",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account", "platform_admin"],
          permissions: ["*"],
          purpose: "age_transformation",
          requestId: "req-b18-b17-circuit",
          stepUp: true,
        };
        await runtime.createRecord(sysSeed, {
          collection: B17_RISK_CIRCUITS_COLLECTION,
          id: "model:pg-model-b17-open",
          processingPurpose: "age_transformation",
          ownerActorId: null,
          participantIds: [],
          data: { scopeKind: "model", scopeId: "pg-model-b17-open", status: "open" },
          idempotencyKey: "idem-pg-b17-open-seed",
        });

        for (let i = 0; i < 8; i += 1) {
          await callApi("POST", "/v1/cost/b18/routes/pg-rt-regressed/telemetry", {
            token: TOKENS.worker1,
            idem: `idem-pg-tel-reg-${i}`,
            body: { latencyMs: 8_800 + i * 40, unitCostMinor: 205, succeeded: true },
          });
          await callApi("POST", "/v1/cost/b18/routes/pg-rt-healthy/telemetry", {
            token: TOKENS.worker1,
            idem: `idem-pg-tel-ok-${i}`,
            body: { latencyMs: 1_500 + i * 25, unitCostMinor: 108, succeeded: true },
          });
        }

        const selRes = await callApi("POST", "/v1/cost/b18/routes/select", {
          body: {
            sourceAssetId: "src-pg-minor-rt",
            participantIds: ["part-pg-minor-rt"],
            templateId: "tpl-classic",
            channel: "consumer_app",
            requiredCurrency: "CNY",
            requestedResolutionTier: "hd_2048",
            allowSafeResolutionDowngrade: true,
            minResolutionTierFloor: "standard_1024",
            requiredQualityFloor: 0.88,
            allowedRegions: ["cn-north-1"],
            sloP95LatencyMs: 4_500,
            sloP99LatencyMs: 7_000,
            maxCostRegressionBps: 1_500,
          },
        });
        assert.equal(selRes.status, 200);
        assert.equal(selRes.json.data.selectedRoute.routeId, "pg-rt-healthy");

        // Direct capability /v1/capabilities/B18 & media.b18-* collection fencing -> 403 AUTH_FORBIDDEN
        const capFence = await callApi("POST", "/v1/capabilities/B18", {
          token: TOKENS.financeAdmin1,
          idem: "idem-pg-cap-b18-fence",
          body: { operation: "estimateCost" },
        });
        assert.equal(capFence.status, 403);

        const cmdFence = await callApi("POST", "/v1/commands", {
          token: TOKENS.financeAdmin1,
          idem: "idem-pg-cmd-b18-fence",
          body: {
            command: "record.create",
            input: {
              collection: "media.b18-reservations",
              id: "forged-res-1",
              processingPurpose: "age_transformation",
              data: { forged: true },
            },
          },
        });
        assert.equal(cmdFence.status, 403);

        const querySecretFence = await callApi("POST", "/v1/queries", {
          token: TOKENS.financeAdmin1,
          body: {
            query: "record.get",
            input: {
              collection: "media.b18-cache-secrets",
              id: `tenant-pepper:${tenantA}`,
            },
          },
        });
        assert.equal(querySecretFence.status, 403);

        // Cross-account consumer read -> 403 AUTH_FORBIDDEN
        const bobReadAliceRes = await callApi("GET", "/v1/cost/b18/reservations/res-pg-paid-1", {
          token: TOKENS.consumerBob,
        });
        assert.equal(bobReadAliceRes.status, 403);

        // Cross-tenant admin read -> 404 RESOURCE_NOT_FOUND under PostgreSQL 17 FORCE ROW LEVEL SECURITY
        const crossTenantRes = await callApi("GET", "/v1/cost/b18/reservations/res-pg-paid-1", {
          token: TOKENS.otherTenantAdmin,
        });
        assert.equal(crossTenantRes.status, 404);

        const crossTenantSettle = await callApi("GET", `/v1/cost/b18/settlements/${aliceSettlementId}`, {
          token: TOKENS.otherTenantAdmin,
        });
        assert.equal(crossTenantSettle.status, 404);

        // PG17 Pool Restart Durability: close server & PG17 pool, reconnect fresh pool, verify settlement & HMAC cache survive!
        await stopServer();
        await runtime.close();
        runtime = await connectRuntime("ltm-b18-pg17-restarted");
        await startServer();

        const afterRestartSettle = await callApi("GET", `/v1/cost/b18/settlements/${aliceSettlementId}`);
        assert.equal(afterRestartSettle.status, 200);
        assert.equal(afterRestartSettle.json.data.settlement.reconciliation.actualTotalCostMinor, 2_075);

        const afterRestartCache = await callApi("POST", "/v1/cost/b18/cache/lookup", {
          body: {
            sourceAssetId: "src-pg-cache-alice",
            participantIds: ["part-pg-cache-alice"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
          },
        });
        assert.equal(afterRestartCache.status, 200);
        assert.equal(afterRestartCache.json.data.cacheHit, true);
        assert.equal(afterRestartCache.json.data.entry.cacheKey, aliceCacheKey);

        // B05 Deletion Cascade: deleting src-pg-cache-alice immediately invalidates cache hits!
        const sysDel = {
          actorId: "b18-b05-deleter",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account", "platform_admin"],
          permissions: ["*"],
          purpose: "product_operation",
          requestId: "req-b18-b05-del",
          stepUp: true,
        };
        await runtime.createRecord(sysDel, {
          collection: "media.deletion-receipts",
          id: "src-pg-cache-alice",
          processingPurpose: "product_operation",
          ownerActorId: ALICE_ID,
          data: { assetId: "src-pg-cache-alice", deletedAt: currentNow.toISOString() },
          idempotencyKey: "idem-b18-b05-del-cache-alice",
        });

        const afterB05Lookup = await callApi("POST", "/v1/cost/b18/cache/lookup", {
          body: {
            sourceAssetId: "src-pg-cache-alice",
            participantIds: ["part-pg-cache-alice"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
          },
        });
        assert.equal(afterB05Lookup.status, 200);
        assert.equal(afterB05Lookup.json.data.cacheHit, false);
        assert.match(afterB05Lookup.json.data.missReason, /^LIVE_SUBJECT_AUTHORIZATION_INVALID:/u);
      },
    );
  },
);
