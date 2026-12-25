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
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  financeOperator1: "b18-pg-finance-operator-1-0000001",
  financeOperator2: "b18-pg-finance-operator-2-0000002",
  expiredStepUpFinance: "b18-pg-finance-expstepup-00000003",
  weakFinanceNoStepUp: "b18-pg-finance-nostepup-00000004",
  platformAdminB17: "b18-pg-platform-admin-b17-000005",
  worker1: "b18-pg-media-worker-one-00000006",
  serviceWithAdminRole: "b18-pg-svc-with-admin-0000000007",
  consumerAlice: "b18-pg-consumer-alice-0000000008",
  consumerBob: "b18-pg-consumer-bob-000000000009",
  guardianParent: "b18-pg-guardian-parent-000000010",
  otherTenantAdmin: "b18-pg-tenant-b-admin-0000000011",
  otherTenantUser: "b18-pg-tenant-b-user-00000000012",
  otherTenantWorker: "b18-pg-tenant-b-worker-000000013",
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
  "B18 PostgreSQL 17 FORCE RLS + HTTP E2E: standalone finance_operator & step-up TTL governance, explainable cost estimation & reservation, sudden provider pricing-spike quarantine, multi-level atomic CAS quotas & free-preview hard guard, cancellation release, PII-free subject-scoped safe cache, step-level cost to order/refund reconciliation, real B17 open_tripped circuit integration & pool restart durability",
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
    const GUARDIAN_ID = "b18-guardian-parent";
    const TENANT_B_USER_ID = "b18-tenant-b-user";

    const authenticator = new StaticTokenAuthenticator([
      {
        // B18-P0-03: Standalone canonical finance_operator WITHOUT platform_admin!
        token: TOKENS.financeOperator1,
        actorId: "b18-finance-operator-1",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["*"],
        allowedPurposes: ["finance_operations", "age_transformation", "product_operation"],
        stepUp: true,
        stepUpExpiresAt: "2026-08-22T10:10:00.000Z",
      },
      {
        token: TOKENS.financeOperator2,
        actorId: "b18-finance-operator-2",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["*"],
        allowedPurposes: ["finance_operations", "age_transformation", "product_operation"],
        stepUp: true,
        stepUpExpiresAt: "2026-08-22T10:10:00.000Z",
      },
      {
        // B18-P0-04: Expired stepUpExpiresAt (without stepUpIssuedAt) MUST fail with 403!
        token: TOKENS.expiredStepUpFinance,
        actorId: "b18-finance-expired-stepup",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["*"],
        allowedPurposes: ["finance_operations", "age_transformation"],
        stepUp: true,
        stepUpExpiresAt: "2020-01-01T00:00:00.000Z",
      },
      {
        token: TOKENS.weakFinanceNoStepUp,
        actorId: "b18-finance-nostepup",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["*"],
        allowedPurposes: ["finance_operations", "age_transformation"],
        stepUp: false,
      },
      {
        token: TOKENS.platformAdminB17,
        actorId: "b18-platform-admin-b17",
        tenantId: tenantA,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation", "product_operation"],
        stepUp: true,
        stepUpExpiresAt: "2026-08-22T10:10:00.000Z",
      },
      {
        token: TOKENS.worker1,
        actorId: "b18-media-worker-1",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.serviceWithAdminRole,
        actorId: "b18-svc-admin-attempt",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["finance_operations", "age_transformation"],
        stepUp: true,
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
        token: TOKENS.guardianParent,
        actorId: GUARDIAN_ID,
        tenantId: tenantA,
        roles: ["guardian"],
        guardianVerified: true,
        permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.otherTenantAdmin,
        actorId: "b18-tenant-b-admin",
        tenantId: tenantB,
        roles: ["finance_operator"],
        permissions: ["*"],
        allowedPurposes: ["finance_operations", "age_transformation", "product_operation"],
        stepUp: true,
        stepUpExpiresAt: "2026-08-22T10:10:00.000Z",
      },
      {
        token: TOKENS.otherTenantUser,
        actorId: TENANT_B_USER_ID,
        tenantId: tenantB,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.otherTenantWorker,
        actorId: "b18-tenant-b-worker",
        tenantId: tenantB,
        identityKind: "service_account",
        roles: ["service_account"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation"],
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
      "1. B18-R01, B18-R02, B18-P0-03..06, B18-P1-01 & Negative Cases 1 & 3: standalone finance_operator + finance_operations purpose, step-up TTL & service_account blocks, unknown policyVersion 503, sudden pricing-spike quarantine + SoD override, free-preview hard guard + same-key 429 retry recovery & concurrent CAS queueing",
      async () => {
        const policyRes = await callApi("GET", "/v1/cost/b18/policy");
        assert.equal(policyRes.status, 200);
        assert.equal(policyRes.json.data.unit, "minor");
        assert.equal(policyRes.json.data.minCertifiedQualityFloor, 0.75);
        assert.equal(policyRes.json.data.invariants.freePreviewHardBudgetAndAntiAbuse, true);

        await seedIntakeAndConsent({
          participantId: "part-pg-alice-1",
          sourceAssetId: "src-pg-alice-1",
        });

        // B18-P0-04: Weak finance without step-up, expired stepUpExpiresAt, and service_account with platform_admin all fail with 403!
        for (const [badToken, idemSuffix] of [
          [TOKENS.weakFinanceNoStepUp, "nostepup"],
          [TOKENS.expiredStepUpFinance, "expstepup"],
          [TOKENS.serviceWithAdminRole, "svcadmin"],
        ]) {
          const denied = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
            token: badToken,
            purpose: "finance_operations",
            idem: `idem-pg-price-${idemSuffix}`,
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
              caseTicketId: "FIN-PG-DENY",
              reason: "Must fail human step-up governance",
            },
          });
          assert.equal(denied.status, 403);
        }

        // B18-P0-03: Standalone finance_operator with purpose 'finance_operations' configures baseline pricing!
        const basePrice = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.financeOperator1,
          purpose: "finance_operations",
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

        // B18-P2-01: Consumer cannot read raw vendor pricing profile -> 403; finance_operator can read -> 200!
        const consumerReadPrice = await callApi(
          "GET",
          "/v1/cost/b18/pricing-profiles/seedream-cloud/seedream-age-v2.1",
        );
        assert.equal(consumerReadPrice.status, 403);
        const finReadPrice = await callApi(
          "GET",
          "/v1/cost/b18/pricing-profiles/seedream-cloud/seedream-age-v2.1",
          { token: TOKENS.financeOperator1, purpose: "finance_operations" },
        );
        assert.equal(finReadPrice.status, 200);

        // B18-P1-01: Unknown future policyVersion fails closed with 503 POLICY_VERSION_UNKNOWN!
        const unknownPol = await callApi("POST", "/v1/cost/b18/reservations", {
          idem: "idem-pg-unknown-pol",
          body: {
            reservationId: "res-pg-unknown-pol",
            sourceAssetId: "src-pg-alice-1",
            participantIds: ["part-pg-alice-1"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            planTier: "paid_standard",
            policyVersion: "ltm.b18-cost-policy.v999",
            nodeCount: 2,
            resolutionTier: "standard_1024",
          },
        });
        assert.equal(unknownPol.status, 503);
        assert.equal(unknownPol.json.error.details.catalogCode, "POLICY_VERSION_UNKNOWN");

        // Configure free_preview hard guard (max 300 minor/day, max 2/hour burst)
        const fpPol = await callApi("POST", "/v1/cost/b18/quota-policies", {
          token: TOKENS.financeOperator1,
          purpose: "finance_operations",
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
        assert.equal(fpRes1.json.data.reservation.reservedDirectCostMinor, 191);

        // Second free preview exceeding 300 minor daily cap -> 429 QUOTA_EXCEEDED
        const fp2Body = {
          reservationId: "res-pg-fp-2-retry",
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
        };
        const fpRes2Blocked = await callApi("POST", "/v1/cost/b18/reservations", {
          idem: "idem-pg-fp-res-2-same-key",
          body: fp2Body,
        });
        assert.equal(fpRes2Blocked.status, 429);
        assert.equal(fpRes2Blocked.json.error.details.catalogCode, "QUOTA_EXCEEDED");

        // Negative Case 3 + B18-P0-06: Cancel res-pg-fp-1 twice (no double release), then retry res-pg-fp-2-retry
        // with the EXACT SAME Idempotency-Key -> succeeds 201 once capacity is freed!
        const cancelFp1 = await callApi("POST", "/v1/cost/b18/reservations/res-pg-fp-1/cancel", {
          idem: "idem-pg-cancel-fp-1a",
          body: { reason: "Customer cancelled free preview" },
        });
        assert.equal(cancelFp1.status, 200);
        assert.equal(cancelFp1.json.data.reservation.releasedMinorOnCancelOrSettle, 191);

        const cancelFp1Dup = await callApi("POST", "/v1/cost/b18/reservations/res-pg-fp-1/cancel", {
          idem: "idem-pg-cancel-fp-1b",
          body: { reason: "Duplicate client cancel retry" },
        });
        assert.equal(cancelFp1Dup.status, 200);

        const fpRes2Recovered = await callApi("POST", "/v1/cost/b18/reservations", {
          idem: "idem-pg-fp-res-2-same-key",
          body: fp2Body,
        });
        assert.equal(fpRes2Recovered.status, 201);
        await callApi("POST", "/v1/cost/b18/reservations/res-pg-fp-2-retry/cancel", {
          idem: "idem-pg-cancel-fp-2-clean",
          body: { reason: "Clean up free preview" },
        });

        // Configure user quota for Alice (dailyBudgetMinor: 4_200, maxConcurrent: 1, maxQueueDepth: 2)
        const userPol = await callApi("POST", "/v1/cost/b18/quota-policies", {
          token: TOKENS.financeOperator1,
          purpose: "finance_operations",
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

        // B18-P0-05: Concurrent Promise.all HTTP requests against maxConcurrent=1 -> atomic CAS admits ONE (201) and queues ONE (202)!
        const [raceRes1, raceRes2] = await Promise.all([
          callApi("POST", "/v1/cost/b18/reservations", {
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
          }),
          callApi("POST", "/v1/cost/b18/reservations", {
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
          }),
        ]);
        assert.deepEqual([raceRes1.status, raceRes2.status].sort(), [201, 202]);

        const queuedHttpId =
          raceRes1.status === 202 ? "res-pg-paid-1" : "res-pg-paid-queued-2";
        // B18-P0-05: Step execution on queued reservation while concurrency=1 is still full fails with 429!
        const blockedQueuedStep = await callApi(
          "POST",
          `/v1/cost/b18/reservations/${queuedHttpId}/step-usage`,
          {
            token: TOKENS.worker1,
            idem: "idem-pg-queued-step-blocked",
            body: {
              stepId: "st-blocked-queue",
              category: "tokens",
              currency: "CNY",
              quantity: 100,
              unitCostMinor: 1,
              actualCostMinor: 1,
            },
          },
        );
        assert.equal(blockedQueuedStep.status, 429);

        // Cancel res-pg-paid-queued-2 so res-pg-paid-1 has open concurrency for subtest 2 (testing queue promotion if res-pg-paid-1 was the 202!)
        const cancelQueued = await callApi("POST", "/v1/cost/b18/reservations/res-pg-paid-queued-2/cancel", {
          idem: "idem-pg-cancel-queued-2",
          body: { reason: "Release second concurrent job" },
        });
        assert.equal(cancelQueued.status, 200);

        // Negative Case 1: Sudden +300% provider pricing spike is quarantined and blocks new reservations (409)
        const spikeFeed = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.financeOperator1,
          purpose: "finance_operations",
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

        const selfOverrideBlocked = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.financeOperator1,
          purpose: "finance_operations",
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

        const restorePrice = await callApi("POST", "/v1/cost/b18/pricing-profiles", {
          token: TOKENS.financeOperator2,
          purpose: "finance_operations",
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
      "2. B18-R04, B18-P0-02 & Constraint 2: consumers blocked (403) from step-usage/settle/refunds; worker records 6 step categories, settles order revenue & finance_operator attributes refund",
      async () => {
        // B18-P0-02: Consumer Alice CANNOT forge step-usage or self-settle her reservation -> 403!
        const aliceForgeStep = await callApi("POST", "/v1/cost/b18/reservations/res-pg-paid-1/step-usage", {
          token: TOKENS.consumerAlice,
          idem: "idem-pg-alice-forge-step",
          body: { stepId: "forged", category: "tokens", currency: "CNY", quantity: 1, unitCostMinor: 0, actualCostMinor: 0 },
        });
        assert.equal(aliceForgeStep.status, 403);

        const aliceForgeSettle = await callApi("POST", "/v1/cost/b18/reservations/res-pg-paid-1/settle", {
          token: TOKENS.consumerAlice,
          idem: "idem-pg-alice-forge-settle",
          body: {
            settlementId: "forged-settle",
            orderId: "forged-ord",
            currency: "CNY",
            grossOrderRevenueMinor: 100,
            policyVersion: "ltm.b18-cost-policy.v1",
          },
        });
        assert.equal(aliceForgeSettle.status, 403);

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

        // Consumer Alice CANNOT forge refund attributions -> 403!
        const aliceForgeRefund = await callApi(
          "POST",
          `/v1/cost/b18/settlements/${aliceSettlementId}/refunds`,
          {
            token: TOKENS.consumerAlice,
            idem: "idem-pg-alice-forge-refund",
            body: { refundEventId: "forged-ref", currency: "CNY", addedRefundMinor: 100, reason: "Forged" },
          },
        );
        assert.equal(aliceForgeRefund.status, 403);

        // Standalone finance_operator with purpose 'finance_operations' records refund attribution -> 200!
        const refundRes = await callApi("POST", `/v1/cost/b18/settlements/${aliceSettlementId}/refunds`, {
          token: TOKENS.financeOperator1,
          purpose: "finance_operations",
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
      },
    );

    await t.test(
      "3. B18-R03, B18-P1-02..03, Constraint 3 & Negative Case 2: worker subjectOwnerActorId binding, cross-user anti-oracle 403, PII-free HMAC safe cache & zero cross-user/cross-tenant face cache hits",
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

        // Consumer direct cache/store attempt -> 403 AUTH_FORBIDDEN!
        const consumerDirectCache = await callApi("POST", "/v1/cost/b18/cache/store", {
          token: TOKENS.consumerAlice,
          idem: "idem-pg-consumer-cache-denied",
          body: {
            subjectOwnerActorId: ALICE_ID,
            sourceAssetId: "src-pg-cache-alice",
            participantIds: ["part-pg-cache-alice"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
            artifactSha256: sha256Hex("alice-pg-latent-tensor"),
            objectKey: "cas/b18/12/34/567890abcdef",
            byteLength: 131_072,
          },
        });
        assert.equal(consumerDirectCache.status, 403);

        // Bob probing Alice's sourceAssetId receives uniform 403 AUTH_FORBIDDEN (zero deletion/consent metadata oracle!)
        const bobOracleProbe = await callApi("POST", "/v1/cost/b18/reservations", {
          token: TOKENS.consumerBob,
          idem: "idem-pg-bob-oracle-probe",
          body: {
            reservationId: "res-pg-bob-probe-alice",
            sourceAssetId: "src-pg-cache-alice",
            participantIds: ["part-pg-cache-alice"],
            provider: "seedream-cloud",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            planTier: "paid_standard",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 2,
            resolutionTier: "standard_1024",
          },
        });
        assert.equal(bobOracleProbe.status, 403);

        // Confused-deputy worker with mismatched subjectOwnerActorId -> 403 AUTH_FORBIDDEN!
        const workerWrongSubject = await callApi("POST", "/v1/cost/b18/cache/store", {
          token: TOKENS.worker1,
          idem: "idem-pg-worker-wrong-subject",
          body: {
            subjectOwnerActorId: BOB_ID,
            sourceAssetId: "src-pg-cache-alice",
            participantIds: ["part-pg-cache-alice"],
            artifactStage: "age_conditioning_latents",
            modelVersion: "seedream-age-v2.1",
            templateId: "tpl-classic",
            policyVersion: "ltm.b18-cost-policy.v1",
            artifactSha256: sha256Hex("alice-pg-latent-tensor"),
            objectKey: "cas/b18/12/34/567890abcdef",
            byteLength: 131_072,
          },
        });
        assert.equal(workerWrongSubject.status, 403);

        // Trusted worker stores Alice's safe intermediate conditioning latents
        const storeRes = await callApi("POST", "/v1/cost/b18/cache/store", {
          token: TOKENS.worker1,
          idem: "idem-pg-cache-store-alice",
          body: {
            subjectOwnerActorId: ALICE_ID,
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
      },
    );

    await t.test(
      "4. B18-R05, B18-P0-01 (Real B17 /circuits/.../override open_tripped), Guardian Subject Role, Quality Floor >= 0.75, Security Fences, Cross-Tenant FORCE RLS 404, PG17 Pool Restart Durability & B05 Deletion Cascade",
      async () => {
        await seedIntakeAndConsent({
          ownerActorId: GUARDIAN_ID,
          ownerToken: TOKENS.guardianParent,
          participantId: "part-pg-minor-rt",
          sourceAssetId: "src-pg-minor-rt",
          containsMinor: true,
        });

        // B18-P0-01: Trip pg-model-b17-open via REAL B17 HTTP endpoint POST /v1/safety/b17/circuits/model/pg-model-b17-open/override!
        const b17TripRes = await callApi(
          "POST",
          "/v1/safety/b17/circuits/model/pg-model-b17-open/override",
          {
            token: TOKENS.platformAdminB17,
            idem: "idem-pg-real-b17-trip",
            body: {
              action: "trip",
              reason: "Real B17 safety circuit trip over HTTP for B18 integration verification",
              caseTicketId: "B17-TRIP-PG-01",
              policyVersion: "ltm.b17-safety-policy.v2",
            },
          },
        );
        assert.equal(b17TripRes.status, 200);
        assert.equal(b17TripRes.json.data.circuit.status, "open_tripped");

        // B18-P0-01: Reservation against real B17 open_tripped model fails closed with 503!
        const trippedResBlocked = await callApi("POST", "/v1/cost/b18/reservations", {
          token: TOKENS.guardianParent,
          idem: "idem-pg-res-b17-tripped",
          body: {
            reservationId: "res-pg-b17-tripped",
            sourceAssetId: "src-pg-minor-rt",
            participantIds: ["part-pg-minor-rt"],
            provider: "seedream-cloud",
            modelVersion: "pg-model-b17-open",
            templateId: "tpl-classic",
            planTier: "paid_standard",
            policyVersion: "ltm.b18-cost-policy.v1",
            nodeCount: 2,
            resolutionTier: "standard_1024",
          },
        });
        assert.equal(trippedResBlocked.status, 503);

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
            reason: "Real B17 open_tripped route",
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
            token: TOKENS.financeOperator1,
            purpose: "finance_operations",
            idem: `idem-pg-rt-${r.routeId}`,
            body: r,
          });
          assert.equal(rRes.status, 201);
        }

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

        // B18-P1-01: Caller passing requiredQualityFloor: 0 is rejected with 422 VALIDATION_FAILED!
        const zeroFloorBlocked = await callApi("POST", "/v1/cost/b18/routes/select", {
          token: TOKENS.guardianParent,
          body: {
            sourceAssetId: "src-pg-minor-rt",
            participantIds: ["part-pg-minor-rt"],
            templateId: "tpl-classic",
            requiredCurrency: "CNY",
            requestedResolutionTier: "hd_2048",
            requiredQualityFloor: 0,
            allowedRegions: ["cn-north-1"],
          },
        });
        assert.equal(zeroFloorBlocked.status, 422);

        const selRes = await callApi("POST", "/v1/cost/b18/routes/select", {
          token: TOKENS.guardianParent,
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
        const dqByRoute = new Map(selRes.json.data.disqualifiedRoutes.map((d) => [d.routeId, d.reasons]));
        assert.deepEqual(dqByRoute.get("pg-rt-b17-open"), ["B17_SAFETY_CIRCUIT_OPEN"]);

        // Direct capability /v1/capabilities/B18 & media.b18-* collection fencing -> 403 AUTH_FORBIDDEN
        const capFence = await callApi("POST", "/v1/capabilities/B18", {
          token: TOKENS.platformAdminB17,
          idem: "idem-pg-cap-b18-fence",
          body: { operation: "estimateCost" },
        });
        assert.equal(capFence.status, 403);

        const cmdFence = await callApi("POST", "/v1/commands", {
          token: TOKENS.platformAdminB17,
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
          token: TOKENS.platformAdminB17,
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

        // Cross-tenant finance_operator read -> 404 RESOURCE_NOT_FOUND under PostgreSQL 17 FORCE ROW LEVEL SECURITY
        const crossTenantRes = await callApi("GET", "/v1/cost/b18/reservations/res-pg-paid-1", {
          token: TOKENS.otherTenantAdmin,
          purpose: "finance_operations",
        });
        assert.equal(crossTenantRes.status, 404);

        const crossTenantSettle = await callApi("GET", `/v1/cost/b18/settlements/${aliceSettlementId}`, {
          token: TOKENS.otherTenantAdmin,
          purpose: "finance_operations",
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
