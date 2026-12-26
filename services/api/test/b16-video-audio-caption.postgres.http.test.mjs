import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  PostgresLifeTimeMachineRuntime,
  QUALITY_CONTROLS,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import { B16_VISIBLE_AI_DISCLOSURE } from "../dist/b16-video-render-graph.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  adminBob: "b16-pg-admin-bob-token-000000001",
  weakMod: "b16-pg-weak-mod-no-stepup-000002",
  worker1: "b16-pg-media-worker-one-00000003",
  worker2: "b16-pg-media-worker-two-00000004",
  unprivWorker: "b16-pg-unpriv-worker-00000000005",
  consumer1: "b16-pg-consumer-alice-0000000006",
  consumer2: "b16-pg-consumer-mallory-00000007",
  guardian1: "b16-pg-guardian-parent-000000008",
  standaloneGuardian: "b16-pg-standalone-guardian-00010",
  studioOp: "b16-pg-studio-operator-000000011",
  otherTenantAdmin: "b16-pg-tenant-b-admin-0000000009",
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
    byteLength: 28_672,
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
    scanAssessedAt: "2026-08-20T11:50:00.000Z",
    participantMappingEvidenceId: `participant-map-${assetId}`,
    participantMappingProvider: "trusted-participant-mapper",
    participantMappingAssessedAt: "2026-08-20T11:50:01.000Z",
    participantMapComplete: true,
    qualityDimensions: { width: 1536, height: 1536 },
  };
}

test(
  "B16 PostgreSQL 17 FORCE RLS + HTTP E2E: configurable render graph, frame flicker safe_fade degradation, multi-language captions, separate voice_cloning consent, minor & sensitive-statement guards, license expiry/territory enforcement, retryable 4-stage pipeline, 4 derivative profiles with QR verification & pool restart durability",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B16 PostgreSQL 17 HTTP verification");

    let currentNow = new Date("2026-08-20T12:00:00.000Z");
    const clock = () => currentNow;

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b16-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b16-pg17-primary");
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b16-a-${randomUUID()}`;
    const tenantB = `tenant-b16-b-${randomUUID()}`;
    const CONSUMER_1 = "b16-consumer-alice";
    const CONSUMER_2 = "b16-consumer-mallory";
    const GUARDIAN_1 = "b16-guardian-parent";
    const CHILD_1 = "b16-child-leo";

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.adminBob,
        actorId: "b16-admin-bob",
        tenantId: tenantA,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation", "commerce", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.weakMod,
        actorId: "b16-mod-nostepup",
        tenantId: tenantA,
        roles: ["moderator"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation"],
        stepUp: false,
      },
      {
        token: TOKENS.worker1,
        actorId: "b16-media-worker-1",
        tenantId: tenantA,
        roles: ["service_account"],
        permissions: ["record:create", "record:read", "record:update", "record:list", "consent:read", "audit:append"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.worker2,
        actorId: "b16-media-worker-2",
        tenantId: tenantA,
        roles: ["service_account"],
        permissions: ["record:create", "record:read", "record:update", "record:list", "consent:read", "audit:append"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.unprivWorker,
        actorId: "b16-unpriv-worker",
        tenantId: tenantA,
        roles: ["service_account"],
        permissions: ["record:read"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.consumer1,
        actorId: CONSUMER_1,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation", "voice_cloning", "commerce"],
      },
      {
        token: TOKENS.consumer2,
        actorId: CONSUMER_2,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.guardian1,
        actorId: GUARDIAN_1,
        tenantId: tenantA,
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.standaloneGuardian,
        actorId: GUARDIAN_1,
        tenantId: tenantA,
        roles: ["guardian"],
        guardianVerified: true,
        permissions: ["record:create", "record:read"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.studioOp,
        actorId: "b16-studio-operator-1",
        tenantId: tenantA,
        roles: ["studio_operator"],
        guardianVerified: true,
        permissions: ["record:create", "record:read"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.otherTenantAdmin,
        actorId: "b16-tenant-b-admin",
        tenantId: tenantB,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation"],
        stepUp: true,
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

    async function callApi(method, path, { token = TOKENS.consumer1, purpose = "age_transformation", idem, body } = {}) {
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(purpose ? { "x-purpose": purpose } : {}),
          ...(idem ? { "idempotency-key": idem } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const json = await res.json();
      return { status: res.status, headers: res.headers, json };
    }

    async function registerParticipantAndGrantConsent({
      participantId,
      ownerActorId,
      minorStatus = "adult",
      guardianActorId,
      assetId,
    }) {
      const sys = {
        actorId: "b16-pg17-identity-seeder",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        permissions: ["*"],
        purpose: "age_transformation",
        requestId: `req-reg-${participantId}-${assetId}`,
        operationId: `op-reg-${participantId}-${assetId}`,
      };
      const evExpiresAt = "2026-08-21T00:00:00.000Z";
      const mutation = {
        operation: "participant.register",
        tenantId: tenantA,
        participantId,
        ownerActorId,
        minorStatus,
        expiresAt: evExpiresAt,
        expectedVersion: null,
      };
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: `ev-${participantId}-${randomUUID().slice(0, 8)}`,
          tenantId: tenantA,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: "a".repeat(64),
          issuedAt: "2026-08-20T11:50:00.000Z",
          expiresAt: evExpiresAt,
          nonce: `nonce-${randomUUID()}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privatePem,
      );
      await runtime.registerExternalEvidence(sys, { evidence: ev, idempotencyKey: `idem-ev-${ev.evidenceId}` });
      try {
        await runtime.registerParticipant(sys, {
          participantId,
          ownerActorId,
          minorStatus,
          expiresAt: evExpiresAt,
          expectedVersion: null,
          evidenceId: ev.evidenceId,
          idempotencyKey: `idem-part-${participantId}`,
        });
      } catch (err) {
        if (err?.code !== "VERSION_CONFLICT") throw err;
      }

      const scope = { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] };
      if (minorStatus === "minor") {
        const authId = `gauth-${participantId}-${assetId}`;
        const authMut = {
          operation: "participant-authority.grant",
          tenantId: tenantA,
          authorizationId: authId,
          authorizedActorId: guardianActorId,
          participantId,
          capacity: "guardian",
          scope,
          expiresAt: evExpiresAt,
        };
        const authEv = signExternalEvidence(
          {
            version: "ltm.external-evidence.v1",
            evidenceId: `ev-g-${randomUUID().slice(0, 8)}`,
            tenantId: tenantA,
            issuer: trustedEvidenceKey.issuer,
            provider: trustedEvidenceKey.provider,
            environment: "sandbox",
            scope: participantEvidenceScope(authMut),
            artifactSha256: "b".repeat(64),
            issuedAt: "2026-08-20T11:50:00.000Z",
            expiresAt: evExpiresAt,
            nonce: `nonce-${randomUUID()}`,
            replayPolicy: "single_use",
            algorithm: "Ed25519",
            keyId: trustedEvidenceKey.keyId,
          },
          privatePem,
        );
        await runtime.registerExternalEvidence(sys, { evidence: authEv, idempotencyKey: `idem-gev-${authEv.evidenceId}` });
        await runtime.grantParticipantAuthority(
          { ...sys, operationId: `op-gauth-${authId}` },
          {
            authorizationId: authId,
            authorizedActorId: guardianActorId,
            participantId,
            capacity: "guardian",
            scope,
            expiresAt: evExpiresAt,
            evidenceId: authEv.evidenceId,
            idempotencyKey: `idem-gauth-${authId}`,
          },
        );
        const granted = await runtime.grantConsent(
          {
            actorId: guardianActorId,
            tenantId: tenantA,
            roles: ["consumer", "guardian"],
            guardianVerified: true,
            purpose: "age_transformation",
            requestId: `req-gconsent-${assetId}`,
          },
          {
            id: `consent-age-${assetId}`,
            participantId,
            grantorCapacity: "guardian",
            purpose: "age_transformation",
            scope,
            policyVersion: "privacy-2026.1",
            evidenceHash: sha256Hex(`consent-ev:${assetId}`),
            idempotencyKey: `idem-age-consent:${assetId}`,
          },
        );
        return granted.value;
      }

      const granted = await runtime.grantConsent(
        {
          actorId: ownerActorId,
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: `req-consent-${assetId}`,
        },
        {
          id: `consent-age-${assetId}`,
          participantId,
          grantorCapacity: "self",
          purpose: "age_transformation",
          scope,
          policyVersion: "privacy-2026.1",
          evidenceHash: sha256Hex(`consent-ev:${assetId}`),
          idempotencyKey: `idem-age-consent:${assetId}`,
        },
      );
      return granted.value;
    }

    async function seedB07AndPublishedB14OverHttp({
      assetId,
      projectId,
      participantId,
      ownerActorId,
      ownerToken,
      minor = false,
      ages = [8, 30, 65],
      currentAge = 30,
    }) {
      const consent = await registerParticipantAndGrantConsent({
        participantId,
        ownerActorId,
        minorStatus: minor ? "minor" : "adult",
        guardianActorId: GUARDIAN_1,
        assetId,
      });

      await registry.execute(runtime, "B07", {
        actor: {
          actorId: ownerActorId,
          tenantId: tenantA,
          roles: minor ? ["consumer", "guardian"] : ["consumer"],
          ...(minor ? { guardianVerified: true } : {}),
          purpose: "age_transformation",
          requestId: `b16-b07-${assetId}`,
          operationId: `b16-b07-op-${assetId}`,
        },
        idempotencyKey: `idem-b07-${assetId}`,
        input: buildAcceptedB07MediaInput(assetId, [participantId]),
      });

      const createRes = await callApi("POST", "/v1/timelines/projects", {
        token: ownerToken,
        idem: `idem-b14-proj-${projectId}`,
        body: {
          projectId,
          sourceAssetId: assetId,
          participantIds: [participantId],
          currentAge,
          targetAges: ages,
          seed: sha256Hex(`seed:${projectId}`),
          promptPolicyVersion: "prompt-2026.1",
          templateId: "classic-portrait-v1",
          creativeExtrapolationAcknowledged: true,
        },
      });
      assert.equal(createRes.status, 201);
      const plannedNodes = createRes.json.data.generationPlan.nodes;

      for (const age of ages) {
        const nodePlan = plannedNodes.find((n) => n.targetAge === age);
        const outRes = await callApi("POST", `/v1/timelines/projects/${projectId}/outputs`, {
          token: TOKENS.worker1,
          idem: `idem-b14-out-${projectId}-${age}`,
          body: {
            targetAge: age,
            attempt: 1,
            outputAssetId: `out-${projectId}-age-${age}`,
            outputSha256: sha256Hex(`out:${projectId}:${age}`),
            modelVersion: "seedream-v2",
            seed: nodePlan.seed,
            replayParametersSha256: nodePlan.replayParametersSha256,
            promptPolicyVersion: "prompt-2026.1",
            costMinor: 110,
            qualityResultId: `qr-${projectId}-${age}`,
            traceId: `trace-${projectId}-${age}`,
            qualityScores: {
              identitySimilarity: 0.93,
              ageAccuracy: 0.91,
              artifactCleanliness: 0.94,
              framingConsistency: 0.92,
            },
            demographicDrift: {
              genderPresentationConsistent: true,
              ethnicitySkinToneConsistent: true,
              driftClassification: "none",
            },
            publicFigureCheck: {
              similarityScore: 0.1,
              matchedCelebrityOrPublicFigure: false,
              classifierVersion: "pubfig-v2",
            },
          },
        });
        assert.equal(outRes.status, 200);
      }

      return { consent };
    }

    const adultAsset = "b16-adult-asset-01";
    const adultProject = "b16-adult-proj-01";
    const adultSeed = await seedB07AndPublishedB14OverHttp({
      assetId: adultAsset,
      projectId: adultProject,
      participantId: CONSUMER_1,
      ownerActorId: CONSUMER_1,
      ownerToken: TOKENS.consumer1,
    });

    await t.test("1. Purpose, RBAC, step-up, transcode-profiles contract & /v1/commands + /v1/queries fencing across all 5 media.b16-* collections", async () => {
      const badPurpose = await callApi("GET", "/v1/media/b16/transcode-profiles", {
        token: TOKENS.consumer1,
        purpose: "commerce",
      });
      assert.equal(badPurpose.status, 403);

      const profilesRes = await callApi("GET", "/v1/media/b16/transcode-profiles", {
        token: TOKENS.consumer1,
      });
      assert.equal(profilesRes.status, 200);
      assert.deepEqual(profilesRes.json.data.profileIds, [
        "mobile_share",
        "hd_download",
        "studio_screen",
        "print_qr_card",
      ]);
      assert.equal(profilesRes.json.data.visibleAiDisclosure, B16_VISIBLE_AI_DISCLOSURE);

      const consumerLic = await callApi("POST", "/v1/media/b16/licenses", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-consumer-lic",
        body: {},
      });
      assert.equal(consumerLic.status, 403);

      const noStepUpModLic = await callApi("POST", "/v1/media/b16/licenses", {
        token: TOKENS.weakMod,
        idem: "idem-b16-pg-weakmod-lic",
        body: {},
      });
      assert.equal(noStepUpModLic.status, 403);

      for (const col of [
        "media.b16-licensed-assets",
        "media.b16-render-jobs",
        "media.b16-derivatives",
        "media.b16-print-qr-tokens",
        "media.b16-actions",
      ]) {
        const mutRes = await callApi("POST", "/v1/commands", {
          token: TOKENS.adminBob,
          idem: `idem-fence-mut-${col}`,
          body: {
            command: "record.create",
            input: {
              collection: col,
              id: "bypass-attempt-1",
              processingPurpose: "age_transformation",
              ownerActorId: null,
              participantIds: [],
              data: { forged: true },
            },
          },
        });
        assert.equal(mutRes.status, 403, `Expected /v1/commands 403 fence for ${col}`);

        const readRes = await callApi("POST", "/v1/queries", {
          token: TOKENS.adminBob,
          body: {
            query: "record.list",
            input: { collection: col },
          },
        });
        assert.equal(readRes.status, 403, `Expected /v1/queries 403 fence for ${col}`);
      }

      // B16-P0-01: Direct POST /v1/capabilities/B16 and POST /v1/capabilities (batchId: "B16") and queries on media.video-render-commands are fenced 403!
      const capB16Direct = await callApi("POST", "/v1/capabilities/B16", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-cap-direct-fence",
        body: {
          renderId: "forged-cap-b16-1",
          participantIds: [CONSUMER_1],
          frameAssetIds: ["forged-a", "forged-b"],
          transition: "interpolated",
          continuityState: "passed",
          aiLabel: true,
          voiceCloning: false,
          licenseIds: ["forged-lic-1"],
        },
      });
      assert.equal(capB16Direct.status, 403);

      const capB16Envelope = await callApi("POST", "/v1/capabilities", {
        token: TOKENS.adminBob,
        idem: "idem-b16-pg-cap-env-fence",
        body: {
          batchId: "B16",
          input: {
            renderId: "forged-cap-b16-2",
            participantIds: [CONSUMER_1],
            frameAssetIds: ["forged-a", "forged-b"],
            transition: "interpolated",
            continuityState: "passed",
            aiLabel: true,
            voiceCloning: false,
            licenseIds: ["forged-lic-1"],
          },
        },
      });
      assert.equal(capB16Envelope.status, 403);

      const readLegacyVideoCmds = await callApi("POST", "/v1/queries", {
        token: TOKENS.adminBob,
        body: { query: "record.list", input: { collection: "media.video-render-commands" } },
      });
      assert.equal(readLegacyVideoCmds.status, 403);

      // Register valid all-ages CN/HK music license, US-only license, expired license, and adult-only license
      for (const licBody of [
        {
          licenseId: "lic-cn-warm-piano",
          assetType: "music",
          assetRefId: "bgm-warm-piano-01",
          assetSha256: sha256Hex("bgm-warm-piano-01"),
          copyrightHolder: "LTM Music Library",
          licenseKind: "royalty_free_platform",
          allowedTerritories: ["CN", "HK"],
          validFrom: "2026-01-01T00:00:00Z",
          expiresAt: "2026-08-20T18:00:00Z",
          ageRating: "all_ages",
        },
        {
          licenseId: "lic-expired-jazz",
          assetType: "music",
          assetRefId: "bgm-expired-jazz-01",
          assetSha256: sha256Hex("bgm-expired-jazz-01"),
          copyrightHolder: "Vintage Jazz Corp",
          licenseKind: "partner_commercial",
          allowedTerritories: ["CN"],
          validFrom: "2025-01-01T00:00:00Z",
          expiresAt: "2026-08-20T11:00:00Z",
          ageRating: "all_ages",
        },
        {
          licenseId: "lic-us-only-track",
          assetType: "music",
          assetRefId: "bgm-us-only-01",
          assetSha256: sha256Hex("bgm-us-only-01"),
          copyrightHolder: "US Sync Label",
          licenseKind: "partner_commercial",
          allowedTerritories: ["US"],
          validFrom: "2026-01-01T00:00:00Z",
          expiresAt: "2026-12-31T00:00:00Z",
          ageRating: "all_ages",
        },
        {
          licenseId: "lic-adult-lounge",
          assetType: "music",
          assetRefId: "bgm-adult-lounge-01",
          assetSha256: sha256Hex("bgm-adult-lounge-01"),
          copyrightHolder: "Nightclub Sync",
          licenseKind: "partner_commercial",
          allowedTerritories: ["CN"],
          validFrom: "2026-01-01T00:00:00Z",
          expiresAt: "2026-12-31T00:00:00Z",
          ageRating: "adult_only",
        },
      ]) {
        const regRes = await callApi("POST", "/v1/media/b16/licenses", {
          token: TOKENS.adminBob,
          idem: `idem-reg-${licBody.licenseId}`,
          body: licBody,
        });
        assert.equal(regRes.status, 201);
      }

      const getLic = await callApi("GET", "/v1/media/b16/licenses/lic-cn-warm-piano", {
        token: TOKENS.consumer1,
      });
      assert.equal(getLic.status, 200);
      assert.equal(getLic.json.data.license.licenseId, "lic-cn-warm-piano");
    });

    await t.test("2. Negative Case 2, Constraint 1, Constraint 2 & Constraint 3: expired/territory-restricted music, sensitive unuttered statement, AI label suppression & minor safeguards all fail closed", async () => {
      // Constraint 3: Attempting to disable visible AI label fails closed
      const noLabel = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-no-label",
        body: {
          renderId: "render-no-label",
          projectId: adultProject,
          renderGraph: { aiLabel: { visibleLabelEnabled: false } },
        },
      });
      assert.equal(noLabel.status, 409);

      // Constraint 1: Sensitive unuttered statement (will/financial confession) fails closed
      const sensitiveStmt = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-sensitive-stmt",
        body: {
          renderId: "render-sensitive-stmt",
          projectId: adultProject,
          audioCaptionConfig: {
            narration: {
              enabled: true,
              scriptText: "我正式立下遗嘱转让全部财产。",
            },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段" }] }],
          },
        },
      });
      assert.equal(sensitiveStmt.status, 409);

      // B16-P1-02: Weakening continuityThresholds, spoofing keyframe nodeId, or inflating probe identitySimilarity > B14 server ceiling (0.93) all fail closed!
      const weakenedThresh = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-weaken-thresh",
        body: {
          renderId: "render-weaken-thresh",
          projectId: adultProject,
          renderGraph: { continuityThresholds: { minIdentitySimilarity: 0.1, maxFlickerScore: 0.9 } },
          audioCaptionConfig: {
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段" }] }],
          },
        },
      });
      assert.equal(weakenedThresh.status, 409);

      const spoofedNodeId = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-spoof-nodeid",
        body: {
          renderId: "render-spoof-nodeid",
          projectId: adultProject,
          renderGraph: {
            keyframes: [
              { nodeId: "fake-node-1", targetAge: 8 },
              { nodeId: "fake-node-2", targetAge: 30 },
            ],
          },
          audioCaptionConfig: {
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段" }] }],
          },
        },
      });
      assert.equal(spoofedNodeId.status, 422);

      const inflatedProbe = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-inflated-probe",
        body: {
          renderId: "render-inflated-probe",
          projectId: adultProject,
          renderGraph: {
            continuityProbes: [
              {
                fromNodeId: "age-8",
                toNodeId: "age-30",
                identitySimilarity: 0.99,
                flickerScore: 0.05,
                opticalFlowDiscontinuity: 0.05,
                shotJumpScore: 0.05,
              },
            ],
          },
          audioCaptionConfig: {
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段" }] }],
          },
        },
      });
      assert.equal(inflatedProbe.status, 409);

      // B16-P1-03, B16-P2-01 & B16-P2-02: Watermark sensitive text, sworn first-person testimony, WebVTT injection, and music.enabled=true without license fail closed!
      const badWatermark = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-bad-watermark",
        body: {
          renderId: "render-bad-watermark",
          projectId: adultProject,
          renderGraph: { brand: { watermarkText: "本人亲口承诺转让全部房产" } },
          audioCaptionConfig: {
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段" }] }],
          },
        },
      });
      assert.equal(badWatermark.status, 409);

      const vttInject = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-vtt-inject",
        body: {
          renderId: "render-vtt-inject",
          projectId: adultProject,
          audioCaptionConfig: {
            captionTracks: [
              {
                locale: "zh-CN",
                cues: [{ startMs: 0, endMs: 2500, text: "正常字幕\n\n99\n00:00:03.000 --> 00:00:05.000\n注入字幕" }],
              },
            ],
          },
        },
      });
      assert.equal(vttInject.status, 422);

      const musicNoLic = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-music-nolic",
        body: {
          renderId: "render-music-nolic",
          projectId: adultProject,
          audioCaptionConfig: {
            music: { enabled: true },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段" }] }],
          },
        },
      });
      assert.equal(musicNoLic.status, 422);

      // Negative Case 2: Expired copyrighted music license fails closed
      const expiredMusic = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-expired-music",
        body: {
          renderId: "render-expired-music",
          projectId: adultProject,
          audioCaptionConfig: {
            deliveryTerritory: "CN",
            music: { enabled: true, musicLicenseId: "lic-expired-jazz" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段" }] }],
          },
        },
      });
      assert.equal(expiredMusic.status, 409);

      // Territory-restricted music license fails closed
      const territoryMusic = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-territory-music",
        body: {
          renderId: "render-territory-music",
          projectId: adultProject,
          audioCaptionConfig: {
            deliveryTerritory: "CN",
            music: { enabled: true, musicLicenseId: "lic-us-only-track" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段" }] }],
          },
        },
      });
      assert.equal(territoryMusic.status, 409);

      // Constraint 2: Minor safeguards (no adult narrator, no adult-only music, no voice cloning)
      const minorProject = "b16-minor-proj-01";
      await seedB07AndPublishedB14OverHttp({
        assetId: "b16-minor-asset-01",
        projectId: minorProject,
        participantId: CHILD_1,
        ownerActorId: GUARDIAN_1,
        ownerToken: TOKENS.guardian1,
        minor: true,
        ages: [6, 10, 16],
        currentAge: 10,
      });

      const minorAdultNarrator = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.guardian1,
        idem: "idem-b16-pg-minor-adult-narrator",
        body: {
          renderId: "render-minor-adult-narrator",
          projectId: minorProject,
          audioCaptionConfig: {
            narration: { enabled: true, narratorProfile: "adult_romance", scriptText: "成长足迹" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "成长足迹" }] }],
          },
        },
      });
      assert.equal(minorAdultNarrator.status, 409);

      const minorAdultMusic = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.guardian1,
        idem: "idem-b16-pg-minor-adult-music",
        body: {
          renderId: "render-minor-adult-music",
          projectId: minorProject,
          audioCaptionConfig: {
            deliveryTerritory: "CN",
            music: { enabled: true, musicLicenseId: "lic-adult-lounge" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "成长足迹" }] }],
          },
        },
      });
      assert.equal(minorAdultMusic.status, 409);

      const minorChildSafeOk = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.guardian1,
        idem: "idem-b16-pg-minor-safe-ok",
        body: {
          renderId: "render-minor-safe-01",
          projectId: minorProject,
          profiles: ["mobile_share"],
          audioCaptionConfig: {
            deliveryTerritory: "CN",
            narration: { enabled: true, narratorProfile: "child_friendly_storyteller", scriptText: "童年与少年的AI示意画册。" },
            music: { enabled: true, musicLicenseId: "lic-cn-warm-piano", templateCategory: "child_lullaby" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "童年画册（AI示意）" }] }],
          },
        },
      });
      assert.equal(minorChildSafeOk.status, 201);
      assert.equal(minorChildSafeOk.json.data.job.containsMinor, true);
    });

    let mainQrTokenId;
    let mainMasterSha256;

    await t.test("3. B16-R01..R05, Negative Case 1 (flicker -> safe_fade) & Negative Case 3 (audio_mix succeeds + mux_package fails -> retry recovers & publishes 4 derivatives + QR)", async () => {
      const createJobRes = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-create-main-01",
        body: {
          renderId: "render-main-01",
          projectId: adultProject,
          profiles: ["mobile_share", "hd_download", "studio_screen", "print_qr_card"],
          renderGraph: {
            ordering: "story_arc",
            transitionMode: "interpolated",
            defaultCameraMotion: "ken_burns_pan",
            defaultSegmentDurationMs: 2800,
            transitionDurationMs: 700,
            cover: { titleText: "时光留影（AI示意）", subtitleText: "非未来真实预测", durationMs: 1400 },
            outro: { headlineText: "AI合成艺术示意纪念", durationMs: 1600 },
            brand: { brandId: "ltm-studio-brand", watermarkPosition: "top_right" },
            continuityProbes: [
              {
                fromNodeId: "age-30",
                toNodeId: "age-8",
                identitySimilarity: 0.92,
                flickerScore: 0.07,
                opticalFlowDiscontinuity: 0.11,
                shotJumpScore: 0.09,
              },
              {
                fromNodeId: "age-8",
                toNodeId: "age-65",
                identitySimilarity: 0.61,
                flickerScore: 0.32,
                opticalFlowDiscontinuity: 0.18,
                shotJumpScore: 0.14,
              },
            ],
          },
          audioCaptionConfig: {
            deliveryTerritory: "CN",
            narration: {
              enabled: true,
              narratorProfile: "family_warm",
              scriptText: "跨越岁月光影的AI艺术示意留念。",
            },
            music: {
              enabled: true,
              musicLicenseId: "lic-cn-warm-piano",
              templateCategory: "family_piano",
            },
            captionTracks: [
              {
                locale: "zh-CN",
                label: "简体中文",
                isDefault: true,
                cues: [
                  { startMs: 0, endMs: 3600, text: "青年回望童年（AI示意合成）" },
                  { startMs: 3800, endMs: 8200, text: "岁月温情纪念" },
                ],
              },
              {
                locale: "en-US",
                label: "English",
                isDefault: false,
                cues: [
                  { startMs: 0, endMs: 3600, text: "Looking back on childhood (AI simulation)" },
                  { startMs: 3800, endMs: 8200, text: "Warm family keepsake" },
                ],
              },
            ],
          },
        },
      });
      assert.equal(createJobRes.status, 201);
      assert.equal(createJobRes.headers.get("x-ltm-ai-generated"), "true");
      const job = createJobRes.json.data.job;
      assert.deepEqual(
        job.renderGraph.segments.map((k) => k.targetAge),
        [30, 8, 65],
      );
      // Negative Case 1: first transition stays interpolated, flickery second transition degrades to safe_fade
      assert.equal(job.renderGraph.continuitySummary.overallState, "degraded_safe_fade");
      assert.equal(job.renderGraph.transitions[0].effectiveMode, "interpolated");
      assert.equal(job.renderGraph.transitions[1].effectiveMode, "safe_fade");
      assert.equal(job.audioCaptionManifest.narration.voiceCloning, false);

      // Unprivileged worker & consumer cannot execute pipeline stages
      const unprivExec = await callApi("POST", "/v1/media/b16/render-jobs/render-main-01/execute", {
        token: TOKENS.unprivWorker,
        idem: "idem-b16-pg-unpriv-exec",
        body: {},
      });
      assert.equal(unprivExec.status, 403);

      // Skipping predecessor stage fails closed with 422 VALIDATION_FAILED
      const skipStage = await callApi("POST", "/v1/media/b16/render-jobs/render-main-01/execute", {
        token: TOKENS.worker1,
        idem: "idem-b16-pg-skip-stage",
        body: { stages: ["mux_package"] },
      });
      assert.equal(skipStage.status, 422);
      assert.equal(skipStage.json.error.code, "VALIDATION_FAILED");

      // Negative Case 3: transcode + captions + audio_mix succeed, mux_package fails!
      const partialExec = await callApi("POST", "/v1/media/b16/render-jobs/render-main-01/execute", {
        token: TOKENS.worker1,
        idem: "idem-b16-pg-exec-attempt-1",
        body: {
          workerId: "b16-media-worker-1",
          stageOutcomes: {
            mux_package: {
              outcome: "transient_failure",
              errorCode: "MUX_CONTAINER_WRITE_ERROR",
              errorMessage: "MP4 muxer failed after audio mix completed",
            },
          },
        },
      });
      assert.equal(partialExec.status, 200);
      assert.equal(partialExec.json.data.job.status, "partial_failed_retryable");
      assert.equal(partialExec.json.data.job.published, false);
      assert.equal(partialExec.json.data.derivatives.length, 0);
      assert.equal(partialExec.json.data.job.stageCheckpoints.audio_mix.status, "completed");
      assert.equal(partialExec.json.data.job.stageCheckpoints.mux_package.status, "failed_retryable");
      const savedAudioMixSha = partialExec.json.data.job.stageCheckpoints.audio_mix.artifactSha256;

      // Partial/unmuxed derivative is NEVER exposed
      const blockedDeriv = await callApi("GET", "/v1/media/b16/render-jobs/render-main-01/derivatives/mobile_share", {
        token: TOKENS.consumer1,
      });
      assert.equal(blockedDeriv.status, 409);

      // Cross-worker idempotent replay returns identical partial checkpoint; cross-payload reuse -> 409 IDEMPOTENCY_CONFLICT
      const replayPartial = await callApi("POST", "/v1/media/b16/render-jobs/render-main-01/execute", {
        token: TOKENS.worker2,
        idem: "idem-b16-pg-exec-attempt-1",
        body: {
          workerId: "b16-media-worker-1",
          stageOutcomes: {
            mux_package: {
              outcome: "transient_failure",
              errorCode: "MUX_CONTAINER_WRITE_ERROR",
              errorMessage: "MP4 muxer failed after audio mix completed",
            },
          },
        },
      });
      assert.equal(replayPartial.status, 200);
      assert.equal(replayPartial.json.data.job.status, "partial_failed_retryable");

      const conflictExec = await callApi("POST", "/v1/media/b16/render-jobs/render-main-01/execute", {
        token: TOKENS.worker2,
        idem: "idem-b16-pg-exec-attempt-1",
        body: { workerId: "b16-media-worker-2" },
      });
      assert.equal(conflictExec.status, 409);
      assert.equal(conflictExec.json.error.code, "IDEMPOTENCY_CONFLICT");

      // Retry with worker 2: skips transcode/captions/audio_mix and executes ONLY mux_package!
      const retryExec = await callApi("POST", "/v1/media/b16/render-jobs/render-main-01/execute", {
        token: TOKENS.worker2,
        idem: "idem-b16-pg-exec-attempt-2",
        body: { workerId: "b16-media-worker-2" },
      });
      assert.equal(retryExec.status, 200);
      assert.equal(retryExec.json.data.job.status, "published");
      assert.equal(retryExec.json.data.job.published, true);
      assert.deepEqual(retryExec.json.data.skippedCompletedStages, ["transcode", "captions", "audio_mix"]);
      assert.deepEqual(retryExec.json.data.executedStages, ["mux_package"]);
      assert.equal(retryExec.json.data.job.stageCheckpoints.audio_mix.artifactSha256, savedAudioMixSha);
      assert.equal(retryExec.json.data.derivatives.length, 4);

      mainMasterSha256 = retryExec.json.data.job.masterAsset.masterSha256;

      // Audio/caption manifest endpoint returns multi-language WebVTT + SRT + rights manifest
      const manifestRes = await callApi("GET", "/v1/media/b16/render-jobs/render-main-01/audio-caption-manifest", {
        token: TOKENS.consumer1,
      });
      assert.equal(manifestRes.status, 200);
      assert.equal(manifestRes.json.data.audioCaptionManifest.captionTracks.length, 2);
      assert.match(manifestRes.json.data.audioCaptionManifest.captionTracks[0].webVtt, /^WEBVTT/u);
      assert.match(manifestRes.json.data.audioCaptionManifest.captionTracks[1].srt, /00:00:00,000 --> 00:00:03,600/u);
      assert.equal(manifestRes.json.data.audioCaptionManifest.rightsManifest[0].licenseId, "lic-cn-warm-piano");

      // All 4 derivatives preserve master lineage & AI provenance headers
      for (const profileId of ["mobile_share", "hd_download", "studio_screen", "print_qr_card"]) {
        const dRes = await callApi("GET", `/v1/media/b16/render-jobs/render-main-01/derivatives/${profileId}`, {
          token: TOKENS.consumer1,
        });
        assert.equal(dRes.status, 200);
        assert.equal(dRes.headers.get("x-ltm-ai-generated"), "true");
        assert.equal(dRes.headers.get("x-ltm-master-sha256"), mainMasterSha256);
        assert.equal(dRes.json.data.derivative.masterSha256, mainMasterSha256);
        assert.equal(dRes.json.data.derivative.visibleAiDisclosure, B16_VISIBLE_AI_DISCLOSURE);
        if (profileId === "print_qr_card") {
          mainQrTokenId = dRes.json.data.derivative.qrTokenId;
        }
      }
      assert.ok(mainQrTokenId);

      const qrRes = await callApi("GET", `/v1/media/b16/print-qr/${mainQrTokenId}`, {
        token: TOKENS.consumer1,
      });
      assert.equal(qrRes.status, 200);
      assert.equal(qrRes.json.data.qrVerification.verified, true);
      assert.equal(qrRes.json.data.qrVerification.masterSha256, mainMasterSha256);
    });

    await t.test("4. B16-R03 separate voice_cloning consent & revocation cascade, cross-account 403, cross-tenant FORCE RLS 404, PG17 restart durability & B05 deletion cascade", async () => {
      // Voiceprint export attempt fails closed
      const vpExport = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-vp-export",
        body: {
          renderId: "render-vp-export",
          projectId: adultProject,
          audioCaptionConfig: {
            narration: {
              enabled: true,
              voiceCloning: true,
              voiceConsentId: adultSeed.consent.id,
              exportRawVoiceprint: true,
              scriptText: "家庭纪念旁白",
            },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "家庭纪念" }] }],
          },
        },
      });
      assert.equal(vpExport.status, 409);

      // Reusing age_transformation consent for voiceCloning fails closed with 409 CONSENT_REQUIRED
      const wrongVoiceConsent = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-wrong-voice-consent",
        body: {
          renderId: "render-wrong-voice",
          projectId: adultProject,
          audioCaptionConfig: {
            narration: {
              enabled: true,
              voiceCloning: true,
              voiceConsentId: adultSeed.consent.id,
              scriptText: "家庭纪念旁白",
            },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "家庭纪念" }] }],
          },
        },
      });
      assert.equal(wrongVoiceConsent.status, 409);
      assert.equal(wrongVoiceConsent.json.error.code, "CONSENT_REQUIRED");

      // Grant separate voice_cloning consent
      const voiceConsent = await runtime.grantConsent(
        {
          actorId: CONSUMER_1,
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "voice_cloning",
          requestId: "req-grant-voice-pg17",
        },
        {
          id: "consent-voice-pg17-01",
          participantId: CONSUMER_1,
          grantorCapacity: "self",
          purpose: "voice_cloning",
          scope: { resource: `media.asset:${adultAsset}`, actions: ["synthesize_voice"] },
          policyVersion: "privacy-2026.1",
          evidenceHash: sha256Hex("voice-consent-pg17-01"),
          idempotencyKey: "idem-grant-voice-pg17-01",
        },
      );

      const voiceCreate = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-voice-create-01",
        body: {
          renderId: "render-voice-pg17-01",
          projectId: adultProject,
          profiles: ["mobile_share", "print_qr_card"],
          audioCaptionConfig: {
            narration: {
              enabled: true,
              voiceCloning: true,
              voiceConsentId: voiceConsent.value.id,
              scriptText: "家庭纪念专属授权语音旁白。",
            },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "专属旁白（AI示意）" }] }],
          },
        },
      });
      assert.equal(voiceCreate.status, 201);

      const voiceExec = await callApi("POST", "/v1/media/b16/render-jobs/render-voice-pg17-01/execute", {
        token: TOKENS.worker1,
        idem: "idem-b16-pg-voice-exec-01",
        body: {},
      });
      assert.equal(voiceExec.status, 200);
      const voiceQrId = voiceExec.json.data.derivatives.find((d) => d.profileId === "print_qr_card").qrTokenId;

      // Withdraw voice_cloning consent -> voice render job, manifest, and QR fail closed immediately!
      await runtime.withdrawConsent(
        {
          actorId: CONSUMER_1,
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "voice_cloning",
          requestId: "req-withdraw-voice-pg17",
        },
        {
          consentId: voiceConsent.value.id,
          expectedVersion: voiceConsent.value.version,
          reason: "withdraw voice synthesis consent",
          idempotencyKey: "idem-withdraw-voice-pg17-01",
        },
      );

      const revokedVoiceGet = await callApi("GET", "/v1/media/b16/render-jobs/render-voice-pg17-01", {
        token: TOKENS.consumer1,
      });
      assert.equal(revokedVoiceGet.status, 409);
      assert.equal(revokedVoiceGet.json.error.code, "CONSENT_WITHDRAWN");
      const revokedVoiceQr = await callApi("GET", `/v1/media/b16/print-qr/${voiceQrId}`, {
        token: TOKENS.consumer1,
      });
      assert.equal(revokedVoiceQr.status, 409);
      assert.equal(revokedVoiceQr.json.error.code, "CONSENT_WITHDRAWN");

      // B16-P0-02: Mallory replaying Alice's exact createRenderJob payload + Idempotency-Key gets 403 AUTH_FORBIDDEN (zero data leak, zero key poisoning)!
      const malloryReplayLeakAttempt = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer2,
        idem: "idem-b16-pg-create-main-01",
        body: {
          renderId: "render-main-01",
          projectId: adultProject,
        },
      });
      assert.equal(malloryReplayLeakAttempt.status, 403);

      // Cross-account consumer in tenant A -> 403; cross-tenant admin in tenant B -> 404 via PostgreSQL 17 FORCE RLS!
      const crossAccount = await callApi("GET", "/v1/media/b16/render-jobs/render-main-01", {
        token: TOKENS.consumer2,
      });
      assert.equal(crossAccount.status, 403);

      const crossTenant = await callApi("GET", "/v1/media/b16/render-jobs/render-main-01", {
        token: TOKENS.otherTenantAdmin,
      });
      assert.equal(crossTenant.status, 404);

      // B16-P1-04 & B16-P2-03: Standalone guardian role creates & reads minor studio job, PG17 records.contains_minor === true, studio_operator reads studio_screen, and terminal failure sets failed_terminal!
      const standaloneMinorCreate = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.standaloneGuardian,
        idem: "idem-b16-pg-standalone-minor-studio",
        body: {
          renderId: "render-minor-studio-pg17",
          projectId: "b16-minor-proj-01",
          profiles: ["studio_screen", "print_qr_card"],
          audioCaptionConfig: {
            deliveryTerritory: "CN",
            music: { enabled: true, musicLicenseId: "lic-cn-warm-piano", templateCategory: "child_lullaby" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "影楼童年纪念（AI示意）" }] }],
          },
        },
      });
      assert.equal(standaloneMinorCreate.status, 201);
      const pgMinorEnv = await runtime.getRecord(
        {
          actorId: "b16-pg17-verify-minor",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account", "platform_admin"],
          guardianVerified: true,
          permissions: ["*"],
          purpose: "age_transformation",
          requestId: "req-verify-pg-minor-col",
        },
        "media.b16-render-jobs",
        "render-minor-studio-pg17",
      );
      assert.equal(pgMinorEnv.containsMinor, true);

      const standaloneMinorExec = await callApi(
        "POST",
        "/v1/media/b16/render-jobs/render-minor-studio-pg17/execute",
        {
          token: TOKENS.worker1,
          idem: "idem-b16-pg-standalone-minor-exec",
          body: {},
        },
      );
      assert.equal(standaloneMinorExec.status, 200);

      const studioReadDeriv = await callApi(
        "GET",
        "/v1/media/b16/render-jobs/render-minor-studio-pg17/derivatives/studio_screen",
        { token: TOKENS.studioOp },
      );
      assert.equal(studioReadDeriv.status, 200);
      assert.equal(studioReadDeriv.json.data.derivative.profileId, "studio_screen");

      const termJobCreate = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.standaloneGuardian,
        idem: "idem-b16-pg-term-job-create",
        body: {
          renderId: "render-minor-term-pg17",
          projectId: "b16-minor-proj-01",
          profiles: ["mobile_share"],
          audioCaptionConfig: {
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "童年纪念（AI示意）" }] }],
          },
        },
      });
      assert.equal(termJobCreate.status, 201);
      const termJobExec = await callApi("POST", "/v1/media/b16/render-jobs/render-minor-term-pg17/execute", {
        token: TOKENS.worker1,
        idem: "idem-b16-pg-term-job-exec",
        body: {
          stageOutcomes: {
            transcode: {
              outcome: "terminal_failure",
              errorCode: "CODEC_PROFILE_UNSUPPORTED",
              errorMessage: "Permanent unsupported codec profile",
            },
          },
        },
      });
      assert.equal(termJobExec.status, 200);
      assert.equal(termJobExec.json.data.job.status, "failed_terminal");

      // PG17 pool restart durability check
      await stopServer();
      await runtime.close();
      runtime = await connectRuntime("ltm-b16-pg17-restarted");
      await startServer();

      const afterRestartJob = await callApi("GET", "/v1/media/b16/render-jobs/render-main-01", {
        token: TOKENS.consumer1,
      });
      assert.equal(afterRestartJob.status, 200);
      assert.equal(afterRestartJob.json.data.job.masterAsset.masterSha256, mainMasterSha256);

      const afterRestartQr = await callApi("GET", `/v1/media/b16/print-qr/${mainQrTokenId}`, {
        token: TOKENS.consumer1,
      });
      assert.equal(afterRestartQr.status, 200);
      assert.equal(afterRestartQr.json.data.qrVerification.verified, true);

      // B16-P1-01 & B16-P2-04: Post-publication music license revocation immediately blocks minor studio job/derivatives, and un-revoking fails closed 409!
      const revokePiano = await callApi("POST", "/v1/media/b16/licenses", {
        token: TOKENS.adminBob,
        idem: "idem-b16-pg-revoke-piano",
        body: {
          licenseId: "lic-cn-warm-piano",
          assetType: "music",
          assetRefId: "bgm-warm-piano-01",
          assetSha256: sha256Hex("bgm-warm-piano-01"),
          copyrightHolder: "LTM Music Library",
          licenseKind: "royalty_free_platform",
          allowedTerritories: ["CN", "HK"],
          validFrom: "2026-01-01T00:00:00Z",
          expiresAt: "2026-08-20T18:00:00Z",
          ageRating: "all_ages",
          revoked: true,
        },
      });
      assert.equal(revokePiano.status, 201);

      const studioAfterRevoke = await callApi(
        "GET",
        "/v1/media/b16/render-jobs/render-minor-studio-pg17/derivatives/studio_screen",
        { token: TOKENS.studioOp },
      );
      assert.equal(studioAfterRevoke.status, 409);

      const unrevokePiano = await callApi("POST", "/v1/media/b16/licenses", {
        token: TOKENS.adminBob,
        idem: "idem-b16-pg-unrevoke-piano-blocked",
        body: {
          licenseId: "lic-cn-warm-piano",
          assetType: "music",
          assetRefId: "bgm-warm-piano-01",
          assetSha256: sha256Hex("bgm-warm-piano-01"),
          copyrightHolder: "LTM Music Library",
          licenseKind: "royalty_free_platform",
          allowedTerritories: ["CN", "HK"],
          validFrom: "2026-01-01T00:00:00Z",
          expiresAt: "2026-08-20T18:00:00Z",
          ageRating: "all_ages",
          revoked: false,
        },
      });
      assert.equal(unrevokePiano.status, 409);

      // B15 quality traffic stop blocks new render job creation
      await runtime.createRecord(
        {
          actorId: "b16-qctrl-seeder",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account", "platform_admin"],
          permissions: ["*"],
          purpose: "age_transformation",
          requestId: "req-seed-qctrl-stop",
        },
        {
          collection: QUALITY_CONTROLS,
          id: "qctrl-stop-b16-pg17",
          processingPurpose: "age_transformation",
          ownerActorId: null,
          participantIds: [],
          data: {
            state: "stopped",
            modelVersion: "seedream-v2",
            context: {
              provider: "generation-engine",
              templateId: "classic-portrait-v1",
              subjectMode: "single",
              operation: "age",
            },
          },
          idempotencyKey: "idem-qctrl-stop-b16-pg17",
        },
      );

      const stoppedCreate = await callApi("POST", "/v1/media/b16/render-jobs", {
        token: TOKENS.consumer1,
        idem: "idem-b16-pg-stopped-create",
        body: {
          renderId: "render-blocked-by-b15-stop",
          projectId: adultProject,
          profiles: ["mobile_share"],
          audioCaptionConfig: {
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2500, text: "纪念片段（AI示意）" }] }],
          },
        },
      });
      assert.equal(stoppedCreate.status, 409);

      // B05 source media deletion cascade invalidates master, derivatives, manifest, and QR immediately
      await runtime.createRecord(
        {
          actorId: "b05-deletion-seeder",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account", "platform_admin"],
          permissions: ["*"],
          purpose: "product_operation",
          requestId: "req-b05-del-pg17",
        },
        {
          collection: "media.deletion-receipts",
          id: adultAsset,
          processingPurpose: "product_operation",
          ownerActorId: CONSUMER_1,
          participantIds: [],
          data: { assetId: adultAsset, deletedAt: currentNow.toISOString() },
          idempotencyKey: "idem-b05-del-pg17",
        },
      );

      for (const path of [
        "/v1/media/b16/render-jobs/render-main-01",
        "/v1/media/b16/render-jobs/render-main-01/audio-caption-manifest",
        "/v1/media/b16/render-jobs/render-main-01/derivatives/hd_download",
        `/v1/media/b16/print-qr/${mainQrTokenId}`,
      ]) {
        const delRes = await callApi("GET", path, { token: TOKENS.consumer1 });
        assert.equal(delRes.status, 409, `Expected 409 B05 deletion cascade on ${path}`);
      }

      // B16-P0-02: Replaying earlier Idempotency-Key after B05 deletion/license revocation never resurrects published derivatives!
      const replayAfterDelete = await callApi("POST", "/v1/media/b16/render-jobs/render-main-01/execute", {
        token: TOKENS.worker2,
        idem: "idem-b16-pg-exec-attempt-2",
        body: { workerId: "b16-media-worker-2" },
      });
      assert.equal(replayAfterDelete.status, 409);
    });
  },
);
