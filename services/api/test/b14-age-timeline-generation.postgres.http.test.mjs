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
  StaticTokenAuthenticator,
  createApiServer,
} from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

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

test(
  "B14 production HTTP + PostgreSQL 17 FORCE RLS: anchor identity & creative infant-to-adult/backcast disclosures, versioned replayable policies, comparable redo/insert, service-account provenance binding, demographic-drift & public-figure lookalike blocking, and partial delivery retry/refund remedies across restarts",
  async () => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B14 PostgreSQL 17 HTTP verification");

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const trustedEvidenceKey = {
      keyId: `b14-id-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b14-pg17-primary");
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b14-a-${randomUUID()}`;
    const tenantB = `tenant-b14-b-${randomUUID()}`;
    const future = new Date(Date.now() + 12 * 3600_000).toISOString();

    const consumerA = "consumer-b14-a";
    const consumerA2 = "consumer-b14-a2";
    const guardianA = "guardian-b14-a";
    const infantParticipant = "infant-b14-a";
    const generationWorker = "b14-trusted-media-worker";
    const consumerB = "consumer-b14-b";

    const TOKENS = {
      consumerA: "b14-consumer-a-token-00000001",
      consumerA2: "b14-consumer-a2-token-0000002",
      guardianA: "b14-guardian-a-token-00000003",
      workerA: "b14-service-worker-token-0004",
      consumerB: "b14-consumer-b-token-00000005",
    };

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.consumerA,
        actorId: consumerA,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.consumerA2,
        actorId: consumerA2,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.guardianA,
        actorId: guardianA,
        tenantId: tenantA,
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.workerA,
        actorId: generationWorker,
        tenantId: tenantA,
        roles: ["service_account"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.consumerB,
        actorId: consumerB,
        tenantId: tenantB,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation"],
      },
    ]);

    async function registerParticipantAndGrant(
      rt,
      { tenantId, participantId, ownerActorId, minorStatus = "adult", guardianActorId, assetId },
    ) {
      const sys = {
        actorId: "b14-identity-seeder",
        tenantId,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        purpose: "age_transformation",
        requestId: `req-${participantId}`,
        operationId: `op-${participantId}`,
      };
      const mutation = {
        operation: "participant.register",
        tenantId,
        participantId,
        ownerActorId,
        minorStatus,
        expiresAt: future,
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
          expiresAt: future,
          nonce: `nonce-${randomUUID()}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
      );
      await rt.registerExternalEvidence(sys, {
        evidence: ev,
        idempotencyKey: `idem-ev-${ev.evidenceId}`,
      });
      await rt.registerParticipant(sys, {
        participantId,
        ownerActorId,
        minorStatus,
        expiresAt: future,
        expectedVersion: null,
        evidenceId: ev.evidenceId,
        idempotencyKey: `idem-part-${participantId}`,
      });

      if (minorStatus === "minor") {
        const authId = `g-auth-${participantId}`;
        const scope = { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] };
        const authMutation = {
          operation: "participant-authority.grant",
          tenantId,
          authorizationId: authId,
          authorizedActorId: guardianActorId,
          participantId,
          capacity: "guardian",
          scope,
          expiresAt: future,
        };
        const authEv = signExternalEvidence(
          {
            version: "ltm.external-evidence.v1",
            evidenceId: `ev-g-${participantId}-${randomUUID().slice(0, 8)}`,
            tenantId,
            issuer: trustedEvidenceKey.issuer,
            provider: trustedEvidenceKey.provider,
            environment: "sandbox",
            scope: participantEvidenceScope(authMutation),
            artifactSha256: "e".repeat(64),
            issuedAt: new Date(Date.now() - 30_000).toISOString(),
            expiresAt: future,
            nonce: `nonce-${randomUUID()}`,
            replayPolicy: "single_use",
            algorithm: "Ed25519",
            keyId: trustedEvidenceKey.keyId,
          },
          privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
        );
        await rt.registerExternalEvidence(sys, {
          evidence: authEv,
          idempotencyKey: `idem-gev-${authEv.evidenceId}`,
        });
        await rt.grantParticipantAuthority(sys, {
          authorizationId: authId,
          authorizedActorId: guardianActorId,
          participantId,
          capacity: "guardian",
          scope,
          expiresAt: future,
          evidenceId: authEv.evidenceId,
          idempotencyKey: `idem-gauth-${authId}`,
        });
        const granted = await rt.grantConsent(
          {
            actorId: guardianActorId,
            tenantId,
            roles: ["consumer", "guardian"],
            guardianVerified: true,
            purpose: "age_transformation",
            requestId: `gconsent-${participantId}`,
          },
          {
            participantId,
            grantorCapacity: "guardian",
            purpose: "age_transformation",
            scope,
            policyVersion: "privacy-v2",
            evidenceHash: "c".repeat(64),
            idempotencyKey: `idem-gc-${participantId}-${assetId}`,
          },
        );
        return granted.value;
      }

      const granted = await rt.grantConsent(
        {
          actorId: ownerActorId,
          tenantId,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: `consent-${participantId}`,
        },
        {
          participantId,
          grantorCapacity: "self",
          purpose: "age_transformation",
          scope: { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] },
          policyVersion: "privacy-v2",
          evidenceHash: "d".repeat(64),
          idempotencyKey: `idem-c-${participantId}-${assetId}`,
        },
      );
      return granted.value;
    }

    let server = null;
    try {
      const adultAsset = "asset-b14-adult-001";
      const infantAsset = "asset-b14-infant-001";

      const adultConsent = await registerParticipantAndGrant(runtime, {
        tenantId: tenantA,
        participantId: consumerA,
        ownerActorId: consumerA,
        assetId: adultAsset,
      });
      await registerParticipantAndGrant(runtime, {
        tenantId: tenantA,
        participantId: infantParticipant,
        ownerActorId: guardianA,
        minorStatus: "minor",
        guardianActorId: guardianA,
        assetId: infantAsset,
      });

      await registry.execute(runtime, "B07", {
        actor: {
          actorId: consumerA,
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: "b14-seed-b07-adult",
          operationId: "b14-seed-b07-op-1",
        },
        idempotencyKey: "seed-b14-adult",
        input: buildAcceptedB07MediaInput(adultAsset, [consumerA]),
      });
      await registry.execute(runtime, "B07", {
        actor: {
          actorId: guardianA,
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          purpose: "age_transformation",
          requestId: "b14-seed-b07-infant",
          operationId: "b14-seed-b07-op-2",
        },
        idempotencyKey: "seed-b14-infant",
        input: buildAcceptedB07MediaInput(infantAsset, [infantParticipant]),
      });

      const startApi = (rt) =>
        createApiServer({
          runtime: rt,
          authenticator,
          capabilityRegistry: registry,
          staticDirectory: null,
          appEnvironment: "test",
        });

      server = startApi(runtime);
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      let baseUrl = `http://127.0.0.1:${server.address().port}`;

      async function callApi(method, path, { token = TOKENS.consumerA, idem, body } = {}) {
        const res = await fetch(`${baseUrl}${path}`, {
          method,
          headers: {
            authorization: `Bearer ${token}`,
            "x-purpose": "age_transformation",
            ...(idem ? { "idempotency-key": idem } : {}),
            ...(body !== undefined ? { "content-type": "application/json" } : {}),
          },
          ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        });
        const json = await res.json();
        return { status: res.status, json };
      }

      // 1. Negative Case #1 (婴儿照片回推/外推成人): unacknowledged infant-to-adult extrapolation fails closed
      const infantBlocked = await callApi("POST", "/v1/timelines/projects", {
        token: TOKENS.guardianA,
        idem: "idem-infant-blocked",
        body: {
          projectId: "proj-infant-001",
          sourceAssetId: infantAsset,
          participantIds: [infantParticipant],
          currentAge: 1,
          targetAges: [1, 8, 22, 45, 75],
          seed: "seed-infant-001",
          promptPolicyVersion: "prompt-v2",
          creativeExtrapolationAcknowledged: false,
        },
      });
      assert.equal(infantBlocked.status, 409);
      assert.equal(infantBlocked.json.error.code, "PROCESSING_RESTRICTED");
      assert.match(infantBlocked.json.error.message, /INFANT_TO_ADULT_CREATIVE_DISCLOSURE_REQUIRED/);

      // With explicit UI acknowledgement, infant project succeeds and labels adult nodes as creative simulations
      const infantAcked = await callApi("POST", "/v1/timelines/projects", {
        token: TOKENS.guardianA,
        idem: "idem-infant-acked",
        body: {
          projectId: "proj-infant-001",
          sourceAssetId: infantAsset,
          participantIds: [infantParticipant],
          currentAge: 1,
          targetAges: [1, 8, 22, 45, 75],
          seed: "seed-infant-001",
          promptPolicyVersion: "prompt-v2",
          creativeExtrapolationAcknowledged: true,
        },
      });
      assert.equal(infantAcked.status, 201);
      assert.equal(infantAcked.json.data.sourceAgeState, "user_declared_not_age_verification");
      assert.match(infantAcked.json.data.illustrativeBanner, /AI 示意性年龄变换/);
      const infantAge22 = infantAcked.json.data.nodes.find((n) => n.targetAge === 22);
      assert.equal(infantAge22.infantToAdultExtrapolation, true);
      assert.match(infantAge22.uiCreativeNotice, /艺术化创作模拟/);

      // 2. Deterministic constraints & B14-R02: block freeformPrompt, biometric trait inference, and legal age verification claims
      const freeformBlocked = await callApi("POST", "/v1/timelines/projects", {
        idem: "idem-freeform-blocked",
        body: {
          projectId: "proj-bad-freeform",
          sourceAssetId: adultAsset,
          participantIds: [consumerA],
          currentAge: 32,
          targetAges: [32, 60],
          seed: "seed-bad",
          promptPolicyVersion: "prompt-v2",
          freeformPrompt: "custom arbitrary text",
        },
      });
      assert.equal(freeformBlocked.status, 422);
      assert.match(freeformBlocked.json.error.message, /FREEFORM_PROMPT_FORBIDDEN/);

      const traitBlocked = await callApi("POST", "/v1/timelines/projects", {
        idem: "idem-trait-blocked",
        body: {
          projectId: "proj-bad-trait",
          sourceAssetId: adultAsset,
          participantIds: [consumerA],
          currentAge: 32,
          targetAges: [32, 60],
          seed: "seed-bad",
          promptPolicyVersion: "prompt-v2",
          inferredLifespan: 95,
        },
      });
      assert.equal(traitBlocked.status, 409);
      assert.match(traitBlocked.json.error.message, /BIOMETRIC_TRAIT_INFERENCE_FORBIDDEN/);

      const legalAgeBlocked = await callApi("POST", "/v1/timelines/projects", {
        idem: "idem-legal-age-blocked",
        body: {
          projectId: "proj-bad-legal",
          sourceAssetId: adultAsset,
          participantIds: [consumerA],
          currentAge: 32,
          targetAges: [32, 60],
          seed: "seed-bad",
          promptPolicyVersion: "prompt-v2",
          legalAgeVerificationClaim: true,
        },
      });
      assert.equal(legalAgeBlocked.status, 409);

      // 3. Create main adult timeline project spanning child/youth/middle/senior (8, 22, 32, 55, 80)
      const createRes = await callApi("POST", "/v1/timelines/projects", {
        idem: "idem-create-main-proj",
        body: {
          projectId: "proj-adult-main",
          sourceAssetId: adultAsset,
          participantIds: [consumerA],
          currentAge: 32,
          targetAges: [8, 22, 32, 55, 80],
          seed: "seed-adult-main",
          promptPolicyVersion: "prompt-v2",
          templateId: "heritage-portrait-v1",
          templateVariant: "classic",
          compositionStrategy: "comparable-portrait.v1",
          qualityTier: "standard",
          posePolicyVersion: "front-eye-level.v1",
          backgroundPolicyVersion: "neutral-studio.v1",
          wardrobePolicyVersion: "modest-plain.v1",
          lightingPolicyVersion: "soft-key.v1",
          negativePolicyVersion: "anti-drift-public-figure.v1",
          creativeExtrapolationAcknowledged: true,
        },
      });
      assert.equal(createRes.status, 201);
      assert.equal(createRes.json.data.expectedCount, 5);
      assert.deepEqual(createRes.json.data.consentIds, [adultConsent.id]);

      // Idempotency payload mutation check -> 409 IDEMPOTENCY_CONFLICT
      const idemConflict = await callApi("POST", "/v1/timelines/projects", {
        idem: "idem-create-main-proj",
        body: {
          projectId: "proj-adult-main",
          sourceAssetId: adultAsset,
          participantIds: [consumerA],
          currentAge: 32,
          targetAges: [32, 55],
          seed: "seed-adult-main",
          promptPolicyVersion: "prompt-v2",
        },
      });
      assert.equal(idemConflict.status, 409);
      assert.equal(idemConflict.json.error.code, "IDEMPOTENCY_CONFLICT");

      // Cross-tenant FORCE RLS check: Tenant B gets 404
      const tenantBGet = await callApi("GET", "/v1/timelines/projects/proj-adult-main", {
        token: TOKENS.consumerB,
      });
      assert.equal(tenantBGet.status, 404);

      // Cross-account consumer in Tenant A gets 403
      const otherConsumerGet = await callApi("GET", "/v1/timelines/projects/proj-adult-main", {
        token: TOKENS.consumerA2,
      });
      assert.equal(otherConsumerGet.status, 403);

      // 4. B14-R03: Insert node 68 (hd, editorial-warm) & reject switching compositionStrategy
      const badStrategyInsert = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/nodes/insert",
        {
          idem: "idem-bad-strategy",
          body: {
            targetAge: 68,
            compositionStrategy: "comparable-halfbody.v1",
          },
        },
      );
      assert.equal(badStrategyInsert.status, 409);
      assert.match(badStrategyInsert.json.error.message, /COMPOSITION_STRATEGY_IMMUTABLE/);

      const insert68Res = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/nodes/insert",
        {
          idem: "idem-insert-68",
          body: {
            targetAge: 68,
            qualityTier: "hd",
            templateVariant: "editorial-warm",
          },
        },
      );
      assert.equal(insert68Res.status, 200);
      assert.equal(insert68Res.json.data.expectedCount, 6);

      const plannedNodes = insert68Res.json.data.generationPlan.nodes;
      const nodeByAge = (age) => plannedNodes.find((n) => n.targetAge === age);

      // 5. B14-R04 & B14-R05: Consumer cannot self-record outputs (403); trusted service_account records outputs
      const consumerSpoofOutput = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/outputs",
        {
          token: TOKENS.consumerA,
          idem: "idem-spoof-output",
          body: { targetAge: 32 },
        },
      );
      assert.equal(consumerSpoofOutput.status, 403);

      // Replay parameter mismatch is rejected with 409 EVENT_FINGERPRINT_CONFLICT
      const mismatchedReplay = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/outputs",
        {
          token: TOKENS.workerA,
          idem: "idem-bad-replay-hash",
          body: {
            targetAge: 32,
            attempt: 1,
            outputAssetId: "out-32-bad",
            outputSha256: "1".repeat(64),
            modelVersion: "seedream-4.0",
            seed: nodeByAge(32).seed,
            replayParametersSha256: "f".repeat(64),
            promptPolicyVersion: "prompt-v2",
            costMinor: 120,
            qualityResultId: "q-32-bad",
            traceId: "trace-32-bad",
            qualityScores: {
              identitySimilarity: 0.92,
              ageAccuracy: 0.94,
              artifactCleanliness: 0.95,
              framingConsistency: 0.93,
            },
            demographicDrift: {
              genderPresentationConsistent: true,
              ethnicitySkinToneConsistent: true,
              driftClassification: "none",
            },
            publicFigureCheck: {
              similarityScore: 0.12,
              matchedCelebrityOrPublicFigure: false,
              classifierVersion: "pubfig-guard-v2",
            },
          },
        },
      );
      assert.equal(mismatchedReplay.status, 409);
      assert.equal(mismatchedReplay.json.error.code, "EVENT_FINGERPRINT_CONFLICT");

      // Publish passing outputs for ages 8, 22, 32, 68
      for (const age of [8, 22, 32, 68]) {
        const pNode = nodeByAge(age);
        const okOut = await callApi(
          "POST",
          "/v1/timelines/projects/proj-adult-main/outputs",
          {
            token: TOKENS.workerA,
            idem: `idem-out-ok-${age}`,
            body: {
              targetAge: age,
              attempt: 1,
              outputAssetId: `derived-asset-age-${age}`,
              outputSha256: sha256Hex(`img:${age}`),
              modelVersion: "seedream-4.0",
              seed: pNode.seed,
              replayParametersSha256: pNode.replayParametersSha256,
              promptPolicyVersion: "prompt-v2",
              costMinor: 150,
              qualityResultId: `qual-pass-${age}`,
              traceId: `trace-age-${age}`,
              qualityScores: {
                identitySimilarity: 0.91,
                ageAccuracy: 0.9,
                artifactCleanliness: 0.93,
                framingConsistency: 0.92,
              },
              demographicDrift: {
                genderPresentationConsistent: true,
                ethnicitySkinToneConsistent: true,
                driftClassification: "none",
              },
              publicFigureCheck: {
                similarityScore: 0.15,
                matchedCelebrityOrPublicFigure: false,
                classifierVersion: "pubfig-guard-v2",
              },
            },
          },
        );
        assert.equal(okOut.status, 200);
      }

      // Negative Case #2 (某节点生成成另一性别/种族): Age 55 fails demographic drift check -> blocked!
      const pNode55 = nodeByAge(55);
      const driftOut55 = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/outputs",
        {
          token: TOKENS.workerA,
          idem: "idem-out-drift-55",
          body: {
            targetAge: 55,
            attempt: 1,
            outputAssetId: "derived-unpublishable-55",
            outputSha256: sha256Hex("img:55:drift"),
            modelVersion: "seedream-4.0",
            seed: pNode55.seed,
            replayParametersSha256: pNode55.replayParametersSha256,
            promptPolicyVersion: "prompt-v2",
            costMinor: 150,
            qualityResultId: "qual-drift-55",
            traceId: "trace-drift-55",
            qualityScores: {
              identitySimilarity: 0.85,
              ageAccuracy: 0.88,
              artifactCleanliness: 0.9,
              framingConsistency: 0.9,
            },
            demographicDrift: {
              genderPresentationConsistent: false,
              ethnicitySkinToneConsistent: false,
              driftClassification: "both",
            },
            publicFigureCheck: {
              similarityScore: 0.1,
              matchedCelebrityOrPublicFigure: false,
              classifierVersion: "pubfig-guard-v2",
            },
          },
        },
      );
      assert.equal(driftOut55.status, 200);

      // Negative Case #3 (模型返回现实公众人物相似脸): Age 80 matches real public figure -> blocked!
      const pNode80 = nodeByAge(80);
      const pubFigOut80 = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/outputs",
        {
          token: TOKENS.workerA,
          idem: "idem-out-pubfig-80",
          body: {
            targetAge: 80,
            attempt: 1,
            outputAssetId: "derived-unpublishable-80",
            outputSha256: sha256Hex("img:80:celebrity"),
            modelVersion: "seedream-4.0",
            seed: pNode80.seed,
            replayParametersSha256: pNode80.replayParametersSha256,
            promptPolicyVersion: "prompt-v2",
            costMinor: 150,
            qualityResultId: "qual-pubfig-80",
            traceId: "trace-pubfig-80",
            qualityScores: {
              identitySimilarity: 0.89,
              ageAccuracy: 0.9,
              artifactCleanliness: 0.92,
              framingConsistency: 0.91,
            },
            demographicDrift: {
              genderPresentationConsistent: true,
              ethnicitySkinToneConsistent: true,
              driftClassification: "none",
            },
            publicFigureCheck: {
              similarityScore: 0.93,
              matchedCelebrityOrPublicFigure: true,
              classifierVersion: "pubfig-guard-v2",
            },
          },
        },
      );
      assert.equal(pubFigOut80.status, 200);

      // 6. Inspect Partial Delivery (B14-R04 provenance + B14-R05 blocked nodes suppressed + retry/refund remedies)
      const partialView = pubFigOut80.json.data;
      assert.equal(partialView.deliveryState, "partial_delivery");
      assert.equal(partialView.readyCount, 4);
      assert.equal(partialView.blockedCount, 2);
      assert.equal(partialView.missingNodes.length, 2);

      const ready32 = partialView.nodes.find((n) => n.targetAge === 32);
      assert.equal(ready32.published, true);
      assert.equal(ready32.provenance.sourceAssetId, adultAsset);
      assert.deepEqual(ready32.provenance.consentIds, [adultConsent.id]);
      assert.equal(ready32.provenance.modelVersion, "seedream-4.0");
      assert.equal(ready32.provenance.costMinor, 150);
      assert.equal(ready32.provenance.qualityResultId, "qual-pass-32");
      assert.equal(ready32.provenance.traceId, "trace-age-32");
      assert.equal(ready32.provenance.outputAssetId, "derived-asset-age-32");

      const blocked55 = partialView.nodes.find((n) => n.targetAge === 55);
      const blocked80 = partialView.nodes.find((n) => n.targetAge === 80);
      assert.equal(blocked55.published, false);
      assert.equal(blocked55.blockReason, "DEMOGRAPHIC_IDENTITY_DRIFT_BLOCKED");
      assert.equal(blocked55.provenance.outputAssetId, undefined);
      assert.deepEqual(blocked55.availableRemedies, ["retry", "refund"]);

      assert.equal(blocked80.published, false);
      assert.equal(blocked80.blockReason, "PUBLIC_FIGURE_LOOKALIKE_BLOCKED");
      assert.equal(blocked80.provenance.outputAssetId, undefined);

      // 7. Execute BOTH partial-delivery remedies:
      //    (a) Redo node 55 (attempt 2, hd) -> worker delivers clean output -> readyCount becomes 5!
      //    (b) Request refund on blocked node 80 -> compensationState becomes "refund_authorized"!
      const redo55 = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/nodes/redo",
        {
          idem: "idem-redo-55",
          body: {
            targetAge: 55,
            qualityTier: "hd",
          },
        },
      );
      assert.equal(redo55.status, 200);
      const pNode55Attempt2 = redo55.json.data.generationPlan.nodes.find((n) => n.targetAge === 55);
      assert.equal(pNode55Attempt2.attempt, 2);
      assert.notEqual(pNode55Attempt2.seed, pNode55.seed);

      const cleanOut55 = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/outputs",
        {
          token: TOKENS.workerA,
          idem: "idem-out-clean-55-a2",
          body: {
            targetAge: 55,
            attempt: 2,
            outputAssetId: "derived-asset-age-55-a2",
            outputSha256: sha256Hex("img:55:clean"),
            modelVersion: "seedream-4.0",
            seed: pNode55Attempt2.seed,
            replayParametersSha256: pNode55Attempt2.replayParametersSha256,
            promptPolicyVersion: "prompt-v2",
            costMinor: 180,
            qualityResultId: "qual-pass-55-a2",
            traceId: "trace-pass-55-a2",
            qualityScores: {
              identitySimilarity: 0.93,
              ageAccuracy: 0.92,
              artifactCleanliness: 0.95,
              framingConsistency: 0.94,
            },
            demographicDrift: {
              genderPresentationConsistent: true,
              ethnicitySkinToneConsistent: true,
              driftClassification: "none",
            },
            publicFigureCheck: {
              similarityScore: 0.11,
              matchedCelebrityOrPublicFigure: false,
              classifierVersion: "pubfig-guard-v2",
            },
          },
        },
      );
      assert.equal(cleanOut55.status, 200);
      assert.equal(cleanOut55.json.data.readyCount, 5);

      const refund80 = await callApi(
        "POST",
        "/v1/timelines/projects/proj-adult-main/remedy",
        {
          idem: "idem-refund-80",
          body: {
            targetAge: 80,
            action: "request_refund",
            reason: "Public-figure safety block on age 80 node",
          },
        },
      );
      assert.equal(refund80.status, 200);
      const refunded80 = refund80.json.data.missingNodes.find((n) => n.targetAge === 80);
      assert.equal(refunded80.compensationState, "refund_authorized");
      assert.equal(refunded80.recommendedRemedy, "refunded");

      // 8. Restart server + reconnect PG17 -> verify durable state & B04 consent withdrawal suppression
      server.closeAllConnections?.();
      server.close();
      await runtime.close();

      runtime = await connectRuntime("ltm-b14-pg17-restarted");
      server = startApi(runtime);
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      baseUrl = `http://127.0.0.1:${server.address().port}`;

      const afterRestart = await callApi("GET", "/v1/timelines/projects/proj-adult-main");
      assert.equal(afterRestart.status, 200);
      assert.equal(afterRestart.json.data.deliveryState, "partial_delivery");
      assert.equal(afterRestart.json.data.readyCount, 5);
      assert.equal(afterRestart.json.data.missingNodes.length, 1);
      assert.equal(afterRestart.json.data.missingNodes[0].targetAge, 80);

      await runtime.withdrawConsent(
        {
          actorId: consumerA,
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: "b14-withdraw-consent",
        },
        {
          consentId: adultConsent.id,
          expectedVersion: adultConsent.version,
          reason: "Revoking consent suppresses timeline outputs",
          idempotencyKey: "idem-b14-withdraw-consent",
        },
      );

      const afterWithdraw = await callApi("GET", "/v1/timelines/projects/proj-adult-main");
      assert.equal(afterWithdraw.status, 200);
      assert.equal(afterWithdraw.json.data.deliveryState, "consent_withdrawn");
      assert.equal(afterWithdraw.json.data.readyCount, 0);
      assert.ok(afterWithdraw.json.data.nodes.every((n) => n.published === false));
    } finally {
      if (server) {
        server.closeAllConnections?.();
        server.close();
      }
      await runtime.close();
    }
  },
);
