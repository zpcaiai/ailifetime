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
    byteLength: 16_384,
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
    qualityDimensions: { width: 1024, height: 1024 },
  };
}

test(
  "B08 production HTTP + PostgreSQL 17 FORCE RLS: 12-milestone age anchor, 6-gate 2-person SoD template publishing, 5 composition modes, versioned drafts & restart resume, illustrative/fictional tags, minor private-only safeguards, delisted-template & ratio/count negative cases, and purchased-order template version immutability",
  async () => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B08 PostgreSQL 17 HTTP verification");

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const trustedEvidenceKey = {
      keyId: `b08-id-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b08-pg17-primary");
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b08-a-${randomUUID()}`;
    const tenantB = `tenant-b08-b-${randomUUID()}`;
    const future = new Date(Date.now() + 12 * 3600_000).toISOString();

    const consumerA = "consumer-b08-a";
    const consumerA2 = "consumer-b08-a2";
    const guardianA = "guardian-b08-a";
    const childParticipant = "minor-child-b08-a";
    const partnerFriend1 = "friend-b08-1";
    const partnerFriend2 = "friend-b08-2";
    const consumerB = "consumer-b08-b";

    const TOKENS = {
      adminReviewer1: "b08-admin-reviewer-1-token-00001",
      adminReviewer2: "b08-admin-reviewer-2-token-00002",
      partnerAdminA: "b08-partner-admin-a-token-00003",
      consumerA: "b08-consumer-a-token-0000000004",
      consumerA2: "b08-consumer-a2-token-000000005",
      guardianA: "b08-guardian-a-token-0000000006",
      consumerB: "b08-consumer-b-token-0000000007",
    };

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.adminReviewer1,
        actorId: "internal-template-admin-1",
        tenantId: tenantA,
        roles: ["platform_admin"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.adminReviewer2,
        actorId: "internal-template-moderator-2",
        tenantId: tenantA,
        roles: ["moderator"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.partnerAdminA,
        actorId: "external-partner-admin-a",
        tenantId: tenantA,
        roles: ["partner_admin"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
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
        token: TOKENS.consumerB,
        actorId: consumerB,
        tenantId: tenantB,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation"],
      },
    ]);

    async function registerParticipantAndGrant(
      rt,
      { tenantId, participantId, ownerActorId, minorStatus = "adult", guardianActorId, assetIds },
    ) {
      const sys = {
        actorId: "b08-identity-seeder",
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

      const createdConsents = [];
      if (minorStatus === "minor") {
        const authId = `guardian-auth-${participantId}`;
        const scope = {
          resource: `media.asset:${assetIds[0]}`,
          actions: ["ingest", "transform"],
        };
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
        const guardianCtx = {
          actorId: guardianActorId,
          tenantId,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          purpose: "age_transformation",
          requestId: `g-consent-${participantId}`,
        };
        for (const assetId of assetIds) {
          const granted = await rt.grantConsent(guardianCtx, {
            participantId,
            grantorCapacity: "guardian",
            purpose: "age_transformation",
            scope: { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] },
            policyVersion: "privacy-v2",
            evidenceHash: "c".repeat(64),
            idempotencyKey: `gconsent-${participantId}-${assetId}`,
          });
          createdConsents.push(granted.value);
        }
      } else {
        const ownerCtx = {
          actorId: ownerActorId,
          tenantId,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: `consent-${participantId}`,
        };
        for (const assetId of assetIds) {
          const granted = await rt.grantConsent(ownerCtx, {
            participantId,
            grantorCapacity: "self",
            purpose: "age_transformation",
            scope: { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] },
            policyVersion: "privacy-v2",
            evidenceHash: "d".repeat(64),
            idempotencyKey: `consent-${participantId}-${assetId}`,
          });
          createdConsents.push(granted.value);
        }
      }
      return createdConsents;
    }

    let server = null;
    try {
      const soloAsset = "asset-b08-solo-001";
    const familyAsset2 = "asset-b08-family-2p";
    const familyAsset3 = "asset-b08-family-3p";
    const minorAsset = "asset-b08-minor-001";

    const soloConsents = await registerParticipantAndGrant(runtime, {
      tenantId: tenantA,
      participantId: consumerA,
      ownerActorId: consumerA,
      assetIds: [soloAsset, familyAsset2, familyAsset3],
    });
    await registerParticipantAndGrant(runtime, {
      tenantId: tenantA,
      participantId: partnerFriend1,
      ownerActorId: partnerFriend1,
      assetIds: [familyAsset2, familyAsset3],
    });
    await registerParticipantAndGrant(runtime, {
      tenantId: tenantA,
      participantId: partnerFriend2,
      ownerActorId: partnerFriend2,
      assetIds: [familyAsset3],
    });
    await registerParticipantAndGrant(runtime, {
      tenantId: tenantA,
      participantId: childParticipant,
      ownerActorId: guardianA,
      minorStatus: "minor",
      guardianActorId: guardianA,
      assetIds: [minorAsset],
    });

    // Seed accepted B07 media.intake-results in PG17 for soloAsset, familyAsset2, familyAsset3, minorAsset
    const consumerActorCtx = {
      actorId: consumerA,
      tenantId: tenantA,
      roles: ["consumer"],
      purpose: "age_transformation",
      requestId: "b08-seed-b07-solo",
      operationId: "b08-seed-b07-op-1",
    };
    await registry.execute(runtime, "B07", {
      actor: consumerActorCtx,
      idempotencyKey: "seed-b07-solo",
      input: buildAcceptedB07MediaInput(soloAsset, [consumerA]),
    });
    await registry.execute(runtime, "B07", {
      actor: { ...consumerActorCtx, operationId: "b08-seed-b07-op-2" },
      idempotencyKey: "seed-b07-family2",
      input: buildAcceptedB07MediaInput(familyAsset2, [consumerA, partnerFriend1]),
    });
    await registry.execute(runtime, "B07", {
      actor: { ...consumerActorCtx, operationId: "b08-seed-b07-op-3" },
      idempotencyKey: "seed-b07-family3",
      input: buildAcceptedB07MediaInput(familyAsset3, [consumerA, partnerFriend1, partnerFriend2]),
    });
    await registry.execute(runtime, "B07", {
      actor: {
        actorId: guardianA,
        tenantId: tenantA,
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        purpose: "age_transformation",
        requestId: "b08-seed-b07-minor",
        operationId: "b08-seed-b07-op-4",
      },
      idempotencyKey: "seed-b07-minor",
      input: buildAcceptedB07MediaInput(minorAsset, [childParticipant]),
    });

    const startApi = (rt) =>
      createApiServer({
        runtime: rt,
        authenticator,
        capabilityRegistry: registry,
        staticDirectory: null,
        allowSandboxStepUpHeader: true,
        appEnvironment: "test",
      });

      server = startApi(runtime);
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      let baseUrl = `http://127.0.0.1:${server.address().port}`;

      async function callApi(method, path, { token = TOKENS.consumerA, stepUp = false, idem, body } = {}) {
        const res = await fetch(`${baseUrl}${path}`, {
          method,
          headers: {
            authorization: `Bearer ${token}`,
            "x-purpose": "age_transformation",
            ...(stepUp ? { "x-ltm-step-up": "true" } : {}),
            ...(idem ? { "idempotency-key": idem } : {}),
            ...(body !== undefined ? { "content-type": "application/json" } : {}),
          },
          ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        });
        const json = await res.json();
        return { status: res.status, json };
      }

      // 1. B08-R01: Age milestone preset 0/5/10/18/25/35/45/55/65/75/85/100 + currentAge continuity anchor
      const schemeRes = await callApi("GET", "/v1/editor/age-schemes?currentAge=29");
      assert.equal(schemeRes.status, 200);
      assert.deepEqual(
        schemeRes.json.data.defaultMilestones,
        [0, 5, 10, 18, 25, 35, 45, 55, 65, 75, 85, 100],
      );
      assert.deepEqual(
        schemeRes.json.data.ageNodes,
        [0, 5, 10, 18, 25, 29, 35, 45, 55, 65, 75, 85, 100],
      );

      // 2. B08-R02 & B08-R05: RBAC + 6-gate + 2-person SoD template publishing
      const baseTemplatePayload = {
        templateId: "heritage-album",
        version: 1,
        title: "时光家庭纪念册",
        providerId: "seedream-v4",
        supportedModes: ["photo", "grid", "card", "family_scene"],
        participantRange: [1, 2],
        ageRange: [0, 100],
        outputRatios: ["1:1", "4:5", "9:16"],
        authorizationPurposes: ["age_transformation"],
        providerCapabilities: ["identity_anchor", "multi_age_grid", "card_layout", "family_compositing"],
        costTier: "medium",
        channelLicenses: ["consumer_web", "miniapp", "studio_partner"],
        illustrativeCopy: "示意性年龄变换纪念模板，仅供艺术化虚构情景呈现，不作任何外貌、健康、财富、寿命或职业预测。",
        minorSafe: true,
        aiLabelRequired: true,
        review: {
          samplePassed: true,
          copyrightPassed: true,
          safetyPassed: true,
          costPassed: true,
          latencyPassed: true,
          diversityPassed: true,
          ticketId: "TMPL-STAGE-001",
          reason: "6-gate review across multi-skin-tone and 0-100 age cohorts",
        },
      };

      // Consumer and external partner_admin cannot stage templates even with stepUp
      const consumerStageForbidden = await callApi("POST", "/v1/editor/templates", {
        token: TOKENS.consumerA,
        stepUp: true,
        idem: "idem-consumer-stage",
        body: baseTemplatePayload,
      });
      assert.equal(consumerStageForbidden.status, 403);
      const partnerStageForbidden = await callApi("POST", "/v1/editor/templates", {
        token: TOKENS.partnerAdminA,
        stepUp: true,
        idem: "idem-partner-stage",
        body: baseTemplatePayload,
      });
      assert.equal(partnerStageForbidden.status, 403);

      // Failing diversity gate is blocked
      const failGateRes = await callApi("POST", "/v1/editor/templates", {
        token: TOKENS.adminReviewer1,
        stepUp: true,
        idem: "idem-fail-diversity",
        body: {
          ...baseTemplatePayload,
          templateId: "bad-diversity-tmpl",
          review: { ...baseTemplatePayload.review, diversityPassed: false },
        },
      });
      assert.equal(failGateRes.status, 409);
      assert.equal(failGateRes.json.error.code, "PROCESSING_RESTRICTED");

      // Reviewer 1 stages heritage-album@v1 AND video-reel@v1
      const stageRes = await callApi("POST", "/v1/editor/templates", {
        token: TOKENS.adminReviewer1,
        stepUp: true,
        idem: "idem-stage-heritage-v1",
        body: baseTemplatePayload,
      });
      assert.equal(stageRes.status, 201);
      assert.equal(stageRes.json.data.status, "staged_review");

      // Idempotency conflict check on mutated payload
      const stageIdemConflict = await callApi("POST", "/v1/editor/templates", {
        token: TOKENS.adminReviewer1,
        stepUp: true,
        idem: "idem-stage-heritage-v1",
        body: { ...baseTemplatePayload, costTier: "high" },
      });
      assert.equal(stageIdemConflict.status, 409);
      assert.equal(stageIdemConflict.json.error.code, "IDEMPOTENCY_CONFLICT");

      // Self-approval by Reviewer 1 is rejected (2-person SoD!)
      const selfPublishForbidden = await callApi(
        "POST",
        "/v1/editor/templates/heritage-album/versions/1/publish",
        {
          token: TOKENS.adminReviewer1,
          stepUp: true,
          idem: "idem-self-pub",
          body: {
            ticketId: "TMPL-PUB-SELF",
            reason: "Attempting self-approval",
            confirmSixGatesPassed: true,
          },
        },
      );
      assert.equal(selfPublishForbidden.status, 403);
      assert.match(selfPublishForbidden.json.error.message, /SEPARATION_OF_DUTIES_VIOLATION/);

      // Reviewer 2 approves and publishes heritage-album@v1
      const publishRes = await callApi(
        "POST",
        "/v1/editor/templates/heritage-album/versions/1/publish",
        {
          token: TOKENS.adminReviewer2,
          stepUp: true,
          idem: "idem-pub-heritage-v1",
          body: {
            ticketId: "TMPL-PUB-001",
            reason: "Second reviewer verified 6 gates and copyright clearance",
            confirmSixGatesPassed: true,
          },
        },
      );
      assert.equal(publishRes.status, 200);
      assert.equal(publishRes.json.data.status, "published");
      assert.deepEqual(publishRes.json.data.reviewReceipt.reviewerIds, [
        "internal-template-admin-1",
        "internal-template-moderator-2",
      ]);

      // Also stage & publish video-reel@v1 for video composition mode
      await callApi("POST", "/v1/editor/templates", {
        token: TOKENS.adminReviewer1,
        stepUp: true,
        idem: "idem-stage-video-v1",
        body: {
          ...baseTemplatePayload,
          templateId: "video-reel",
          providerId: "veo-timeline-v1",
          supportedModes: ["video", "photo"],
          outputRatios: ["9:16", "16:9"],
          providerCapabilities: ["identity_anchor", "keyframe_video", "safe_fade"],
        },
      });
      const videoPub = await callApi(
        "POST",
        "/v1/editor/templates/video-reel/versions/1/publish",
        {
          token: TOKENS.adminReviewer2,
          stepUp: true,
          idem: "idem-pub-video-v1",
          body: {
            ticketId: "TMPL-PUB-002",
            reason: "Approved video timeline template",
            confirmSixGatesPassed: true,
          },
        },
      );
      assert.equal(videoPub.status, 200);

      // Cross-tenant FORCE RLS check: Tenant B sees 0 templates from Tenant A
      const tenantBTemplates = await callApi("GET", "/v1/editor/templates", {
        token: TOKENS.consumerB,
      });
      assert.equal(tenantBTemplates.status, 200);
      assert.equal(tenantBTemplates.json.data.count, 0);

      // 3. B08-R03 & B08-R04: All 5 modes (photo, grid, card, family_scene, video), versioned drafts, fictional tags
      for (const mode of ["photo", "grid", "card"] ) {
        const res = await callApi("POST", "/v1/editor/compositions", {
          idem: `idem-mode-${mode}`,
          body: {
            draftId: `draft-${mode}-001`,
            sourceAssetId: soloAsset,
            kind: mode,
            templateId: "heritage-album",
            templateVersion: 1,
            outputRatio: "4:5",
            currentAge: 31,
            participantIds: [consumerA],
            visualStyle: "editorial-warm",
            relationshipScene: "solo-journey",
            layoutPreset: `${mode}-layout`,
            content: "艺术化人生节点画面。",
          },
        });
        assert.equal(res.status, 201, JSON.stringify(res.json));
        assert.equal(res.json.data.version, 1);
        assert.equal(res.json.data.ageNodes.includes(31), true);
      }

      const familyRes = await callApi("POST", "/v1/editor/compositions", {
        idem: "idem-mode-family-v1",
        body: {
          draftId: "draft-family-001",
          sourceAssetId: familyAsset2,
          kind: "family_scene",
          templateId: "heritage-album",
          templateVersion: 1,
          outputRatio: "1:1",
          currentAge: 34,
          participantIds: [consumerA, partnerFriend1],
          visualStyle: "warm-studio",
          relationshipScene: "two-person-reunion",
          layoutPreset: "duo-frame",
          content: "双人家庭纪念虚构职业故事。",
          fictionalScenarios: [
            {
              category: "career",
              summary: "一起在山间开设陶艺工作室的艺术想象",
              fictionalDisclosure: "虚构情景：仅作艺术创意展示，非真实职业预测",
              isFictionalScenario: true,
            },
          ],
        },
      });
      assert.equal(familyRes.status, 201);

      const videoV1 = await callApi("POST", "/v1/editor/compositions", {
        idem: "idem-mode-video-v1",
        body: {
          draftId: "draft-video-001",
          sourceAssetId: soloAsset,
          kind: "video",
          templateId: "video-reel",
          templateVersion: 1,
          outputRatio: "9:16",
          currentAge: 27,
          participantIds: [consumerA],
          visualStyle: "cinematic",
          relationshipScene: "solo-reel",
          layoutPreset: "reel-9x16",
          content: "竖屏艺术过渡短片第一版。",
        },
      });
      assert.equal(videoV1.status, 201);
      assert.equal(videoV1.json.data.version, 1);

      const videoV2 = await callApi("POST", "/v1/editor/compositions", {
        idem: "idem-mode-video-v2",
        body: {
          draftId: "draft-video-001",
          sourceAssetId: soloAsset,
          kind: "video",
          templateId: "video-reel",
          templateVersion: 1,
          outputRatio: "16:9",
          currentAge: 27,
          agePreset: "custom",
          ageNodes: [5, 18, 27, 55, 85],
          participantIds: [consumerA],
          visualStyle: "cinematic-wide",
          relationshipScene: "solo-reel",
          layoutPreset: "reel-16x9",
          content: "横屏艺术过渡短片第二版。",
        },
      });
      assert.equal(videoV2.status, 200);
      assert.equal(videoV2.json.data.version, 2);

      // Cross-account read blocked with 403
      const otherConsumerRead = await callApi("GET", "/v1/editor/compositions/draft-video-001", {
        token: TOKENS.consumerA2,
      });
      assert.equal(otherConsumerRead.status, 403);

      // Predictive health/lifespan claim blocked
      const predictiveBlocked = await callApi("POST", "/v1/editor/compositions", {
        idem: "idem-predictive-blocked",
        body: {
          draftId: "draft-bad-predict",
          sourceAssetId: soloAsset,
          kind: "card",
          templateId: "heritage-album",
          templateVersion: 1,
          outputRatio: "1:1",
          currentAge: 31,
          participantIds: [consumerA],
          visualStyle: "classic",
          relationshipScene: "solo",
          layoutPreset: "card-1",
          content: "AI 预测你的真实寿命必然达到 99 岁。",
        },
      });
      assert.equal(predictiveBlocked.status, 409);
      assert.equal(predictiveBlocked.json.error.code, "PROCESSING_RESTRICTED");

      // 4. Deterministic constraint #2: Minor default private + anti-adultification/sexualization/inappropriate-occupation
      const minorOk = await callApi("POST", "/v1/editor/compositions", {
        token: TOKENS.guardianA,
        idem: "idem-minor-safe",
        body: {
          draftId: "draft-minor-001",
          sourceAssetId: minorAsset,
          kind: "photo",
          templateId: "heritage-album",
          templateVersion: 1,
          outputRatio: "1:1",
          currentAge: 9,
          participantIds: [childParticipant],
          visualStyle: "storybook",
          relationshipScene: "childhood-growth",
          layoutPreset: "portrait",
          content: "儿童校园成长纪念示意画册。",
        },
      });
      assert.equal(minorOk.status, 201);
      assert.equal(minorOk.json.data.containsMinor, true);
      assert.equal(minorOk.json.data.visibility, "private");

      const minorPublicBlocked = await callApi("POST", "/v1/editor/compositions", {
        token: TOKENS.guardianA,
        idem: "idem-minor-public-blocked",
        body: {
          draftId: "draft-minor-public",
          sourceAssetId: minorAsset,
          kind: "photo",
          templateId: "heritage-album",
          templateVersion: 1,
          outputRatio: "1:1",
          currentAge: 9,
          visibility: "public",
          participantIds: [childParticipant],
          visualStyle: "storybook",
          relationshipScene: "growth",
          layoutPreset: "portrait",
          content: "公开可见性应被拦截。",
        },
      });
      assert.equal(minorPublicBlocked.status, 409);
      assert.equal(minorPublicBlocked.json.error.code, "PROCESSING_RESTRICTED");
      assert.match(minorPublicBlocked.json.error.message, /MINOR_PRIVATE_ONLY/);

      const minorAdultifiedBlocked = await callApi("POST", "/v1/editor/compositions", {
        token: TOKENS.guardianA,
        idem: "idem-minor-adultified-blocked",
        body: {
          draftId: "draft-minor-unsafe",
          sourceAssetId: minorAsset,
          kind: "photo",
          templateId: "heritage-album",
          templateVersion: 1,
          outputRatio: "1:1",
          currentAge: 10,
          participantIds: [childParticipant],
          visualStyle: "glamour",
          relationshipScene: "growth",
          layoutPreset: "portrait",
          content: "成人化性感造型或赌场博彩夜总会职业情景。",
        },
      });
      assert.equal(minorAdultifiedBlocked.status, 409);
      assert.equal(minorAdultifiedBlocked.json.error.code, "PROCESSING_RESTRICTED");
      assert.match(minorAdultifiedBlocked.json.error.message, /MINOR_SAFETY_BLOCKED/);

      // 5. Negative Case #2 (输入人数超出模板上限: 3 > max 2) & Negative Case #3 (供应商不支持某比例: 21:9)
      const participantOverflow = await callApi("POST", "/v1/editor/compositions", {
        idem: "idem-participant-overflow",
        body: {
          draftId: "draft-overflow",
          sourceAssetId: familyAsset3,
          kind: "family_scene",
          templateId: "heritage-album",
          templateVersion: 1,
          outputRatio: "1:1",
          currentAge: 31,
          participantIds: [consumerA, partnerFriend1, partnerFriend2],
          visualStyle: "studio",
          relationshipScene: "group",
          layoutPreset: "group-3",
          content: "超出人数上限测试。",
        },
      });
      assert.equal(participantOverflow.status, 422);
      assert.match(participantOverflow.json.error.message, /PARTICIPANT_COUNT_EXCEEDED/);

      const unsupportedRatio = await callApi("POST", "/v1/editor/compositions", {
        idem: "idem-unsupported-ratio",
        body: {
          draftId: "draft-bad-ratio",
          sourceAssetId: soloAsset,
          kind: "photo",
          templateId: "heritage-album",
          templateVersion: 1,
          outputRatio: "21:9",
          currentAge: 31,
          participantIds: [consumerA],
          visualStyle: "studio",
          relationshipScene: "solo",
          layoutPreset: "ultra-wide",
          content: "供应商不支持比例测试。",
        },
      });
      assert.equal(unsupportedRatio.status, 409);
      assert.equal(unsupportedRatio.json.error.code, "PROCESSING_RESTRICTED");
      assert.match(unsupportedRatio.json.error.message, /UNSUPPORTED_PROVIDER_ASPECT_RATIO/);

      // 6. Deterministic constraint #3 (模板版本发布后不可静默改写已购买订单) & Negative Case #1 (模板被下架但草稿仍引用)
      const pinRes = await callApi("POST", "/v1/editor/orders/pin-template", {
        idem: "idem-pin-order-001",
        body: {
          orderId: "order-b08-paid-001",
          templateId: "heritage-album",
          templateVersion: 1,
        },
      });
      assert.equal(pinRes.status, 201);
      const pinnedSha = pinRes.json.data.templateSha256;

      // Stage & publish heritage-album@v2 (removing 4:5 ratio) and delist heritage-album@v1
      await callApi("POST", "/v1/editor/templates", {
        token: TOKENS.adminReviewer1,
        stepUp: true,
        idem: "idem-stage-heritage-v2",
        body: {
          ...baseTemplatePayload,
          version: 2,
          outputRatios: ["1:1"],
        },
      });
      const pubV2 = await callApi(
        "POST",
        "/v1/editor/templates/heritage-album/versions/2/publish",
        {
          token: TOKENS.adminReviewer2,
          stepUp: true,
          idem: "idem-pub-heritage-v2",
          body: {
            ticketId: "TMPL-PUB-V2",
            reason: "Published v2 with 1:1 only",
            confirmSixGatesPassed: true,
          },
        },
      );
      assert.equal(pubV2.status, 200);

      const delistV1 = await callApi(
        "POST",
        "/v1/editor/templates/heritage-album/versions/1/delist",
        {
          token: TOKENS.adminReviewer1,
          stepUp: true,
          idem: "idem-delist-heritage-v1",
          body: {
            ticketId: "TMPL-DELIST-V1",
            reason: "Retire v1 for new unpurchased drafts",
          },
        },
      );
      assert.equal(delistV1.status, 200);
      assert.equal(delistV1.json.data.status, "delisted");

      // Negative Case #1: Unpurchased draft 'draft-photo-001' still references delisted heritage-album@v1 -> preview & edit blocked!
      const delistedPreviewBlocked = await callApi(
        "GET",
        "/v1/editor/compositions/draft-photo-001/preview-manifest",
      );
      assert.equal(delistedPreviewBlocked.status, 409);
      assert.equal(delistedPreviewBlocked.json.error.code, "PROCESSING_RESTRICTED");
      assert.match(delistedPreviewBlocked.json.error.message, /TEMPLATE_DELISTED/);

      // Purchased order order-b08-paid-001 CANNOT be silently rewritten to v2, and CAN still compose & preview with pinned v1 (4:5)!
      const silentRewriteOrderBlocked = await callApi("POST", "/v1/editor/orders/pin-template", {
        idem: "idem-pin-rewrite-attempt",
        body: {
          orderId: "order-b08-paid-001",
          templateId: "heritage-album",
          templateVersion: 2,
        },
      });
      assert.equal(silentRewriteOrderBlocked.status, 409);
      assert.match(silentRewriteOrderBlocked.json.error.message, /ORDER_TEMPLATE_VERSION_IMMUTABLE/);

      const paidOrderCompose = await callApi("POST", "/v1/editor/compositions", {
        idem: "idem-paid-order-draft-v1",
        body: {
          draftId: "draft-paid-order-001",
          sourceAssetId: soloAsset,
          kind: "card",
          templateId: "heritage-album",
          templateVersion: 1,
          pinnedOrderId: "order-b08-paid-001",
          outputRatio: "4:5",
          currentAge: 31,
          participantIds: [consumerA],
          visualStyle: "classic",
          relationshipScene: "solo",
          layoutPreset: "card-4x5",
          content: "已购订单继续使用锁定的 v1 4:5 模板。",
        },
      });
      assert.equal(paidOrderCompose.status, 201);

      // 7. Restart server + reconnect PG17 runtime -> prove durable resume & preview manifest + B04 consent withdrawal block!
      server.close();
      await runtime.close();

      runtime = await connectRuntime("ltm-b08-pg17-restarted");
      server = startApi(runtime);
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      baseUrl = `http://127.0.0.1:${server.address().port}`;

      const resumedVideo = await callApi("GET", "/v1/editor/compositions/draft-video-001");
      assert.equal(resumedVideo.status, 200);
      assert.equal(resumedVideo.json.data.version, 2);
      assert.equal(resumedVideo.json.data.outputRatio, "16:9");

      const versionsList = await callApi("GET", "/v1/editor/compositions/draft-video-001/versions");
      assert.equal(versionsList.status, 200);
      assert.equal(versionsList.json.data.versions.length, 2);

      const paidPreview = await callApi(
        "GET",
        "/v1/editor/compositions/draft-paid-order-001/preview-manifest",
      );
      assert.equal(paidPreview.status, 200);
      assert.equal(paidPreview.json.data.outputRatio, "4:5");
      assert.match(paidPreview.json.data.manifestSha256, /^[a-f0-9]{64}$/);
      assert.ok(pinnedSha.length === 64);

      // Withdraw B04 consent for soloAsset -> preview-manifest immediately fails closed with CONSENT_REQUIRED!
      const soloAssetConsent = soloConsents.find((c) =>
        JSON.stringify(c.scope).includes(soloAsset),
      );
      assert.ok(soloAssetConsent);
      await runtime.withdrawConsent(
        {
          actorId: consumerA,
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: "b08-withdraw-solo-consent",
        },
        {
          consentId: soloAssetConsent.id,
          expectedVersion: soloAssetConsent.version,
          reason: "User withdrew consent before generation",
          idempotencyKey: "idem-withdraw-solo-b08",
        },
      );

      const previewAfterWithdraw = await callApi(
        "GET",
        "/v1/editor/compositions/draft-paid-order-001/preview-manifest",
      );
      assert.equal(previewAfterWithdraw.status, 409);
      assert.ok(
        ["CONSENT_REQUIRED", "CONSENT_WITHDRAWN"].includes(previewAfterWithdraw.json.error.code),
      );
    } finally {
      if (server) server.close();
      await runtime.close();
    }
  },
);
