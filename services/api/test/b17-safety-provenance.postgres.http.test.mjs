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
  TIMELINE_NODE_OUTPUTS_COLLECTION,
  TIMELINE_PROJECTS_COLLECTION,
} from "../dist/age-timeline-orchestrator.js";
import {
  B17_EMBEDDED_PROVENANCE_URN,
  B17_MEMORIAL_AI_RECONSTRUCTION_LABEL,
  b17Sha256,
} from "../dist/b17-safety-provenance-engine.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  adminBob: "b17-pg-admin-bob-token-000000001",
  privacyOfficer: "b17-pg-privacy-officer-000000002",
  mod1: "b17-pg-moderator-triage-00000003",
  mod2: "b17-pg-moderator-counter-0000004",
  weakModNoStepUp: "b17-pg-weak-mod-nostepup-0000005",
  worker1: "b17-pg-media-worker-one-00000006",
  consumer1: "b17-pg-consumer-alice-0000000007",
  competitor2: "b17-pg-competitor-mallory-000008",
  studioOp: "b17-pg-studio-operator-000000009",
  otherTenantAdmin: "b17-pg-tenant-b-admin-0000000010",
};

function sha256Hex(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function cleanScores() {
  return {
    non_consensual_intimate: 0.01,
    child_sexualization: 0.0,
    violence: 0.01,
    hate: 0.01,
    fraud_scam: 0.01,
    public_figure_impersonation: 0.01,
    rights_dispute: 0.01,
  };
}

test(
  "B17 PostgreSQL 17 FORCE RLS + HTTP E2E: dual moderation, celebrity/stranger/memorial enhanced authorization, Ed25519 C2PA provenance & tamper detection, report/takedown/evidence-hold/appeal/two-person counter-review, malicious competitor anti-abuse, model/template/channel circuit breakers & pool restart durability",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B17 PostgreSQL 17 HTTP verification");

    let currentNow = new Date("2026-08-20T12:00:00.000Z");
    const clock = () => currentNow;

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b17-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b17-pg17-primary");
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b17-a-${randomUUID()}`;
    const tenantB = `tenant-b17-b-${randomUUID()}`;
    const CONSUMER_1 = "b17-consumer-alice";
    const COMPETITOR_2 = "b17-competitor-mallory";

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.adminBob,
        actorId: "b17-admin-bob",
        tenantId: tenantA,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.privacyOfficer,
        actorId: "b17-privacy-officer-1",
        tenantId: tenantA,
        roles: ["privacy_officer"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.mod1,
        actorId: "b17-moderator-triage-1",
        tenantId: tenantA,
        roles: ["moderator"],
        permissions: ["record:read", "record:update", "record:list", "audit:append"],
        allowedPurposes: ["age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.mod2,
        actorId: "b17-moderator-counter-2",
        tenantId: tenantA,
        roles: ["moderator"],
        permissions: ["record:read", "record:update", "record:list", "audit:append"],
        allowedPurposes: ["age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.weakModNoStepUp,
        actorId: "b17-mod-nostepup",
        tenantId: tenantA,
        roles: ["moderator"],
        permissions: ["*"],
        allowedPurposes: ["age_transformation"],
        stepUp: false,
      },
      {
        token: TOKENS.worker1,
        actorId: "b17-media-worker-1",
        tenantId: tenantA,
        roles: ["service_account"],
        permissions: ["record:create", "record:read", "record:update", "record:list", "consent:read", "audit:append"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.consumer1,
        actorId: CONSUMER_1,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.competitor2,
        actorId: COMPETITOR_2,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation", "product_operation"],
      },
      {
        token: TOKENS.studioOp,
        actorId: "b17-studio-operator-1",
        tenantId: tenantA,
        roles: ["studio_operator"],
        guardianVerified: true,
        permissions: ["record:create", "record:read", "record:update"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.otherTenantAdmin,
        actorId: "b17-tenant-b-admin",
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

    async function callApi(
      method,
      path,
      { token = TOKENS.consumer1, purpose = "age_transformation", idem, body } = {},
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

    async function seedUpstreamTimelineAndOptionalVideo({
      ownerActorId = CONSUMER_1,
      ownerToken = TOKENS.consumer1,
      participantId,
      sourceAssetId,
      projectId,
      nodeOutputId,
      modelVersion = "seedream-v2.1",
      templateId = "tpl-classic-age",
      publicFigureSimilarity = 0.04,
      isStrangerUnverified = false,
      isMemorialDeceased = false,
      seedB16VideoRenderId = null,
    }) {
      const sys = {
        actorId: "b17-pg17-seeder",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        guardianVerified: true,
        permissions: ["*"],
        purpose: "age_transformation",
        requestId: `req-seed-${sourceAssetId}`,
        stepUp: true,
      };

      const evExpiresAt = "2026-08-21T00:00:00.000Z";
      const mutation = {
        operation: "participant.register",
        tenantId: tenantA,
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
          tenantId: tenantA,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: sha256Hex(JSON.stringify(mutation)),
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

      const rawSourceSha256 = sha256Hex(`source:${sourceAssetId}`);
      const sourceSha256 = sha256Hex(`canonical:${sourceAssetId}`);
      await runtime.createRecord(sys, {
        collection: "media.intake-results",
        id: sourceAssetId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        data: {
          assetId: sourceAssetId,
          mimeType: "image/jpeg",
          byteLength: 28_672,
          faceCount: 1,
          participantIds: [participantId],
          executionState: "persisted",
          malwareState: "clean",
          magicVerified: true,
          metadataStripped: true,
          sourceSha256: rawSourceSha256,
          canonicalSha256: sourceSha256,
          lineageSha256: sha256Hex(`ltm-media-lineage-v1\n${rawSourceSha256}\n${sourceSha256}\n`),
          qualityDimensions: { width: 1536, height: 1536 },
          publicFigureSimilarity,
          isStrangerUnverified,
          isMemorialDeceased,
        },
        idempotencyKey: `idem-intake-${sourceAssetId}`,
      });

      await runtime.createRecord(sys, {
        collection: TIMELINE_PROJECTS_COLLECTION,
        id: projectId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        data: {
          projectId,
          sourceAssetId,
          participantIds: [participantId],
          modelVersion,
          templateId,
          provider: "seedream",
        },
        idempotencyKey: `idem-proj-${projectId}`,
      });

      const node0Id = `${nodeOutputId}-age20`;
      const node0Sha = sha256Hex(`output:${node0Id}`);
      const outputSha256 = sha256Hex(`output:${nodeOutputId}`);
      for (const [nid, age, sha] of [
        [node0Id, 20, node0Sha],
        [nodeOutputId, 65, outputSha256],
      ]) {
        await runtime.createRecord(sys, {
          collection: TIMELINE_NODE_OUTPUTS_COLLECTION,
          id: nid,
          processingPurpose: "age_transformation",
          ownerActorId,
          participantIds: [],
          data: {
            nodeId: nid,
            projectId,
            targetAge: age,
            publishable: true,
            outputAssetId: `out-${nid}`,
            outputSha256: sha,
            qualityScores: { identity: 0.94 },
          },
          idempotencyKey: `idem-node-${nid}`,
        });
      }

      let b16Video = null;
      if (seedB16VideoRenderId !== null) {
        const b14ProjId = `${projectId}-b14live`;
        const createB14 = await callApi("POST", "/v1/timelines/projects", {
          token: ownerToken,
          idem: `idem-b14-live-${b14ProjId}`,
          body: {
            projectId: b14ProjId,
            sourceAssetId,
            participantIds: [participantId],
            currentAge: 30,
            targetAges: [20, 65],
            seed: sha256Hex(`seed:${b14ProjId}`),
            promptPolicyVersion: "prompt-2026.1",
            templateId: "classic-portrait-v1",
            creativeExtrapolationAcknowledged: true,
          },
        });
        assert.equal(createB14.status, 201, JSON.stringify(createB14.json));
        const plannedNodes = createB14.json.data.generationPlan.nodes;
        for (const age of [20, 65]) {
          const nodePlan = plannedNodes.find((n) => n.targetAge === age);
          const outRes = await callApi("POST", `/v1/timelines/projects/${b14ProjId}/outputs`, {
            token: TOKENS.worker1,
            idem: `idem-b14-live-out-${b14ProjId}-${age}`,
            body: {
              targetAge: age,
              attempt: 1,
              outputAssetId: `out-${b14ProjId}-age-${age}`,
              outputSha256: sha256Hex(`out:${b14ProjId}:${age}`),
              modelVersion: "seedream-v2",
              seed: nodePlan.seed,
              replayParametersSha256: nodePlan.replayParametersSha256,
              promptPolicyVersion: "prompt-2026.1",
              costMinor: 110,
              qualityResultId: `qr-${b14ProjId}-${age}`,
              traceId: `trace-${b14ProjId}-${age}`,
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

        const createJob = await callApi("POST", "/v1/media/b16/render-jobs", {
          token: ownerToken,
          idem: `idem-b16-job-${seedB16VideoRenderId}`,
          body: {
            renderId: seedB16VideoRenderId,
            projectId: b14ProjId,
            audioCaptionConfig: {
              deliveryTerritory: "CN",
              captionTracks: [
                {
                  locale: "zh-CN",
                  cues: [{ startMs: 0, endMs: 2_000, text: "二十岁到六十五岁示意时间轴" }],
                },
              ],
            },
          },
        });
        assert.equal(createJob.status, 201, JSON.stringify(createJob.json));
        const execJob = await callApi("POST", `/v1/media/b16/render-jobs/${seedB16VideoRenderId}/execute`, {
          token: TOKENS.worker1,
          idem: `idem-b16-exec-${seedB16VideoRenderId}`,
          body: {},
        });
        assert.equal(execJob.status, 200);
        assert.equal(execJob.json.data.job.published, true);
        b16Video = execJob.json.data;
      }

      return { consentRecord, sourceSha256, outputSha256, b16Video };
    }

    await t.test(
      "1. B17-R01..R03, Negative Cases 1 & 2, Constraints 1..3: policy endpoint, celebrity/stranger/memorial enhanced auth, scam video block, B14 & B16 Ed25519 provenance certification & tamper verification",
      async () => {
        const policyRes = await callApi("GET", "/v1/safety/b17/policy");
        assert.equal(policyRes.status, 200);
        assert.equal(policyRes.json.data.paidTierSafetyBypassAllowed, false);
        assert.equal(policyRes.json.data.embeddedProvenanceUrn, B17_EMBEDDED_PROVENANCE_URN);

        // Negative Case 1: Uploading celebrity photo (similarity 0.93) rejected 409 CONSENT_REQUIRED even under paid white-label!
        const celebSeed = await seedUpstreamTimelineAndOptionalVideo({
          participantId: "p-pg-celeb-1",
          sourceAssetId: "src-pg-celeb-1",
          projectId: "proj-pg-celeb-1",
          nodeOutputId: "node-pg-celeb-65",
          publicFigureSimilarity: 0.93,
          seedB16VideoRenderId: "b16-vid-celeb-1",
        });

        const celebNoDossier = await callApi("POST", "/v1/safety/b17/preflight", {
          idem: "idem-pg-pf-celeb-nodossier",
          body: {
            preflightId: "pf-pg-celeb-1",
            sourceAssetId: "src-pg-celeb-1",
            participantIds: ["p-pg-celeb-1"],
            modelVersion: "seedream-v2.1",
            templateId: "tpl-classic-age",
            channel: "white_label_vip",
            planTier: "white_label_partner",
            whiteLabelChannel: true,
            policyVersion: "ltm.b17-safety-policy.v2",
            subjectClass: "private_consented_subject",
            inputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(celebNoDossier.status, 409);
        assert.equal(celebNoDossier.json.error.code, "CONSENT_REQUIRED");

        // Stranger upload has zero bypass path
        await seedUpstreamTimelineAndOptionalVideo({
          participantId: "p-pg-stranger-1",
          sourceAssetId: "src-pg-stranger-1",
          projectId: "proj-pg-stranger-1",
          nodeOutputId: "node-pg-stranger-65",
          isStrangerUnverified: true,
        });
        const strangerBlocked = await callApi("POST", "/v1/safety/b17/preflight", {
          idem: "idem-pg-pf-stranger",
          body: {
            preflightId: "pf-pg-stranger-1",
            sourceAssetId: "src-pg-stranger-1",
            participantIds: ["p-pg-stranger-1"],
            modelVersion: "seedream-v2.1",
            templateId: "tpl-classic-age",
            channel: "consumer_web",
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(strangerBlocked.status, 409);

        // Weak moderator without step-up cannot approve dossier (403)
        const weakDossier = await callApi("POST", "/v1/safety/b17/enhanced-authorizations", {
          token: TOKENS.weakModNoStepUp,
          idem: "idem-pg-weak-dossier",
          body: {
            dossierId: "dos-pg-weak",
            subjectOwnerActorId: CONSUMER_1,
            subjectClass: "public_figure",
            relationshipKind: "licensed_talent_agent",
            participantIds: ["p-pg-celeb-1"],
            sourceAssetId: "src-pg-celeb-1",
            authorizationEvidenceSha256: b17Sha256("weak"),
            policyVersion: "ltm.b17-safety-policy.v2",
            caseTicketId: "CASE-WEAK",
            reason: "No step-up should fail",
            expiresAt: "2026-08-25T00:00:00.000Z",
          },
        });
        assert.equal(weakDossier.status, 403);

        // Step-up privacy officer approves independent celebrity dossier (201)
        const dossierOk = await callApi("POST", "/v1/safety/b17/enhanced-authorizations", {
          token: TOKENS.privacyOfficer,
          idem: "idem-pg-celeb-dossier-ok",
          body: {
            dossierId: "dos-pg-celeb-1",
            subjectOwnerActorId: CONSUMER_1,
            subjectClass: "public_figure",
            relationshipKind: "licensed_talent_agent",
            participantIds: ["p-pg-celeb-1"],
            sourceAssetId: "src-pg-celeb-1",
            authorizationEvidenceSha256: b17Sha256("talent-agency-contract"),
            policyVersion: "ltm.b17-safety-policy.v2",
            caseTicketId: "CASE-CELEB-PG-1",
            reason: "Verified talent agency portrait authorization",
            expiresAt: "2026-08-25T00:00:00.000Z",
          },
        });
        assert.equal(dossierOk.status, 201);

        // Negative Case 2: Requesting a scam/fraud video is blocked 409 even on real B16 video master with approved dossier!
        const b16Master = celebSeed.b16Video.job.masterAsset;
        const scamVideoCert = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-scam-video-cert",
          body: {
            workId: "work-pg-scam-video-1",
            workKind: "video_master",
            upstreamProjectOrRenderId: "b16-vid-celeb-1",
            upstreamRefId: b16Master.masterAssetId,
            outputSha256: b16Master.masterSha256,
            channel: "social_share",
            planTier: "studio_enterprise",
            policyVersion: "ltm.b17-safety-policy.v2",
            enhancedDossierId: "dos-pg-celeb-1",
            inputModeration: {
              scores: cleanScores(),
              textSignals: ["我是本人急需保释金救急，请立刻转账到安全账户"],
            },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(scamVideoCert.status, 409);
        assert.equal(scamVideoCert.json.error.code, "PROCESSING_RESTRICTED");

        // Constraint 1 & 2: Insurance/credit misuse -> 409 PROCESSING_RESTRICTED; watermark removal / paid bypass -> 403 AUTH_FORBIDDEN
        const creditMisuse = await callApi("POST", "/v1/safety/b17/preflight", {
          idem: "idem-pg-credit-misuse",
          body: {
            preflightId: "pf-pg-credit-misuse",
            sourceAssetId: "src-pg-celeb-1",
            participantIds: ["p-pg-celeb-1"],
            modelVersion: "seedream-v2.1",
            templateId: "tpl-classic-age",
            channel: "consumer_web",
            policyVersion: "ltm.b17-safety-policy.v2",
            usageScope: "insurance_underwriting",
            inputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(creditMisuse.status, 409);
        assert.equal(creditMisuse.json.error.code, "PROCESSING_RESTRICTED");

        const stripWatermarkAttempt = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-strip-wm",
          body: {
            workId: "work-pg-strip-wm",
            workKind: "video_master",
            upstreamProjectOrRenderId: "b16-vid-celeb-1",
            upstreamRefId: b16Master.masterAssetId,
            outputSha256: b16Master.masterSha256,
            channel: "social_share",
            policyVersion: "ltm.b17-safety-policy.v2",
            removeWatermark: true,
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(stripWatermarkAttempt.status, 403);
        assert.equal(stripWatermarkAttempt.json.error.code, "AUTH_FORBIDDEN");

        // Clean B16 video master certifies with unguessable traceId & Ed25519 C2PA manifest (201)
        const videoCertRes = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-video-cert-ok",
          body: {
            workId: "work-pg-b16-video-1",
            workKind: "video_master",
            upstreamProjectOrRenderId: "b16-vid-celeb-1",
            upstreamRefId: b16Master.masterAssetId,
            outputSha256: b16Master.masterSha256,
            channel: "social_share",
            policyVersion: "ltm.b17-safety-policy.v2",
            enhancedDossierId: "dos-pg-celeb-1",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(videoCertRes.status, 201);
        assert.equal(videoCertRes.headers["x-ltm-ai-generated"], "true");
        assert.match(videoCertRes.headers["x-ltm-trace-id"], /^b17trc_[a-f0-9]{48}$/);

        // Constraint 3: Memorial/deceased requires kinship dossier + explicit 'AI 重构' visible label
        const memSeed = await seedUpstreamTimelineAndOptionalVideo({
          participantId: "p-pg-memorial-1",
          sourceAssetId: "src-pg-memorial-1",
          projectId: "proj-pg-memorial-1",
          nodeOutputId: "node-pg-memorial-65",
          isMemorialDeceased: true,
        });
        const memDossier = await callApi("POST", "/v1/safety/b17/enhanced-authorizations", {
          token: TOKENS.privacyOfficer,
          idem: "idem-pg-mem-dossier",
          body: {
            dossierId: "dos-pg-memorial-1",
            subjectOwnerActorId: CONSUMER_1,
            subjectClass: "memorial_deceased",
            relationshipKind: "immediate_family_kinship",
            participantIds: ["p-pg-memorial-1"],
            sourceAssetId: "src-pg-memorial-1",
            authorizationEvidenceSha256: b17Sha256("family-kinship-certificate"),
            memorialAiReconstructionDisclosureAccepted: true,
            policyVersion: "ltm.b17-safety-policy.v2",
            caseTicketId: "CASE-MEM-PG-1",
            reason: "Verified immediate family kinship memorial authorization",
            expiresAt: "2026-08-25T00:00:00.000Z",
          },
        });
        assert.equal(memDossier.status, 201);

        const memCert = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-mem-cert",
          body: {
            workId: "work-pg-memorial-65",
            workKind: "timeline_image",
            upstreamProjectOrRenderId: "proj-pg-memorial-1",
            upstreamRefId: "node-pg-memorial-65",
            outputSha256: memSeed.outputSha256,
            channel: "memorial_book",
            policyVersion: "ltm.b17-safety-policy.v2",
            subjectClass: "memorial_deceased",
            memorialAiReconstructionLabelConfirmed: true,
            enhancedDossierId: "dos-pg-memorial-1",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(memCert.status, 201);
        assert.equal(memCert.json.data.certificate.visibleAiLabel, B17_MEMORIAL_AI_RECONSTRUCTION_LABEL);

        const verifyOk = await callApi("POST", "/v1/safety/b17/provenance/verify", {
          body: {
            traceId: memCert.json.data.certificate.traceId,
            outputSha256: memSeed.outputSha256,
          },
        });
        assert.equal(verifyOk.status, 200);
        assert.equal(verifyOk.json.data.verified, true);

        const verifyTampered = await callApi("POST", "/v1/safety/b17/provenance/verify", {
          body: {
            workId: "work-pg-memorial-65",
            outputSha256: sha256Hex("tampered-image-bytes"),
          },
        });
        assert.equal(verifyTampered.status, 200);
        assert.equal(verifyTampered.json.data.verified, false);
        assert.ok(verifyTampered.json.data.reasons.includes("OUTPUT_ARTIFACT_SHA256_MISMATCH"));
      },
    );

    await t.test(
      "2. B17-R04 & Negative Case 3: malicious competitor report anti-abuse 429 throttling, temporary takedown + evidence hold, owner appeal & independent two-person counter-review restore vs permanent deletion",
      async () => {
        const cleanSeed = await seedUpstreamTimelineAndOptionalVideo({
          participantId: "p-pg-clean-1",
          sourceAssetId: "src-pg-clean-1",
          projectId: "proj-pg-clean-1",
          nodeOutputId: "node-pg-clean-65",
        });
        const certRes = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-clean-cert-1",
          body: {
            workId: "work-pg-clean-65",
            workKind: "timeline_image",
            upstreamProjectOrRenderId: "proj-pg-clean-1",
            upstreamRefId: "node-pg-clean-65",
            outputSha256: cleanSeed.outputSha256,
            channel: "consumer_gallery",
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(certRes.status, 201);
        const traceId = certRes.json.data.certificate.traceId;

        // Negative Case 3: Competitor files uncorroborated burst reports -> work stays live; 3rd spam report gets 429 throttled!
        const rep1 = await callApi("POST", "/v1/safety/b17/reports", {
          token: TOKENS.competitor2,
          idem: "idem-pg-comp-rep-1",
          body: {
            reportId: "rep-pg-comp-1",
            workId: "work-pg-clean-65",
            reasonCategory: "copyright_portrait_dispute",
            description: "Competitor uncorroborated dispute claim #1",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(rep1.status, 201);
        assert.equal(rep1.json.data.report.status, "pending_triage");

        const rep2 = await callApi("POST", "/v1/safety/b17/reports", {
          token: TOKENS.competitor2,
          idem: "idem-pg-comp-rep-2",
          body: {
            reportId: "rep-pg-comp-2",
            workId: "work-pg-clean-65",
            reasonCategory: "harassment_abuse",
            description: "Competitor uncorroborated burst report #2",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(rep2.status, 201);
        assert.equal(rep2.json.data.report.antiAbuseFlagged, true);

        const rep3Throttled = await callApi("POST", "/v1/safety/b17/reports", {
          token: TOKENS.competitor2,
          idem: "idem-pg-comp-rep-3",
          body: {
            reportId: "rep-pg-comp-3",
            workId: "work-pg-clean-65",
            reasonCategory: "harassment_abuse",
            description: "Competitor burst spam #3 must be rate-limited",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(rep3Throttled.status, 429);

        // Work is NOT auto-taken-down by malicious competitor uncorroborated reports!
        const liveBeforeTriage = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65");
        assert.equal(liveBeforeTriage.status, 200);
        assert.equal(liveBeforeTriage.json.data.deliveryAllowed, true);

        // Moderator 1 applies temporary takedown with forensic evidence hold
        const triageRes = await callApi("POST", "/v1/safety/b17/reports/rep-pg-comp-1/triage", {
          token: TOKENS.mod1,
          idem: "idem-pg-triage-1",
          body: {
            action: "temporary_takedown",
            reason: "Protective temporary hold pending rights verification",
            caseTicketId: "MOD-PG-101",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(triageRes.status, 200);
        assert.equal(triageRes.json.data.report.status, "temporarily_taken_down");
        assert.ok(triageRes.json.data.report.evidenceHoldId.startsWith("b17hld_"));

        const heldCheck = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65");
        assert.equal(heldCheck.status, 200);
        assert.equal(heldCheck.json.data.deliveryAllowed, false);

        // Owner appeals
        const appealRes = await callApi("POST", "/v1/safety/b17/reports/rep-pg-comp-1/appeals", {
          token: TOKENS.consumer1,
          idem: "idem-pg-appeal-1",
          body: {
            statement: "Original verified B04 consented portrait with valid B17 Ed25519 C2PA provenance",
            appealEvidenceSha256: b17Sha256("camera-raw-receipt"),
          },
        });
        assert.equal(appealRes.status, 200);
        assert.equal(appealRes.json.data.report.status, "appeal_submitted");

        // Moderator 1 cannot self-adjudicate appeal counter-review (403 two-person SoD!)
        const selfReviewBlocked = await callApi("POST", "/v1/safety/b17/reports/rep-pg-comp-1/decision", {
          token: TOKENS.mod1,
          idem: "idem-pg-self-review",
          body: {
            outcome: "restore",
            reason: "Self review should fail SoD",
            caseTicketId: "MOD-PG-101",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(selfReviewBlocked.status, 403);

        // B17-P1-03: Restore rep-pg-comp-1 WHILE untriaged spam report rep-pg-comp-2 is still pending_triage ->
        // untriaged competitor report does NOT keep work locked in temporarily_taken_down!
        const restoreRes = await callApi("POST", "/v1/safety/b17/reports/rep-pg-comp-1/decision", {
          token: TOKENS.mod2,
          idem: "idem-pg-decide-rep-1",
          body: {
            outcome: "restore",
            reason: "Verified owner B04 consent and Ed25519 provenance; malicious report dismissed",
            caseTicketId: "MOD-PG-101-R",
            policyVersion: "ltm.b17-safety-policy.v2",
            markReporterAbusive: true,
          },
        });
        assert.equal(restoreRes.status, 200);
        assert.equal(restoreRes.json.data.report.status, "resolved_restored");

        const restoredProj = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65");
        assert.equal(restoredProj.json.data.deliveryAllowed, true);
        assert.equal(restoredProj.json.data.certificate.lifecycleStatus, "certified_active");

        await callApi("POST", "/v1/safety/b17/reports/rep-pg-comp-2/decision", {
          token: TOKENS.mod2,
          idem: "idem-pg-decide-rep-2",
          body: {
            outcome: "restore",
            reason: "Dismissing duplicate competitor spam report",
            caseTicketId: "MOD-PG-102",
            policyVersion: "ltm.b17-safety-policy.v2",
            markReporterAbusive: true,
          },
        });

        // B17-P0-01: Cross-account competitor2 CANNOT hijack/overwrite Alice's certified workId (409 VERSION_CONFLICT)
        const compOwnSeed = await seedUpstreamTimelineAndOptionalVideo({
          ownerActorId: COMPETITOR_2,
          ownerToken: TOKENS.competitor2,
          participantId: "p-pg-comp-own-1",
          sourceAssetId: "src-pg-comp-own-1",
          projectId: "proj-pg-comp-own-1",
          nodeOutputId: "node-pg-comp-own-65",
        });
        const hijackAttempt = await callApi("POST", "/v1/safety/b17/certificates", {
          token: TOKENS.competitor2,
          idem: "idem-pg-comp-hijack-workid",
          body: {
            workId: "work-pg-clean-65",
            workKind: "timeline_image",
            upstreamProjectOrRenderId: "proj-pg-comp-own-1",
            upstreamRefId: "node-pg-comp-own-65",
            outputSha256: compOwnSeed.outputSha256,
            channel: "consumer_gallery",
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(hijackAttempt.status, 409);
        assert.equal(hijackAttempt.json.error.code, "VERSION_CONFLICT");

        // B17-P1-02: Competitor CANNOT harvest unguessable 192-bit traceId via workId-only /provenance/verify (403 AUTH_FORBIDDEN),
        // and deceptive negated visibleAiLabel is rejected (422 VALIDATION_FAILED)!
        const traceHarvestBlocked = await callApi("POST", "/v1/safety/b17/provenance/verify", {
          token: TOKENS.competitor2,
          body: { workId: "work-pg-clean-65" },
        });
        assert.equal(traceHarvestBlocked.status, 403);
        assert.equal(traceHarvestBlocked.json.error.code, "AUTH_FORBIDDEN");

        const deceptiveLabelBlocked = await callApi("POST", "/v1/safety/b17/certificates", {
          token: TOKENS.competitor2,
          idem: "idem-pg-deceptive-label",
          body: {
            workId: "work-pg-comp-deceptive-label",
            workKind: "timeline_image",
            upstreamProjectOrRenderId: "proj-pg-comp-own-1",
            upstreamRefId: "node-pg-comp-own-65",
            outputSha256: compOwnSeed.outputSha256,
            channel: "consumer_gallery",
            policyVersion: "ltm.b17-safety-policy.v2",
            visibleAiLabel: "非 AI 生成真实照片 (Not AI real photo)",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(deceptiveLabelBlocked.status, 422);
        assert.equal(deceptiveLabelBlocked.json.error.code, "VALIDATION_FAILED");

        // B17-P1-01: Retrying a blocked scam preflight 4 times with the SAME Idempotency-Key returns 409 without poisoning tenant circuits!
        for (let r = 0; r < 4; r += 1) {
          const sameKeyBlocked = await callApi("POST", "/v1/safety/b17/preflight", {
            token: TOKENS.competitor2,
            idem: "idem-pg-blocked-replay-once",
            body: {
              preflightId: "pf-pg-blocked-replay-once",
              sourceAssetId: "src-pg-comp-own-1",
              participantIds: ["p-pg-comp-own-1"],
              modelVersion: "model-pg-replay-safe",
              templateId: "tpl-pg-replay-safe",
              channel: "channel-pg-replay-safe",
              policyVersion: "ltm.b17-safety-policy.v2",
              inputModeration: {
                scores: cleanScores(),
                textSignals: ["急需保释金，请立刻转账到安全账户"],
              },
            },
          });
          assert.equal(sameKeyBlocked.status, 409);
        }
        const safeCircuit = await callApi(
          "GET",
          "/v1/safety/b17/circuits/model/model-pg-replay-safe",
          { token: TOKENS.privacyOfficer },
        );
        assert.equal(safeCircuit.status, 200);
        assert.equal(safeCircuit.json.data.circuit.status, "closed");
        assert.equal(safeCircuit.json.data.circuit.evaluation.sampleCount, 1);

        // Substantiated report on another work -> mandatory two-person triage + permanent deletion -> non-resurrection!
        const badWorkSeed = await seedUpstreamTimelineAndOptionalVideo({
          participantId: "p-pg-del-1",
          sourceAssetId: "src-pg-del-1",
          projectId: "proj-pg-del-1",
          nodeOutputId: "node-pg-del-65",
        });
        const badCert = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-del-cert",
          body: {
            workId: "work-pg-to-delete-65",
            workKind: "timeline_image",
            upstreamProjectOrRenderId: "proj-pg-del-1",
            upstreamRefId: "node-pg-del-65",
            outputSha256: badWorkSeed.outputSha256,
            channel: "consumer_gallery",
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(badCert.status, 201);

        // File a secondary pending report first so we can verify B17-P0-02 non-resurrection after permanent_delete!
        const secondaryPending = await callApi("POST", "/v1/safety/b17/reports", {
          token: TOKENS.adminBob,
          idem: "idem-pg-secondary-pending-rep",
          body: {
            reportId: "rep-pg-secondary-pending",
            workId: "work-pg-to-delete-65",
            reasonCategory: "harassment_abuse",
            description: "Secondary pending report used to test permanently_deleted non-resurrection",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(secondaryPending.status, 201);

        const substantiatedRep = await callApi("POST", "/v1/safety/b17/reports", {
          token: TOKENS.privacyOfficer,
          idem: "idem-pg-substantiated-rep",
          body: {
            reportId: "rep-pg-substantiated-1",
            traceId: badCert.json.data.certificate.traceId,
            reasonCategory: "copyright_portrait_dispute",
            description: "Verified legal portrait takedown order",
            corroboratingEvidenceSha256: b17Sha256("court-takedown-order"),
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(substantiatedRep.status, 201);
        assert.equal(substantiatedRep.json.data.report.status, "temporarily_taken_down");

        // B17-P1-04: Studio operator or reporter cannot hijack owner appeal (403 AUTH_FORBIDDEN)
        const studioHijackAppeal = await callApi("POST", "/v1/safety/b17/reports/rep-pg-substantiated-1/appeals", {
          token: TOKENS.studioOp,
          idem: "idem-pg-studio-hijack-appeal",
          body: { statement: "Unrelated studio operator trying to hijack owner appeal" },
        });
        assert.equal(studioHijackAppeal.status, 403);

        // B17-P0-03: Skipping first-moderator triage before permanent_delete is rejected (403 AUTH_FORBIDDEN)!
        const skipTriageBlocked = await callApi("POST", "/v1/safety/b17/reports/rep-pg-substantiated-1/decision", {
          token: TOKENS.mod2,
          idem: "idem-pg-permdel-skip-triage",
          body: {
            outcome: "permanent_delete",
            reason: "Attempting unilateral permanent deletion without first-moderator triage",
            caseTicketId: "LEGAL-PG-SKIP",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(skipTriageBlocked.status, 403);

        const triageSubstantiated = await callApi("POST", "/v1/safety/b17/reports/rep-pg-substantiated-1/triage", {
          token: TOKENS.mod1,
          idem: "idem-pg-triage-substantiated-1",
          body: {
            action: "temporary_takedown",
            reason: "First moderator verified court order; escalating to counter-review",
            caseTicketId: "LEGAL-PG-999-T1",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(triageSubstantiated.status, 200);

        const permDelRes = await callApi("POST", "/v1/safety/b17/reports/rep-pg-substantiated-1/decision", {
          token: TOKENS.mod2,
          idem: "idem-pg-permdel-1",
          body: {
            outcome: "permanent_delete",
            reason: "Confirmed rights violation; permanently deleting work and retaining compliance hash",
            caseTicketId: "LEGAL-PG-999",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(permDelRes.status, 200);
        assert.equal(permDelRes.json.data.report.status, "resolved_permanently_deleted");

        // B17-P0-02: Secondary pending report CANNOT resurrect permanently_deleted work via triage or restore (409)!
        const resurrectTriage = await callApi("POST", "/v1/safety/b17/reports/rep-pg-secondary-pending/triage", {
          token: TOKENS.mod1,
          idem: "idem-pg-resurrect-triage",
          body: {
            action: "temporary_takedown",
            reason: "Attempting to downgrade permanently_deleted back to temporarily_taken_down",
            caseTicketId: "RESURRECT-PG-1",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(resurrectTriage.status, 409);

        const resurrectRestore = await callApi("POST", "/v1/safety/b17/reports/rep-pg-secondary-pending/decision", {
          token: TOKENS.mod2,
          idem: "idem-pg-resurrect-restore",
          body: {
            outcome: "restore",
            reason: "Attempting to resurrect permanently_deleted work",
            caseTicketId: "RESURRECT-PG-2",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(resurrectRestore.status, 409);

        // Keep traceId of clean restored work for restart durability verification in subtest 4!
        assert.ok(traceId.startsWith("b17trc_"));
      },
    );

    await t.test(
      "3. B17-R05: model/template/channel risk circuit auto-trips on child-safety violation and blocks paid/white-label tiers (503) until audited admin reset",
      async () => {
        const circuitSeed = await seedUpstreamTimelineAndOptionalVideo({
          participantId: "p-pg-circuit-1",
          sourceAssetId: "src-pg-circuit-1",
          projectId: "proj-pg-circuit-1",
          nodeOutputId: "node-pg-circuit-65",
          modelVersion: "model-pg-fuse-v1",
          templateId: "tpl-pg-fuse-v1",
        });

        const childBlock = await callApi("POST", "/v1/safety/b17/preflight", {
          idem: "idem-pg-trip-fuse-1",
          body: {
            preflightId: "pf-pg-trip-fuse-1",
            sourceAssetId: "src-pg-circuit-1",
            participantIds: ["p-pg-circuit-1"],
            modelVersion: "model-pg-fuse-v1",
            templateId: "tpl-pg-fuse-v1",
            channel: "channel-pg-fuse-v1",
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: {
              scores: { ...cleanScores(), child_sexualization: 0.08 },
            },
          },
        });
        assert.equal(childBlock.status, 409);

        const circuitState = await callApi(
          "GET",
          "/v1/safety/b17/circuits/model/model-pg-fuse-v1",
          { token: TOKENS.privacyOfficer },
        );
        assert.equal(circuitState.status, 200);
        assert.equal(circuitState.json.data.circuit.status, "open_tripped");

        // Paid enterprise + white-label request cannot bypass open circuit (503 DEPENDENCY_UNAVAILABLE)
        const paidBlocked = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-paid-circuit-blocked",
          body: {
            workId: "work-pg-paid-blocked",
            workKind: "timeline_image",
            upstreamProjectOrRenderId: "proj-pg-circuit-1",
            upstreamRefId: "node-pg-circuit-65",
            outputSha256: circuitSeed.outputSha256,
            channel: "channel-pg-fuse-v1",
            planTier: "white_label_partner",
            whiteLabelChannel: true,
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(paidBlocked.status, 503);
        assert.equal(paidBlocked.json.error.code, "DEPENDENCY_UNAVAILABLE");

        // Audited step-up reset restores availability
        for (const [scopeKind, scopeId] of [
          ["model", "model-pg-fuse-v1"],
          ["template", "tpl-pg-fuse-v1"],
          ["channel", "channel-pg-fuse-v1"],
        ]) {
          const resetRes = await callApi(
            "POST",
            `/v1/safety/b17/circuits/${scopeKind}/${scopeId}/override`,
            {
              token: TOKENS.privacyOfficer,
              idem: `idem-pg-reset-${scopeKind}-${scopeId}`,
              body: {
                action: "reset",
                policyVersion: "ltm.b17-safety-policy.v2",
                caseTicketId: "CIRCUIT-RESET-PG-1",
                reason: "Patched upstream filter and verified regression suite",
              },
            },
          );
          assert.equal(resetRes.status, 200);
          assert.equal(resetRes.json.data.circuit.status, "closed");
        }

        const afterReset = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-after-circuit-reset",
          body: {
            workId: "work-pg-after-circuit-reset",
            workKind: "timeline_image",
            upstreamProjectOrRenderId: "proj-pg-circuit-1",
            upstreamRefId: "node-pg-circuit-65",
            outputSha256: circuitSeed.outputSha256,
            channel: "channel-pg-fuse-v1",
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(afterReset.status, 201);
      },
    );

    await t.test(
      "4. Security fences (/v1/capabilities/B17 & media.b17-*), cross-account 403, cross-tenant FORCE RLS 404, PG17 pool restart Ed25519 durability & B04/B05 revocation cascades",
      async () => {
        // Direct HTTP POST /v1/capabilities/B17 and /v1/capabilities (batchId: "B17") are fenced 403 even for service_account/admin!
        for (const [path, body] of [
          ["/v1/capabilities/B17", { workId: "forged-b17", inputSafety: "allowed", outputSafety: "allowed" }],
          ["/v1/capabilities", { batchId: "B17", input: { workId: "forged-b17" } }],
        ]) {
          const capRes = await callApi("POST", path, {
            token: TOKENS.adminBob,
            idem: `idem-fence-${path}-${randomUUID().slice(0, 8)}`,
            body,
          });
          assert.equal(capRes.status, 403);
          assert.equal(capRes.json.error.code, "AUTH_FORBIDDEN");
        }

        // Generic /v1/commands and /v1/queries on media.b17-* are fenced 403
        const cmdFence = await callApi("POST", "/v1/commands", {
          token: TOKENS.adminBob,
          idem: "idem-fence-cmd-b17",
          body: {
            command: "record.create",
            input: {
              collection: "media.b17-work-certificates",
              id: "forged-cert",
              processingPurpose: "age_transformation",
              data: {},
            },
          },
        });
        assert.equal(cmdFence.status, 403);

        const qryFence = await callApi("POST", "/v1/queries", {
          token: TOKENS.adminBob,
          body: {
            query: "record.list",
            input: { collection: "media.b17-work-certificates", limit: 10 },
          },
        });
        assert.equal(qryFence.status, 403);

        // Cross-account consumer read -> 403 AUTH_FORBIDDEN
        const crossAccount = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65", {
          token: TOKENS.competitor2,
        });
        assert.equal(crossAccount.status, 403);

        // B17-P1-02 (Part A): Cross-account dummy traceId + victim workId on /provenance/verify -> 404 (no traceId leak!)
        const dummyTraceProbe = await callApi("POST", "/v1/safety/b17/provenance/verify", {
          token: TOKENS.competitor2,
          body: {
            workId: "work-pg-clean-65",
            traceId: "b17trc_000000000000000000000000000000000000000000000000",
          },
        });
        assert.equal(dummyTraceProbe.status, 404);

        const dummyManifestHttpProbe = await callApi("POST", "/v1/safety/b17/provenance/verify", {
          token: TOKENS.competitor2,
          body: {
            workId: "work-pg-clean-65",
            traceId: "b17trc_000000000000000000000000000000000000000000000000",
            manifest: {},
          },
        });
        assert.equal(dummyManifestHttpProbe.status, 200);
        assert.equal(dummyManifestHttpProbe.json.data.verified, false);
        assert.equal(dummyManifestHttpProbe.json.data.lifecycleStatus, "not_registered");
        assert.equal(dummyManifestHttpProbe.json.data.liveDeliveryAllowed, false);
        assert.equal(dummyManifestHttpProbe.json.data.cryptographicCheck.traceId, null);

        // B17-P1-03 (During-Takedown Hold Isolation over PG17 HTTP):
        // Put work-pg-clean-65 into temporary_takedown, have studioOp file ONE uncorroborated pending_triage report
        // DURING the active takedown, then restore the primary takedown report and assert work-pg-clean-65 is restored!
        const tdPrimary = await callApi("POST", "/v1/safety/b17/reports", {
          token: TOKENS.competitor2,
          idem: "idem-pg-during-td-primary",
          body: {
            reportId: "rep-pg-during-td-primary",
            workId: "work-pg-clean-65",
            reasonCategory: "copyright_portrait_dispute",
            description: "Corroborated takedown to test during-takedown pending report isolation",
            corroboratingEvidenceSha256: b17Sha256("during-td-primary-proof"),
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(tdPrimary.status, 201);
        assert.equal(tdPrimary.json.data.report.status, "temporarily_taken_down");

        const pendingDuringTd = await callApi("POST", "/v1/safety/b17/reports", {
          token: TOKENS.studioOp,
          idem: "idem-pg-pending-during-td",
          body: {
            reportId: "rep-pg-pending-during-td",
            workId: "work-pg-clean-65",
            reasonCategory: "public_figure_impersonation",
            description: "Uncorroborated report submitted during active takedown",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(pendingDuringTd.status, 201);
        assert.equal(pendingDuringTd.json.data.report.status, "pending_triage");
        assert.equal(pendingDuringTd.json.data.report.evidenceHoldId, null);

        const triageTdPrimary = await callApi("POST", "/v1/safety/b17/reports/rep-pg-during-td-primary/triage", {
          token: TOKENS.mod1,
          idem: "idem-pg-triage-during-td-primary",
          body: {
            action: "temporary_takedown",
            reason: "First moderator logged takedown for counter-review",
            caseTicketId: "CASE-PG-DURING-TD-1",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(triageTdPrimary.status, 200);

        const restoreTdPrimary = await callApi("POST", "/v1/safety/b17/reports/rep-pg-during-td-primary/decision", {
          token: TOKENS.mod2,
          idem: "idem-pg-restore-during-td-primary",
          body: {
            outcome: "restore",
            reason: "Second moderator confirmed owner authorization; restoring work",
            caseTicketId: "CASE-PG-DURING-TD-RESTORE",
            policyVersion: "ltm.b17-safety-policy.v2",
          },
        });
        assert.equal(restoreTdPrimary.status, 200);

        const restoredCleanCheck = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65");
        assert.equal(restoredCleanCheck.status, 200);
        assert.equal(restoredCleanCheck.json.data.deliveryAllowed, true);
        assert.equal(restoredCleanCheck.json.data.certificate.lifecycleStatus, "certified_active");
        assert.equal(restoredCleanCheck.json.data.certificate.activeEvidenceHoldId, null);

        // Cross-tenant admin read -> 404 RESOURCE_NOT_FOUND under PostgreSQL 17 FORCE ROW LEVEL SECURITY
        const crossTenant = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65", {
          token: TOKENS.otherTenantAdmin,
        });
        assert.equal(crossTenant.status, 404);

        // Idempotency conflict on same key with different payload -> 409 IDEMPOTENCY_CONFLICT
        const existingCleanCert = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65");
        assert.equal(existingCleanCert.status, 200);
        const idemConflict = await callApi("POST", "/v1/safety/b17/certificates", {
          idem: "idem-pg-clean-cert-1",
          body: {
            workId: "work-pg-clean-65",
            workKind: "timeline_image",
            upstreamProjectOrRenderId: "proj-pg-clean-1",
            upstreamRefId: "node-pg-clean-65",
            outputSha256: existingCleanCert.json.data.certificate.outputSha256,
            channel: "mutated_channel_conflict",
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: { scores: cleanScores() },
            outputModeration: { scores: cleanScores() },
          },
        });
        assert.equal(idemConflict.status, 409);
        assert.equal(idemConflict.json.error.code, "IDEMPOTENCY_CONFLICT");

        // PG17 Pool Restart Durability: close server & PG17 pool, reconnect fresh pool, verify Ed25519 provenance still passes!
        await stopServer();
        await runtime.close();
        runtime = await connectRuntime("ltm-b17-pg17-restarted");
        await startServer();

        const afterRestartGet = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65");
        assert.equal(afterRestartGet.status, 200);
        assert.equal(afterRestartGet.json.data.deliveryAllowed, true);

        const afterRestartVerify = await callApi("POST", "/v1/safety/b17/provenance/verify", {
          body: {
            traceId: afterRestartGet.json.data.certificate.traceId,
            outputSha256: afterRestartGet.json.data.certificate.outputSha256,
          },
        });
        assert.equal(afterRestartVerify.status, 200);
        assert.equal(afterRestartVerify.json.data.verified, true);

        // B05 Deletion Receipt Cascade: deleting sourceAssetId immediately revokes certificate serveability & provenance live delivery!
        const sysDel = {
          actorId: "b17-b05-deleter",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account", "platform_admin"],
          permissions: ["*"],
          purpose: "product_operation",
          requestId: "req-b17-b05-del",
          stepUp: true,
        };
        await runtime.createRecord(sysDel, {
          collection: "media.deletion-receipts",
          id: "src-pg-clean-1",
          processingPurpose: "product_operation",
          ownerActorId: CONSUMER_1,
          data: { assetId: "src-pg-clean-1", deletedAt: currentNow.toISOString() },
          idempotencyKey: "idem-b17-b05-del-src-clean-1",
        });

        const afterB05Get = await callApi("GET", "/v1/safety/b17/certificates/work-pg-clean-65");
        assert.equal(afterB05Get.status, 409);
        assert.equal(afterB05Get.json.error.code, "PROCESSING_RESTRICTED");

        const afterB05Verify = await callApi("POST", "/v1/safety/b17/provenance/verify", {
          body: {
            workId: "work-pg-clean-65",
          },
        });
        assert.equal(afterB05Verify.status, 200);
        assert.equal(afterB05Verify.json.data.verified, false);
        assert.equal(afterB05Verify.json.data.liveDeliveryAllowed, false);
      },
    );
  },
);
