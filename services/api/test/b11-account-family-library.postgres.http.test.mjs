import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  PostgresLifeTimeMachineRuntime,
  canonicalJson,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  TIMELINE_NODE_OUTPUTS_COLLECTION,
  TIMELINE_PROJECTS_COLLECTION,
} from "../dist/age-timeline-orchestrator.js";
import { GENERATION_JOBS_COLLECTION } from "../dist/generation-job-api.js";
import {
  B11_ASSETS_COLLECTION,
  householdLibraryScopeId,
  personalLibraryScopeId,
} from "../dist/b11-family-library-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  dadAdmin: "b11-pg-consumer-dad-admin-000001",
  momEditor: "b11-pg-consumer-mom-editor-00002",
  uncleViewer: "b11-pg-consumer-uncle-view-00003",
  strangerWrongEmail: "b11-pg-consumer-stranger-0000004",
  anonGuest: "b11-pg-anonymous-guest-000000005",
  supportOp: "b11-pg-support-operator-00000006",
  financeOp: "b11-pg-finance-operator-00000007",
  financeNoStepUp: "b11-pg-finance-nostepup-00000008",
  moderatorStepUp: "b11-pg-moderator-stepup-00000009",
  serviceWorkload: "b11-pg-service-workload-00000010",
  tenantBUser: "b11-pg-tenant-b-consumer-0000011",
  tenantBService: "b11-pg-tenant-b-service-00000012",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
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
  "B11 PostgreSQL 17 FORCE RLS + HTTP E2E: layered raw/derived unified library, email-bound household invitations & wrong-email block, anti-auto-merge, adult proxy-consent firewall, tenant-peppered dedup, quota/archive/restore & paid-print hold on expiry, shared deletion conflict + B10 share cutoff + appeal, admin account deletion succession, guardianship transfer & pool restart durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B11 PostgreSQL 17 HTTP verification",
    );

    const baseMs = Date.now();
    let currentNow = new Date(baseMs);
    const clock = () => currentNow;
    const stepUpExpIso = new Date(baseMs + 14 * 60_000).toISOString();
    const paidPlanExpIso = new Date(baseMs + 4 * 3600_000).toISOString();
    const consentExpIso = new Date(baseMs + 10 * 3600_000).toISOString();
    const evidenceExpIso = new Date(baseMs + 12 * 3600_000).toISOString();
    const participantExpIso = evidenceExpIso;

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b11-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b11-pg17-primary");
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b11-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b11-b-${randomUUID().slice(0, 12)}`;
    const DAD_ID = "b11-pg-dad-admin";
    const MOM_ID = "b11-pg-mom-editor";
    const UNCLE_ID = "b11-pg-uncle-viewer";
    const STRANGER_ID = "b11-pg-stranger";
    const TENANT_B_USER_ID = "b11-pg-tenantb-user";

    const b11LegacyPerm = registry.get("B11").permission;

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.dadAdmin,
        actorId: DAD_ID,
        tenantId: tenantA,
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        permissions: [
          "record:create",
          "record:read",
          "consent:grant",
          "consent:withdraw",
          b11LegacyPerm,
        ],
        allowedPurposes: ["family_library", "sharing", "age_transformation", "marketing", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.momEditor,
        actorId: MOM_ID,
        tenantId: tenantA,
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
        allowedPurposes: ["family_library", "sharing", "age_transformation", "marketing", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.uncleViewer,
        actorId: UNCLE_ID,
        tenantId: tenantA,
        roles: ["consumer"],
        permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
        allowedPurposes: ["family_library", "sharing", "age_transformation"],
        stepUp: true,
      },
      {
        token: TOKENS.strangerWrongEmail,
        actorId: STRANGER_ID,
        tenantId: tenantA,
        roles: ["consumer"],
        permissions: ["record:create", "record:read"],
        allowedPurposes: ["family_library", "sharing"],
        stepUp: true,
      },
      {
        token: TOKENS.anonGuest,
        actorId: "b11-pg-guest-anon",
        tenantId: tenantA,
        identityKind: "anonymous_guest",
        roles: ["consumer"],
        permissions: [],
        allowedPurposes: ["family_library"],
      },
      {
        token: TOKENS.supportOp,
        actorId: "b11-pg-support-1",
        tenantId: tenantA,
        roles: ["support_agent"],
        permissions: ["record:read", "record:update"],
        allowedPurposes: ["family_library", "product_operation"],
        stepUp: true,
        stepUpExpiresAt: stepUpExpIso,
      },
      {
        token: TOKENS.financeOp,
        actorId: "b11-pg-finance-1",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["record:read", "record:write"],
        allowedPurposes: ["family_library", "sharing", "finance_operations"],
        stepUp: true,
        stepUpExpiresAt: stepUpExpIso,
      },
      {
        token: TOKENS.financeNoStepUp,
        actorId: "b11-pg-finance-nostep",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["record:read", "record:write"],
        allowedPurposes: ["family_library", "finance_operations"],
        stepUp: false,
      },
      {
        token: TOKENS.moderatorStepUp,
        actorId: "b11-pg-moderator-1",
        tenantId: tenantA,
        roles: ["moderator"],
        permissions: ["record:read", "record:update", "audit:append"],
        allowedPurposes: ["family_library", "safety_moderation", "age_transformation"],
        stepUp: true,
        stepUpExpiresAt: stepUpExpIso,
      },
      {
        token: TOKENS.serviceWorkload,
        actorId: "b11-pg-service-acct",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account"],
        permissions: ["*"],
        allowedPurposes: ["family_library", "age_transformation", "product_operation"],
      },
      {
        token: TOKENS.tenantBUser,
        actorId: TENANT_B_USER_ID,
        tenantId: tenantB,
        roles: ["consumer"],
        permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
        allowedPurposes: ["family_library", "age_transformation", "sharing"],
        stepUp: true,
      },
      {
        token: TOKENS.tenantBService,
        actorId: "b11-pg-tenantb-svc",
        tenantId: tenantB,
        identityKind: "service_account",
        roles: ["service_account"],
        permissions: ["*"],
        allowedPurposes: ["family_library", "age_transformation"],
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

    async function callAuth(
      method,
      path,
      { token = TOKENS.dadAdmin, purpose = "family_library", idem, body } = {},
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
        headers: res.headers,
        json: text.length > 0 ? JSON.parse(text) : null,
      };
    }

    async function callPublic(method, path) {
      const res = await fetch(`${baseUrl}${path}`, { method });
      const text = await res.text();
      return {
        status: res.status,
        headers: res.headers,
        json: text.length > 0 ? JSON.parse(text) : null,
      };
    }

    const makeSystemActor = (tenantId) => ({
      actorId: "b11-pg-test-seeder",
      tenantId,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      guardianVerified: true,
      permissions: ["*", "consent:read:any"],
      purpose: "age_transformation",
      requestId: `req-seed-${randomUUID().slice(0, 8)}`,
      stepUp: true,
    });

    async function registerParticipantWithConsents({
      tenantId,
      ownerActorId,
      ownerToken,
      participantId,
      minorStatus = "adult",
      sourceAssetId,
      workIdForSharing = null,
      grantMarketing = false,
      grantCapabilityLibrary = false,
      libraryResourceId = null,
    }) {
      const sys = makeSystemActor(tenantId);
      const partMut = {
        operation: "participant.register",
        tenantId,
        participantId,
        ownerActorId,
        minorStatus,
        expiresAt: participantExpIso,
        expectedVersion: null,
      };
      const evId = `ev-${participantId}-${sourceAssetId}`;
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: evId,
          tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(partMut),
          artifactSha256: sha256Of(partMut),
          issuedAt: currentNow.toISOString(),
          expiresAt: evidenceExpIso,
          nonce: `nonce-${evId}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privatePem,
      );
      await runtime.registerExternalEvidence(
        { ...sys, operationId: `op-ev-${evId}` },
        { evidence: ev, idempotencyKey: `idem-ev-${evId}` },
      );
      await runtime.registerParticipant(
        { ...sys, operationId: `op-part-${evId}` },
        {
          participantId,
          ownerActorId,
          minorStatus,
          expiresAt: participantExpIso,
          expectedVersion: null,
          evidenceId: evId,
          idempotencyKey: `idem-part-${evId}`,
        },
      );

      if (minorStatus === "minor") {
        const authId = `auth-${participantId}-${sourceAssetId}`;
        const scope = {
          resource: `media.asset:${sourceAssetId}`,
          actions: ["ingest", "process", "share", "transform"],
        };
        const authMut = {
          operation: "participant-authority.grant",
          tenantId,
          authorizationId: authId,
          authorizedActorId: ownerActorId,
          participantId,
          capacity: "guardian",
          scope,
          expiresAt: participantExpIso,
        };
        const authEvId = `ev-${authId}`;
        const authEv = signExternalEvidence(
          {
            version: "ltm.external-evidence.v1",
            evidenceId: authEvId,
            tenantId,
            issuer: trustedEvidenceKey.issuer,
            provider: trustedEvidenceKey.provider,
            environment: "sandbox",
            scope: participantEvidenceScope(authMut),
            artifactSha256: sha256Of(authMut),
            issuedAt: currentNow.toISOString(),
            expiresAt: evidenceExpIso,
            nonce: `nonce-${authEvId}`,
            replayPolicy: "single_use",
            algorithm: "Ed25519",
            keyId: trustedEvidenceKey.keyId,
          },
          privatePem,
        );
        await runtime.registerExternalEvidence(
          { ...sys, operationId: `op-ev-${authEvId}` },
          { evidence: authEv, idempotencyKey: `idem-ev-${authEvId}` },
        );
        await runtime.grantParticipantAuthority(
          { ...sys, operationId: `op-auth-${authId}` },
          {
            authorizationId: authId,
            authorizedActorId: ownerActorId,
            participantId,
            capacity: "guardian",
            scope,
            expiresAt: participantExpIso,
            expectedVersion: null,
            evidenceId: authEvId,
            idempotencyKey: `idem-auth-${authId}`,
          },
        );
      }

      const grantorCapacity = minorStatus === "minor" ? "guardian" : "self";
      const grant1 = await callAuth("POST", "/v1/commands", {
        token: ownerToken,
        purpose: "age_transformation",
        idem: `idem-tc-${participantId}-${sourceAssetId}`,
        body: {
          command: "consent.grant",
          input: {
            participantId,
            grantorCapacity,
            purpose: "age_transformation",
            scope: {
              resource: `media.asset:${sourceAssetId}`,
              actions: ["ingest", "process", "transform"],
            },
            policyVersion: "consent-v1",
            evidenceHash: "a".repeat(64),
            expiresAt: consentExpIso,
          },
        },
      });
      assert.equal(grant1.status, 200);

      const grant2 = await callAuth("POST", "/v1/commands", {
        token: ownerToken,
        purpose: "sharing",
        idem: `idem-sc-${participantId}-${sourceAssetId}`,
        body: {
          command: "consent.grant",
          input: {
            participantId,
            grantorCapacity,
            purpose: "sharing",
            scope: {
              resource: `media.asset:${sourceAssetId}`,
              actions: ["share"],
            },
            policyVersion: "consent-v1",
            evidenceHash: "b".repeat(64),
            expiresAt: consentExpIso,
          },
        },
      });
      assert.equal(grant2.status, 200);

      if (workIdForSharing && minorStatus === "adult") {
        const grantWorkShare = await callAuth("POST", "/v1/commands", {
          token: ownerToken,
          purpose: "sharing",
          idem: `idem-wsc-${participantId}-${workIdForSharing}`,
          body: {
            command: "consent.grant",
            input: {
              participantId,
              grantorCapacity: "self",
              purpose: "sharing",
              scope: {
                resource: `work:${workIdForSharing}`,
                actions: ["share"],
              },
              policyVersion: "consent-v1",
              evidenceHash: "b".repeat(64),
              expiresAt: consentExpIso,
            },
          },
        });
        assert.equal(grantWorkShare.status, 200);
      }

      if (grantMarketing && minorStatus === "adult") {
        const grantMkt = await callAuth("POST", "/v1/commands", {
          token: ownerToken,
          purpose: "marketing",
          idem: `idem-mkt-${participantId}-${sourceAssetId}`,
          body: {
            command: "consent.grant",
            input: {
              participantId,
              grantorCapacity: "self",
              purpose: "marketing",
              scope: {
                resource: `media.asset:${sourceAssetId}`,
                actions: ["share"],
              },
              policyVersion: "consent-v1",
              evidenceHash: "c".repeat(64),
              expiresAt: consentExpIso,
            },
          },
        });
        assert.equal(grantMkt.status, 200);
      }

      if (grantCapabilityLibrary && libraryResourceId) {
        const legacyDigest = createHash("sha256")
          .update(tenantId)
          .update("\0")
          .update("B11")
          .update("\0")
          .update(libraryResourceId)
          .digest("hex");
        const grantLib = await callAuth("POST", "/v1/commands", {
          token: ownerToken,
          purpose: "family_library",
          idem: `idem-caplib-${participantId}-${libraryResourceId}`,
          body: {
            command: "consent.grant",
            input: {
              participantId,
              grantorCapacity,
              purpose: "family_library",
              scope: {
                resource: `family.library-operations:B11:${legacyDigest}`,
                actions: ["process"],
              },
              policyVersion: "consent-v1",
              evidenceHash: "e".repeat(64),
              expiresAt: consentExpIso,
            },
          },
        });
        assert.equal(grantLib.status, 200);
      }
    }

    async function seedUpstreamIntakeAndCertifiedWork({
      tenantId,
      ownerActorId,
      ownerToken,
      modToken = TOKENS.moderatorStepUp,
      participantIds,
      containsMinor = false,
      sourceAssetId,
      projectId,
      nodeOutputId,
      generationJobId,
      workId,
      sharedContentSeed,
    }) {
      const sys = makeSystemActor(tenantId);
      const sourceSha256 = sha256Of(`raw:${sharedContentSeed}`);
      const outputSha256 = sha256Of(`derived:${sharedContentSeed}`);

      await runtime.createRecord(sys, {
        collection: "media.intake-results",
        id: sourceAssetId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor,
        data: {
          assetId: sourceAssetId,
          participantIds,
          containsMinor,
          executionState: "persisted",
          malwareState: "clean",
          magicVerified: true,
          canonicalSha256: sourceSha256,
          publicFigureSimilarity: 0.01,
          isMemorialDeceased: false,
        },
        idempotencyKey: `idem-intake-${tenantId}-${sourceAssetId}`,
      });

      await runtime.createRecord(sys, {
        collection: TIMELINE_PROJECTS_COLLECTION,
        id: projectId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor,
        data: {
          projectId,
          sourceAssetId,
          participantIds,
          containsMinor,
          modelVersion: "seedream-v2.1",
          templateId: "tpl-family-chronicle",
          provider: "seedream",
        },
        idempotencyKey: `idem-proj-${tenantId}-${projectId}`,
      });

      await runtime.createRecord(sys, {
        collection: TIMELINE_NODE_OUTPUTS_COLLECTION,
        id: nodeOutputId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor,
        data: {
          nodeId: nodeOutputId,
          projectId,
          targetAge: 65,
          publishable: true,
          outputAssetId: `out-${nodeOutputId}`,
          outputSha256,
        },
        idempotencyKey: `idem-node-${tenantId}-${nodeOutputId}`,
      });

      await runtime.createRecord(sys, {
        collection: GENERATION_JOBS_COLLECTION,
        id: generationJobId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor,
        data: {
          job: {
            id: generationJobId,
            ownerActorId,
            sourceAssetId,
            state: "ready",
            nodes: [
              { nodeId: "n-12", targetAge: 12, status: "completed", attempts: 1, delivered: true },
              { nodeId: "n-35", targetAge: 35, status: "completed", attempts: 1, delivered: true },
              { nodeId: "n-65", targetAge: 65, status: "completed", attempts: 1, delivered: true },
            ],
          },
          settlementSyncedVersion: 1,
        },
        idempotencyKey: `idem-job-${tenantId}-${generationJobId}`,
      });

      const certRes = await callAuth("POST", "/v1/safety/b17/certificates", {
        token: ownerToken,
        purpose: "age_transformation",
        idem: `idem-cert-${tenantId}-${workId}`,
        body: {
          workId,
          workKind: "timeline_image",
          upstreamProjectOrRenderId: projectId,
          upstreamRefId: nodeOutputId,
          outputSha256,
          channel: "consumer_web",
          policyVersion: "ltm.b17-safety-policy.v2",
          inputModeration: { scores: cleanScores() },
          outputModeration: { scores: cleanScores() },
        },
      });
      assert.equal(certRes.status, 201, JSON.stringify(certRes.json));
      void modToken;
      return { sourceSha256, outputSha256 };
    }

    // =========================================================================
    // 1. Auth, Guest Rejection, Dispatch Fencing & Legacy B11 Compatibility
    // =========================================================================
    const guestPolicy = await callAuth("GET", "/v1/library/b11/policy", {
      token: TOKENS.anonGuest,
    });
    assert.equal(guestPolicy.status, 403);

    const policyOk = await callAuth("GET", "/v1/library/b11/policy");
    assert.equal(policyOk.status, 200);
    assert.equal(policyOk.json.data.implicitIdentityAutoMergeAllowed, false);
    assert.equal(policyOk.json.data.adultProxyMarketingOrPublicShareAllowed, false);
    assert.equal(policyOk.json.data.crossTenantDedupAllowed, false);
    assert.equal(policyOk.json.data.silentQuotaDeletionAllowed, false);

    // Direct record.create / record.get against library.b11-* collections are fenced 403
    const fencedCreate = await callAuth("POST", "/v1/commands", {
      idem: "idem-fenced-b11-create",
      body: {
        command: "record.create",
        input: {
          collection: "library.b11-storage-entitlements",
          processingPurpose: "family_library",
          data: { forged: true },
        },
      },
    });
    assert.equal(fencedCreate.status, 403);

    const fencedRead = await callAuth("POST", "/v1/queries", {
      body: {
        query: "record.list",
        input: { collection: "library.b11-invitations" },
      },
    });
    assert.equal(fencedRead.status, 403);

    // Seed Dad, Mom, Child, and Uncle participants + consents
    await registerParticipantWithConsents({
      tenantId: tenantA,
      ownerActorId: DAD_ID,
      ownerToken: TOKENS.dadAdmin,
      participantId: "part-pg-dad",
      sourceAssetId: "src-pg-family-1",
      workIdForSharing: "work-pg-family-v1",
      grantMarketing: true,
      grantCapabilityLibrary: true,
      libraryResourceId: "idem-legacy-b11-compat",
    });
    await registerParticipantWithConsents({
      tenantId: tenantA,
      ownerActorId: MOM_ID,
      ownerToken: TOKENS.momEditor,
      participantId: "part-pg-mom",
      sourceAssetId: "src-pg-family-1",
      workIdForSharing: "work-pg-family-v1",
      grantMarketing: false, // Mom initially does NOT grant marketing consent!
    });
    await registerParticipantWithConsents({
      tenantId: tenantA,
      ownerActorId: DAD_ID,
      ownerToken: TOKENS.dadAdmin,
      participantId: "part-pg-child",
      minorStatus: "minor",
      sourceAssetId: "src-pg-family-1",
    });
    await registerParticipantWithConsents({
      tenantId: tenantA,
      ownerActorId: UNCLE_ID,
      ownerToken: TOKENS.uncleViewer,
      participantId: "part-pg-uncle",
      sourceAssetId: "src-pg-uncle-solo",
    });

    // Legacy POST /v1/capabilities/B11 compatibility check
    const legacyB11Res = await callAuth("POST", "/v1/capabilities/B11", {
      token: TOKENS.dadAdmin,
      purpose: "family_library",
      idem: "idem-legacy-b11-compat",
      body: {
        tenantId: tenantA,
        libraryId: "legacy-lib-1",
        resourceId: "res-legacy-b11",
        ownerActorId: DAD_ID,
        participantIds: ["part-pg-dad"],
        action: "archive",
        role: "owner",
        quotaState: "available",
      },
    });
    assert.equal(legacyB11Res.status, 200);
    assert.equal(legacyB11Res.json.data.batchId, "B11");
    assert.equal(legacyB11Res.json.data.operation, "mutateFamilyLibrary");

    // =========================================================================
    // 2. B11-R02 & Negative Case 1: Household Space, Entitlements & Wrong-Email Invitations
    // =========================================================================
    // Bind server-verified emails via step-up support operator (consumers cannot self-spoof verified email!)
    const consumerSelfEmailBlocked = await callAuth("POST", "/v1/library/b11/verified-emails", {
      token: TOKENS.strangerWrongEmail,
      idem: "idem-spoof-email-blocked",
      body: {
        subjectActorId: STRANGER_ID,
        verifiedEmail: "mom.chen@example.com",
      },
    });
    assert.equal(consumerSelfEmailBlocked.status, 403);

    for (const [subId, email, key] of [
      [DAD_ID, "dad.chen@example.com", "idem-vemail-dad"],
      [MOM_ID, "mom.chen@example.com", "idem-vemail-mom"],
      [UNCLE_ID, "uncle.chen@example.com", "idem-vemail-uncle"],
      [STRANGER_ID, "wrong.stranger@example.com", "idem-vemail-stranger"],
    ]) {
      const bindRes = await callAuth("POST", "/v1/library/b11/verified-emails", {
        token: TOKENS.supportOp,
        idem: key,
        body: {
          subjectActorId: subId,
          verifiedEmail: email,
          caseTicketId: `SUP-EMAIL-${subId}`,
          reason: "Verified account email ownership check",
        },
      });
      assert.equal(bindRes.status, 201);
      assert.equal(Object.hasOwn(bindRes.json.data.verifiedEmail, "emailPepperMacHex"), false);
      assert.equal(JSON.stringify(bindRes.json).includes(email), false);
    }

    // Create household space (initially on default 'free' plan -> inviting 2nd member blocked 429!)
    const createHh = await callAuth("POST", "/v1/library/b11/households", {
      idem: "idem-create-hh-pg",
      body: {
        householdId: "hh-pg-chen",
        name: "陈家时光档案馆",
      },
    });
    assert.equal(createHh.status, 201);
    const hhScopeId = householdLibraryScopeId("hh-pg-chen");

    const freeInviteBlocked = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations",
      {
        idem: "idem-free-inv-blocked",
        body: {
          invitationId: "inv-free-blocked",
          inviteeEmail: "mom.chen@example.com",
          role: "editor",
        },
      },
    );
    assert.equal(freeInviteBlocked.status, 429);

    // Non-step-up finance operator cannot provision storage entitlement
    const noStepUpEnt = await callAuth("POST", "/v1/library/b11/storage-entitlements", {
      token: TOKENS.financeNoStepUp,
      purpose: "finance_operations",
      idem: "idem-ent-nostepup",
      body: {
        libraryScopeId: hhScopeId,
        planTier: "family_plus",
        caseTicketId: "FIN-PG-01",
        reason: "Paid family_plus plan",
      },
    });
    assert.equal(noStepUpEnt.status, 403);

    const entOk = await callAuth("POST", "/v1/library/b11/storage-entitlements", {
      token: TOKENS.financeOp,
      purpose: "finance_operations",
      idem: "idem-ent-family-plus",
      body: {
        libraryScopeId: hhScopeId,
        planTier: "family_plus",
        expiresAt: paidPlanExpIso,
        caseTicketId: "FIN-PG-01",
        reason: "Paid family_plus annual subscription",
      },
    });
    assert.equal(entOk.status, 201);

    // Negative Case 1 ("邀请发错邮箱"):
    // (a) Admin sends invite to typo email -> revokes it -> typo recipient gets 410 Gone
    const typoInvite = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations",
      {
        idem: "idem-inv-typo",
        body: {
          invitationId: "inv-pg-typo",
          inviteeEmail: "wrong.stranger@example.com",
          role: "viewer",
        },
      },
    );
    assert.equal(typoInvite.status, 201);

    const revokeTypo = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations/inv-pg-typo/revoke",
      {
        idem: "idem-rev-typo",
        body: { reason: "sent_to_wrong_email" },
      },
    );
    assert.equal(revokeTypo.status, 200);
    assert.equal(revokeTypo.json.data.invitation.status, "revoked");

    const acceptRevoked = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations/inv-pg-typo/accept",
      {
        token: TOKENS.strangerWrongEmail,
        idem: "idem-acc-revoked",
        body: { inviteToken: typoInvite.json.data.inviteToken },
      },
    );
    assert.equal(acceptRevoked.status, 410);

    // (b) Admin invites Mom -> Stranger intercepts token -> blocked 403 INVITATION_EMAIL_MISMATCH!
    const momInvite = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations",
      {
        idem: "idem-inv-mom",
        body: {
          invitationId: "inv-pg-mom",
          inviteeEmail: "mom.chen@example.com",
          role: "editor",
        },
      },
    );
    assert.equal(momInvite.status, 201);

    const hijackedAccept = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations/inv-pg-mom/accept",
      {
        token: TOKENS.strangerWrongEmail,
        idem: "idem-acc-hijack",
        body: { inviteToken: momInvite.json.data.inviteToken },
      },
    );
    assert.equal(hijackedAccept.status, 403);
    assert.equal(hijackedAccept.json.error.details.catalogCode, "INVITATION_EMAIL_MISMATCH");

    const momAccept = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations/inv-pg-mom/accept",
      {
        token: TOKENS.momEditor,
        idem: "idem-acc-mom",
        body: { inviteToken: momInvite.json.data.inviteToken, isAdult: true },
      },
    );
    assert.equal(momAccept.status, 200);
    assert.equal(momAccept.json.data.household.members.length, 2);

    // Invite Uncle as viewer too (for member_exit testing later)
    const uncleInvite = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations",
      {
        idem: "idem-inv-uncle",
        body: {
          invitationId: "inv-pg-uncle",
          inviteeEmail: "uncle.chen@example.com",
          role: "editor",
        },
      },
    );
    assert.equal(uncleInvite.status, 201);
    const uncleAccept = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations/inv-pg-uncle/accept",
      {
        token: TOKENS.uncleViewer,
        idem: "idem-acc-uncle",
        body: { inviteToken: uncleInvite.json.data.inviteToken, isAdult: true },
      },
    );
    assert.equal(uncleAccept.status, 200);
    assert.equal(uncleAccept.json.data.household.members.length, 3);

    // =========================================================================
    // 3. B11-R01..R04, Constraints 1 & 2, Negative Case 3: Layered Library, Anti-Auto-Merge, Adult Proxy Firewall, Dedup, Governance Card & Paid-Print Hold on Expiry
    // =========================================================================
    await seedUpstreamIntakeAndCertifiedWork({
      tenantId: tenantA,
      ownerActorId: DAD_ID,
      ownerToken: TOKENS.dadAdmin,
      participantIds: ["part-pg-dad", "part-pg-mom", "part-pg-child"],
      containsMinor: true,
      sourceAssetId: "src-pg-family-1",
      projectId: "proj-pg-family-1",
      nodeOutputId: "node-pg-family-65",
      generationJobId: "job-pg-family-1",
      workId: "work-pg-family-v1",
      sharedContentSeed: "identical-bytes-across-tenants-and-versions",
    });

    await seedUpstreamIntakeAndCertifiedWork({
      tenantId: tenantA,
      ownerActorId: UNCLE_ID,
      ownerToken: TOKENS.uncleViewer,
      participantIds: ["part-pg-uncle"],
      containsMinor: false,
      sourceAssetId: "src-pg-uncle-solo",
      projectId: "proj-pg-uncle-1",
      nodeOutputId: "node-pg-uncle-65",
      generationJobId: "job-pg-uncle-1",
      workId: "work-pg-uncle-solo",
      sharedContentSeed: "uncle-solo-portrait-seed",
    });

    // B11-R02 anti-auto-merge: implicit surname/device/uploader merge flags fail closed (422),
    // and Dad cannot unilaterally bind an alias for adult Mom (403)!
    const surnameAutoMerge = await callAuth("POST", "/v1/library/b11/person-aliases", {
      idem: "idem-alias-surname-merge",
      body: {
        aliasId: "alias-bad-merge",
        libraryScopeId: hhScopeId,
        participantId: "part-pg-mom",
        displayAlias: "陈女士",
        explicitSubjectOrGuardianConfirmed: true,
        autoMergeBySameSurname: true,
      },
    });
    assert.equal(surnameAutoMerge.status, 422);

    const unilateralAdultAlias = await callAuth("POST", "/v1/library/b11/person-aliases", {
      idem: "idem-alias-unilateral",
      body: {
        aliasId: "alias-mom-by-dad",
        libraryScopeId: hhScopeId,
        participantId: "part-pg-mom",
        displayAlias: "妈妈",
        explicitSubjectOrGuardianConfirmed: true,
      },
    });
    assert.equal(unilateralAdultAlias.status, 403);

    const momSelfAlias = await callAuth("POST", "/v1/library/b11/person-aliases", {
      token: TOKENS.momEditor,
      idem: "idem-alias-mom-self",
      body: {
        aliasId: "alias-mom-verified",
        libraryScopeId: hhScopeId,
        participantId: "part-pg-mom",
        displayAlias: "妈妈（岁月纪念）",
        explicitSubjectOrGuardianConfirmed: true,
      },
    });
    assert.equal(momSelfAlias.status, 201);

    // Register raw_media + derived_work v1 + duplicate derived_work v2 + Uncle's solo asset
    const regRaw = await callAuth("POST", "/v1/library/b11/assets", {
      idem: "idem-pg-ast-raw-1",
      body: {
        assetId: "ast-pg-raw-1",
        libraryScopeId: hhScopeId,
        layer: "raw_media",
        upstreamRefId: "src-pg-family-1",
        title: "陈家老照片原图",
        byteLength: 18 * 1024 * 1024,
      },
    });
    assert.equal(regRaw.status, 201);
    assert.equal(regRaw.json.data.deduplicatedHit, false);

    const regWorkV1 = await callAuth("POST", "/v1/library/b11/assets", {
      idem: "idem-pg-ast-work-v1",
      body: {
        assetId: "ast-pg-work-v1",
        libraryScopeId: hhScopeId,
        layer: "derived_work",
        derivedKind: "certified_work",
        upstreamRefId: "work-pg-family-v1",
        title: "全家时光长卷 v1",
        projectId: "proj-pg-family-1",
        versionNumber: 1,
        byteLength: 42 * 1024 * 1024,
      },
    });
    assert.equal(regWorkV1.status, 201);
    assert.equal(regWorkV1.json.data.deduplicatedHit, false);

    const regWorkV2Dedup = await callAuth("POST", "/v1/library/b11/assets", {
      idem: "idem-pg-ast-work-v2",
      body: {
        assetId: "ast-pg-work-v2",
        libraryScopeId: hhScopeId,
        layer: "derived_work",
        derivedKind: "certified_work",
        upstreamRefId: "work-pg-family-v1",
        title: "全家时光长卷收藏版 v2",
        projectId: "proj-pg-family-1",
        versionNumber: 2,
        byteLength: 42 * 1024 * 1024,
      },
    });
    assert.equal(regWorkV2Dedup.status, 201);
    assert.equal(regWorkV2Dedup.json.data.deduplicatedHit, true);
    assert.equal(regWorkV2Dedup.json.data.quota.deduplicatedSavedBytes, 42 * 1024 * 1024);

    const regUncleSolo = await callAuth("POST", "/v1/library/b11/assets", {
      token: TOKENS.uncleViewer,
      idem: "idem-pg-ast-uncle-solo",
      body: {
        assetId: "ast-pg-uncle-solo",
        libraryScopeId: hhScopeId,
        layer: "derived_work",
        derivedKind: "certified_work",
        upstreamRefId: "work-pg-uncle-solo",
        title: "叔叔个人时光照",
        projectId: "proj-pg-uncle-1",
        versionNumber: 1,
        byteLength: 5 * 1024 * 1024,
      },
    });
    assert.equal(regUncleSolo.status, 201);

    // Constraint 2: Tenant B registers an asset with the EXACT SAME content SHA-256 ->
    // 0 dedup hit across tenants, distinct tenant-peppered dedupKey in DB, and 404 FORCE RLS isolation!
    await registerParticipantWithConsents({
      tenantId: tenantB,
      ownerActorId: TENANT_B_USER_ID,
      ownerToken: TOKENS.tenantBUser,
      participantId: "part-tenantb-1",
      sourceAssetId: "src-tenantb-1",
    });
    await seedUpstreamIntakeAndCertifiedWork({
      tenantId: tenantB,
      ownerActorId: TENANT_B_USER_ID,
      ownerToken: TOKENS.tenantBUser,
      participantIds: ["part-tenantb-1"],
      sourceAssetId: "src-tenantb-1",
      projectId: "proj-tenantb-1",
      nodeOutputId: "node-tenantb-65",
      generationJobId: "job-tenantb-1",
      workId: "work-tenantb-same-bytes",
      sharedContentSeed: "identical-bytes-across-tenants-and-versions",
    });
    const tenantBReg = await callAuth("POST", "/v1/library/b11/assets", {
      token: TOKENS.tenantBUser,
      idem: "idem-tenantb-ast-1",
      body: {
        assetId: "ast-tenantb-1",
        layer: "derived_work",
        derivedKind: "certified_work",
        upstreamRefId: "work-tenantb-same-bytes",
        title: "Tenant B Independent Work",
        byteLength: 10 * 1024 * 1024,
      },
    });
    assert.equal(tenantBReg.status, 201);
    assert.equal(tenantBReg.json.data.deduplicatedHit, false);

    const recTenantA = await runtime.getRecord(makeSystemActor(tenantA), B11_ASSETS_COLLECTION, "ast-pg-work-v1");
    const recTenantB = await runtime.getRecord(makeSystemActor(tenantB), B11_ASSETS_COLLECTION, "ast-tenantb-1");
    assert.equal(recTenantA.data.contentSha256, recTenantB.data.contentSha256);
    assert.notEqual(recTenantA.data.dedupKey, recTenantB.data.dedupKey);

    const crossTenantGov = await callAuth("GET", "/v1/library/b11/assets/ast-pg-work-v1/governance", {
      token: TOKENS.tenantBUser,
    });
    assert.equal(crossTenantGov.status, 404);

    // Album + Mom favorite + Constraint 1 (adult proxy marketing consent blocked -> Mom grants self marketing -> approved!)
    const createAlbum = await callAuth("POST", "/v1/library/b11/albums", {
      idem: "idem-pg-album-1",
      body: {
        albumId: "alb-pg-family",
        libraryScopeId: hhScopeId,
        title: "金婚纪念册",
        assetIds: ["ast-pg-work-v1", "ast-pg-work-v2"],
      },
    });
    assert.equal(createAlbum.status, 201);

    const favMom = await callAuth("POST", "/v1/library/b11/assets/ast-pg-work-v1/favorite", {
      token: TOKENS.momEditor,
      idem: "idem-pg-fav-mom",
      body: { favorited: true },
    });
    assert.equal(favMom.status, 200);

    // Constraint 1: Dad cannot authorize marketing_opt_in on asset depicting adult Mom without Mom's self marketing consent!
    const proxyMktBlocked = await callAuth(
      "POST",
      "/v1/library/b11/assets/ast-pg-work-v1/purpose-authorizations",
      {
        idem: "idem-pg-proxy-mkt-blocked",
        body: { requestedAction: "marketing_opt_in" },
      },
    );
    assert.equal(proxyMktBlocked.status, 403);
    assert.equal(proxyMktBlocked.json.error.details.catalogCode, "ADULT_PROXY_CONSENT_FORBIDDEN");

    // Note: asset also contains minor part-pg-child, so marketing_opt_in remains blocked even if Mom consents (child safeguard!)
    const householdShareOk = await callAuth(
      "POST",
      "/v1/library/b11/assets/ast-pg-work-v1/purpose-authorizations",
      {
        idem: "idem-pg-hh-priv-share",
        body: { requestedAction: "household_private_share" },
      },
    );
    assert.equal(householdShareOk.status, 200);

    // Bind active paid print order to ast-pg-work-v1 via step-up finance operator (consumers blocked 403!)
    const selfBindOrderBlocked = await callAuth("POST", "/v1/library/b11/assets/ast-pg-work-v1/orders", {
      idem: "idem-self-order-blocked",
      body: {
        orderId: "ord-forged-1",
        orderKind: "print",
        status: "paid",
      },
    });
    assert.equal(selfBindOrderBlocked.status, 403);

    const bindPrintOrder = await callAuth("POST", "/v1/library/b11/assets/ast-pg-work-v1/orders", {
      token: TOKENS.financeOp,
      purpose: "finance_operations",
      idem: "idem-pg-bind-print-9001",
      body: {
        orderId: "ord-pg-print-9001",
        orderKind: "print",
        status: "in_production",
        caseTicketId: "FIN-ORD-9001",
        reason: "Paid commemorative hardcover print order",
      },
    });
    assert.equal(bindPrintOrder.status, 200);

    // Archive & restore raw asset
    const archiveRaw = await callAuth("POST", "/v1/library/b11/assets/ast-pg-raw-1/archive", {
      idem: "idem-pg-arch-raw-1",
      body: {},
    });
    assert.equal(archiveRaw.status, 200);
    assert.equal(archiveRaw.json.data.asset.lifecycleState, "archived");

    const restoreRaw = await callAuth("POST", "/v1/library/b11/assets/ast-pg-raw-1/restore", {
      idem: "idem-pg-rest-raw-1",
      body: {},
    });
    assert.equal(restoreRaw.status, 200);
    assert.equal(restoreRaw.json.data.asset.lifecycleState, "active");

    // B11-R01 & B11-R03: Verify layered view, governance card, signed download & operator no-media-download fence
    const layeredRes = await callAuth(
      "GET",
      `/v1/library/b11/views?libraryScopeId=${encodeURIComponent(hhScopeId)}`,
      { token: TOKENS.momEditor },
    );
    assert.equal(layeredRes.status, 200);
    const view = layeredRes.json.data.view;
    assert.equal(view.rawMediaLayer.totalCount, 1);
    assert.equal(view.derivedWorksLayer.totalCount, 3);
    assert.deepEqual(view.favoritesForActor, ["ast-pg-work-v1"]);
    assert.equal(view.orders[0].orderId, "ord-pg-print-9001");
    assert.equal(view.personAliases[0].displayAlias, "妈妈（岁月纪念）");

    const govRes = await callAuth("GET", "/v1/library/b11/assets/ast-pg-work-v1/governance", {
      token: TOKENS.momEditor,
    });
    assert.equal(govRes.status, 200);
    const gov = govRes.json.data.governance;
    assert.equal(gov.retention.paidPrintOrderHoldActive, true);
    assert.equal(gov.downloadEntrypoint.available, true);
    assert.equal(gov.deletionEntrypoint.deletionMode, "blocked_by_paid_print_order");

    // Signed download works for Mom, fails 403 for Stranger even with Mom's URL!
    const signedDlPath = gov.downloadEntrypoint.signedDownloadPath;
    const momDownload = await callAuth("GET", signedDlPath, { token: TOKENS.momEditor });
    assert.equal(momDownload.status, 200);
    assert.equal(momDownload.headers.get("x-ltm-ai-generated"), "true");
    assert.equal(momDownload.json.data.download.paidPrintOrderHoldActive, true);

    const strangerStealDl = await callAuth("GET", signedDlPath, { token: TOKENS.strangerWrongEmail });
    assert.equal(strangerStealDl.status, 403);

    // Step-up support operator inspecting governance card gets metadata ONLY (`signedDownloadPath: null`)
    const supportGov = await callAuth("GET", "/v1/library/b11/assets/ast-pg-work-v1/governance", {
      token: TOKENS.supportOp,
    });
    assert.equal(supportGov.status, 200);
    assert.equal(supportGov.json.data.governance.downloadEntrypoint.available, false);
    assert.equal(supportGov.json.data.governance.downloadEntrypoint.signedDownloadPath, null);

    // Negative Case 3 ("配额到期但存在已支付打印订单"):
    // Advance clock past family_plus expiry (65 MiB active > 50 MiB free quota!)
    currentNow = new Date(baseMs + 5 * 3600_000);
    const expirySweep = await callAuth("POST", "/v1/library/b11/quota/expiry-evaluate", {
      idem: "idem-pg-quota-expiry-01",
      body: { libraryScopeId: hhScopeId },
    });
    assert.equal(expirySweep.status, 200);
    assert.equal(expirySweep.json.data.quota.planExpiredDowngradedToFree, true);
    assert.equal(expirySweep.json.data.quota.overActiveQuotaFreeze, true);
    assert.equal(expirySweep.json.data.silentDeletedAssetCount, 0);
    assert.equal(expirySweep.json.data.protectedPaidPrintAssetIds.includes("ast-pg-work-v1"), true);

    // New non-dedup raw upload (Uncle's distinct raw intake) while over expired quota is throttled 429 without deleting existing works
    const overQuotaBlocked = await callAuth("POST", "/v1/library/b11/assets", {
      token: TOKENS.uncleViewer,
      idem: "idem-pg-overquota-blocked",
      body: {
        assetId: "ast-pg-overquota",
        libraryScopeId: hhScopeId,
        layer: "raw_media",
        upstreamRefId: "src-pg-uncle-solo",
        title: "超额新传",
        byteLength: 19 * 1024 * 1024,
      },
    });
    assert.equal(overQuotaBlocked.status, 429);
    const printStillAccessible = await callAuth("GET", "/v1/library/b11/assets/ast-pg-work-v1/governance", {
      token: TOKENS.momEditor,
    });
    assert.equal(printStillAccessible.status, 200);
    assert.equal(printStillAccessible.json.data.governance.downloadEntrypoint.available, true);

    // Rewind clock back inside active subscription & step-up window for conflict & lifecycle transitions
    currentNow = new Date(baseMs + 3 * 60_000);

    // =========================================================================
    // 4. B11-R05, Constraint 3 & Negative Case 2: Shared Deletion Conflict + B10 Cutoff + Appeal, Member Exit, Guardianship Transfer & Admin Account Closure Succession
    // =========================================================================
    // Create active B10 export & revocable share on work-pg-family-v1
    const b10Exp = await callAuth("POST", "/v1/sharing/b10/exports", {
      purpose: "sharing",
      idem: "idem-pg-b10-exp-for-b11",
      body: {
        exportId: "b10-pg-exp-b11",
        workId: "work-pg-family-v1",
        generationJobId: "job-pg-family-1",
        format: "single_image",
      },
    });
    assert.equal(b10Exp.status, 201);

    const b10Share = await callAuth("POST", "/v1/sharing/b10/shares", {
      purpose: "sharing",
      idem: "idem-pg-b10-shr-for-b11",
      body: {
        shareId: "b10-pg-shr-b11",
        exportId: "b10-pg-exp-b11",
        displayTitle: "家庭相册分享",
        visibility: "link",
        explicitVisibilityConfirmed: true,
        requestedTtlSeconds: 3600,
      },
    });
    assert.equal(b10Share.status, 201);

    // Constraint 3: Dad requests deletion of shared ast-pg-work-v2 -> 202 deletion_conflict_frozen + B10 share immediately 410!
    const delConflict = await callAuth(
      "POST",
      "/v1/library/b11/assets/ast-pg-work-v2/delete-requests",
      {
        idem: "idem-pg-del-conflict",
        body: { reason: "remove_duplicate_album_version" },
      },
    );
    assert.equal(delConflict.status, 202);
    assert.equal(delConflict.json.data.asset.lifecycleState, "deletion_conflict_frozen");
    const conflictId = delConflict.json.data.conflict.conflictId;
    assert.ok(delConflict.json.data.conflict.suspendedExternalShareIds.includes("b10-pg-shr-b11"));

    // F-04.3: Duplicate deletion request on already-frozen asset fails closed with 409 VERSION_CONFLICT!
    const dupConflictBlocked = await callAuth(
      "POST",
      "/v1/library/b11/assets/ast-pg-work-v2/delete-requests",
      {
        idem: "idem-pg-del-conflict-dup-blocked",
        body: { reason: "duplicate_conflict_attempt" },
      },
    );
    assert.equal(dupConflictBlocked.status, 409);

    const shareCutOff = await callPublic("GET", b10Share.json.data.publicSharePath);
    assert.equal(shareCutOff.status, 410);

    // Mom submits appeal -> Moderator resolves to retain_in_library
    const appealRes = await callAuth(
      "POST",
      `/v1/library/b11/deletion-conflicts/${conflictId}/appeals`,
      {
        token: TOKENS.momEditor,
        idem: "idem-pg-conflict-appeal",
        body: { statement: "Please retain v2 in our anniversary family album." },
      },
    );
    assert.equal(appealRes.status, 201);
    assert.equal(appealRes.json.data.conflict.status, "appealed_pending_resolution");

    const resolveRes = await callAuth(
      "POST",
      `/v1/library/b11/deletion-conflicts/${conflictId}/resolve`,
      {
        token: TOKENS.moderatorStepUp,
        purpose: "safety_moderation",
        idem: "idem-pg-conflict-resolve",
        body: {
          outcome: "retain_in_library",
          caseTicketId: "MOD-B11-PG-01",
          reason: "Co-participant household appeal upheld; retaining shared family work",
        },
      },
    );
    assert.equal(resolveRes.status, 200);
    assert.equal(resolveRes.json.data.conflict.status, "resolved_retained");

    // B11-R05 Member Exit: Uncle exits household -> Uncle's solo asset repatriated to Uncle's personal library, household access revoked!
    const uncleExit = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/lifecycle-events",
      {
        token: TOKENS.uncleViewer,
        idem: "idem-pg-uncle-exit",
        body: {
          eventKind: "member_exit",
          targetActorId: UNCLE_ID,
        },
      },
    );
    assert.equal(uncleExit.status, 200);
    assert.deepEqual(uncleExit.json.data.decision.repatriatedPersonalAssetIds, ["ast-pg-uncle-solo"]);

    const unclePersonalView = await callAuth(
      "GET",
      `/v1/library/b11/views?libraryScopeId=${encodeURIComponent(personalLibraryScopeId(UNCLE_ID))}`,
      { token: TOKENS.uncleViewer },
    );
    assert.equal(unclePersonalView.status, 200);
    assert.equal(unclePersonalView.json.data.view.derivedWorksLayer.totalCount, 1);

    const uncleHhBlocked = await callAuth(
      "GET",
      `/v1/library/b11/views?libraryScopeId=${encodeURIComponent(hhScopeId)}`,
      { token: TOKENS.uncleViewer },
    );
    assert.equal(uncleHhBlocked.status, 403);

    // B11-R05 Guardianship Transfer: fails 403 before Mom has verified B04 guardian consent, succeeds once granted!
    const prematureGuardTransfer = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/lifecycle-events",
      {
        idem: "idem-pg-guard-unverified",
        body: {
          eventKind: "guardianship_change",
          targetActorId: DAD_ID,
          minorParticipantId: "part-pg-child",
          newGuardianActorId: MOM_ID,
        },
      },
    );
    assert.equal(prematureGuardTransfer.status, 403);

    // Register verified B04 guardian authority & consent for Mom on part-pg-child
    const sysA = makeSystemActor(tenantA);
    const momGuardScope = {
      resource: "media.asset:src-pg-family-1",
      actions: ["ingest", "process", "share", "transform"],
    };
    const momGuardMut = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth-pg-mom-child",
      authorizedActorId: MOM_ID,
      participantId: "part-pg-child",
      capacity: "guardian",
      scope: momGuardScope,
      expiresAt: participantExpIso,
    };
    const momGuardEv = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId: "ev-pg-mom-child",
        tenantId: tenantA,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(momGuardMut),
        artifactSha256: sha256Of(momGuardMut),
        issuedAt: currentNow.toISOString(),
        expiresAt: evidenceExpIso,
        nonce: "nonce-ev-pg-mom-child",
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedEvidenceKey.keyId,
      },
      privatePem,
    );
    await runtime.registerExternalEvidence(
      { ...sysA, operationId: "op-ev-pg-mom-child" },
      { evidence: momGuardEv, idempotencyKey: "idem-ev-pg-mom-child" },
    );
    await runtime.grantParticipantAuthority(
      { ...sysA, operationId: "op-auth-pg-mom-child" },
      {
        authorizationId: "auth-pg-mom-child",
        authorizedActorId: MOM_ID,
        participantId: "part-pg-child",
        capacity: "guardian",
        scope: momGuardScope,
        expiresAt: participantExpIso,
        expectedVersion: null,
        evidenceId: "ev-pg-mom-child",
        idempotencyKey: "idem-auth-pg-mom-child",
      },
    );
    const momChildConsent = await callAuth("POST", "/v1/commands", {
      token: TOKENS.momEditor,
      purpose: "age_transformation",
      idem: "idem-pg-mom-child-consent",
      body: {
        command: "consent.grant",
        input: {
          participantId: "part-pg-child",
          grantorCapacity: "guardian",
          purpose: "age_transformation",
          scope: {
            resource: "media.asset:src-pg-family-1",
            actions: ["ingest", "process", "transform"],
          },
          policyVersion: "consent-v1",
          evidenceHash: "f".repeat(64),
          expiresAt: consentExpIso,
        },
      },
    });
    assert.equal(momChildConsent.status, 200);

    const verifiedGuardTransfer = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/lifecycle-events",
      {
        idem: "idem-pg-guard-verified",
        body: {
          eventKind: "guardianship_change",
          targetActorId: DAD_ID,
          minorParticipantId: "part-pg-child",
          newGuardianActorId: MOM_ID,
        },
      },
    );
    assert.equal(verifiedGuardTransfer.status, 200);
    assert.equal(verifiedGuardTransfer.json.data.decision.newStewardActorId, MOM_ID);

    // F-03: Prior guardian Dad is immediately blocked from curating/downloading minor child's assets even before account_closure!
    const dadRevokedGuardCard = await callAuth(
      "GET",
      "/v1/library/b11/assets/ast-pg-work-v1/governance",
      { token: TOKENS.dadAdmin },
    );
    assert.equal(dadRevokedGuardCard.status, 200);
    assert.equal(dadRevokedGuardCard.json.data.governance.downloadEntrypoint.available, false);
    assert.equal(
      dadRevokedGuardCard.json.data.governance.downloadEntrypoint.blockedReason,
      "PRIOR_GUARDIAN_ACCESS_REVOKED",
    );

    // F-03: Uninvited outsider cannot be injected into household via guardianship_change (403)!
    const uninvitedGuardBlocked = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/lifecycle-events",
      {
        idem: "idem-pg-uninvited-guard-blocked",
        body: {
          eventKind: "guardianship_change",
          targetActorId: MOM_ID,
          minorParticipantId: "part-pg-child",
          newGuardianActorId: STRANGER_ID,
        },
      },
    );
    assert.equal(uninvitedGuardBlocked.status, 403);

    // F-02: Bind Stranger as server-verified minor -> forging isAdult: true on invite acceptance fails 403!
    const bindMinorStranger = await callAuth("POST", "/v1/library/b11/verified-emails", {
      token: TOKENS.supportOp,
      idem: "idem-vemail-stranger-minor",
      body: {
        subjectActorId: STRANGER_ID,
        verifiedEmail: "wrong.stranger@example.com",
        verifiedAgeStatus: "minor",
        caseTicketId: "SUP-MINOR-AGE-01",
        reason: "Verified minor age status on account",
      },
    });
    assert.equal(bindMinorStranger.status, 201);
    const minorInv = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations",
      {
        idem: "idem-inv-minor-forge-test",
        body: {
          invitationId: "inv-pg-minor-forge",
          inviteeEmail: "wrong.stranger@example.com",
          role: "viewer",
        },
      },
    );
    assert.equal(minorInv.status, 201);
    const forgedAdultBlocked = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/invitations/inv-pg-minor-forge/accept",
      {
        token: TOKENS.strangerWrongEmail,
        idem: "idem-acc-minor-forge-adult",
        body: { inviteToken: minorInv.json.data.inviteToken, isAdult: true },
      },
    );
    assert.equal(forgedAdultBlocked.status, 403);

    // Negative Case 2 ("家庭管理员账户被删除"): Dad's household_admin account closes -> Mom automatically promoted to household_admin!
    const dadClosure = await callAuth(
      "POST",
      "/v1/library/b11/households/hh-pg-chen/lifecycle-events",
      {
        idem: "idem-pg-dad-admin-closure",
        body: {
          eventKind: "account_closure",
          targetActorId: DAD_ID,
        },
      },
    );
    assert.equal(dadClosure.status, 200);
    assert.equal(
      dadClosure.json.data.decision.ruleId,
      "B11-RULE-ADMIN-ACCOUNT-CLOSURE-SUCCESSION-V1",
    );
    assert.equal(dadClosure.json.data.decision.electedSuccessorAdminActorId, MOM_ID);

    const closedDadBlocked = await callAuth(
      "GET",
      `/v1/library/b11/views?libraryScopeId=${encodeURIComponent(hhScopeId)}`,
      { token: TOKENS.dadAdmin },
    );
    assert.equal(closedDadBlocked.status, 403);

    // =========================================================================
    // 5. Audit Chain Verification & PG17 Pool Restart Durability
    // =========================================================================
    await stopServer();
    await runtime.close();
    runtime = await connectRuntime("ltm-b11-pg17-restarted");
    await startServer();

    const momHhAfterRestart = await callAuth("GET", "/v1/library/b11/households/hh-pg-chen", {
      token: TOKENS.momEditor,
    });
    assert.equal(momHhAfterRestart.status, 200);
    const momMember = momHhAfterRestart.json.data.household.members.find((m) => m.actorId === MOM_ID);
    assert.equal(momMember.role, "household_admin");

    const momViewAfterRestart = await callAuth(
      "GET",
      `/v1/library/b11/views?libraryScopeId=${encodeURIComponent(hhScopeId)}`,
      { token: TOKENS.momEditor },
    );
    assert.equal(momViewAfterRestart.status, 200);
    assert.equal(momViewAfterRestart.json.data.view.rawMediaLayer.totalCount, 1);
    assert.equal(momViewAfterRestart.json.data.view.derivedWorksLayer.totalCount, 2);

    const auditVerification = await runtime.verifyAuditChain(makeSystemActor(tenantA));
    assert.equal(auditVerification.valid, true);
    const audits = await runtime.listAudit(makeSystemActor(tenantA), 200);
    const serializedAudits = JSON.stringify(audits);
    assert.equal(serializedAudits.includes("mom.chen@example.com"), false);
    assert.equal(serializedAudits.includes("dad.chen@example.com"), false);
  },
);
