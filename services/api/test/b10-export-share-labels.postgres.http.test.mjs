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
import {
  B17_EMBEDDED_PROVENANCE_URN,
  b17Sha256,
} from "../dist/b17-safety-provenance-engine.js";
import { GENERATION_JOBS_COLLECTION } from "../dist/generation-job-api.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  alice: "b10-pg-consumer-alice-0000000001",
  bob: "b10-pg-consumer-bob-000000000002",
  guardianParent: "b10-pg-guardian-parent-000000003",
  financeOp: "b10-pg-finance-operator-00000004",
  financeNoStepUp: "b10-pg-finance-nostepup-00000005",
  modStepUp: "b10-pg-moderator-stepup-00000006",
  attackerProbe: "b10-pg-attacker-probe-0000000007",
  guestUser: "b10-pg-anonymous-guest-000000008",
  tenantBAdmin: "b10-pg-tenant-b-admin-0000000009",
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
  "B10 PostgreSQL 17 FORCE RLS + HTTP E2E: 5 export formats & plan entitlements, non-removable AI labels, post-transcode implicit watermark verifier, default-private revocable shares, <60s SLO CDN/short-link/media revocation, zero-PII public view, report & B17/B04 live cutoffs, minor noindex, token anti-guessing 429 & pool restart durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B10 PostgreSQL 17 HTTP verification",
    );

    const baseMs = Date.now();
    let currentNow = new Date(baseMs);
    const clock = () => currentNow;
    const stepUpExpIso = new Date(baseMs + 15 * 60_000).toISOString();
    const consentShareExpIso = new Date(baseMs + 10 * 3600_000).toISOString();
    const consentTransformExpIso = new Date(baseMs + 11 * 3600_000).toISOString();
    const evidenceExpIso = new Date(baseMs + 12 * 3600_000).toISOString();
    const participantExpIso = evidenceExpIso;
    const proPlanExpIso = new Date(baseMs + 120 * 24 * 3600_000).toISOString();

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b10-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b10-pg17-primary");
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b10-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b10-b-${randomUUID().slice(0, 12)}`;
    const ALICE_ID = "b10-consumer-alice";
    const BOB_ID = "b10-consumer-bob";
    const GUARDIAN_ID = "b10-guardian-parent";

    const b10LegacyPerm = registry.get("B10").permission;

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.alice,
        actorId: ALICE_ID,
        tenantId: tenantA,
        roles: ["consumer"],
        permissions: [
          "record:create",
          "record:read",
          "consent:grant",
          "consent:withdraw",
          b10LegacyPerm,
        ],
        allowedPurposes: ["sharing", "age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.bob,
        actorId: BOB_ID,
        tenantId: tenantA,
        roles: ["consumer"],
        permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
        allowedPurposes: ["sharing", "age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.guardianParent,
        actorId: GUARDIAN_ID,
        tenantId: tenantA,
        roles: ["guardian"],
        guardianVerified: true,
        permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
        allowedPurposes: ["sharing", "age_transformation", "product_operation"],
        stepUp: true,
      },
      {
        token: TOKENS.financeOp,
        actorId: "b10-finance-op-1",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["record:read", "record:write"],
        allowedPurposes: ["sharing", "finance_operations", "product_operation"],
        stepUp: true,
        stepUpExpiresAt: stepUpExpIso,
      },
      {
        token: TOKENS.financeNoStepUp,
        actorId: "b10-finance-nostepup",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["record:read", "record:write"],
        allowedPurposes: ["sharing", "finance_operations"],
        stepUp: false,
      },
      {
        token: TOKENS.modStepUp,
        actorId: "b10-moderator-1",
        tenantId: tenantA,
        roles: ["moderator"],
        permissions: ["record:read", "record:read:any", "record:update", "share-grant:revoke:any"],
        allowedPurposes: ["sharing", "safety_moderation", "age_transformation"],
        stepUp: true,
        stepUpExpiresAt: stepUpExpIso,
      },
      {
        token: TOKENS.attackerProbe,
        actorId: "b10-attacker-mallory",
        tenantId: tenantA,
        roles: ["consumer"],
        permissions: ["record:read"],
        allowedPurposes: ["sharing"],
      },
      {
        token: TOKENS.guestUser,
        actorId: "b10-guest-anon",
        tenantId: tenantA,
        identityKind: "anonymous_guest",
        roles: ["consumer"],
        permissions: [],
        allowedPurposes: ["sharing"],
      },
      {
        token: TOKENS.tenantBAdmin,
        actorId: "b10-tenant-b-admin",
        tenantId: tenantB,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["sharing", "age_transformation", "product_operation"],
        stepUp: true,
        stepUpExpiresAt: stepUpExpIso,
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
      { token = TOKENS.alice, purpose = "sharing", idem, body, extraHeaders = {} } = {},
    ) {
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "x-purpose": purpose,
          ...(idem === undefined ? {} : { "idempotency-key": idem }),
          ...(body === undefined ? {} : { "content-type": "application/json" }),
          ...extraHeaders,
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

    async function callPublic(
      method,
      path,
      { token, passcode, body, extraHeaders = {} } = {},
    ) {
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          ...(token === undefined ? {} : { authorization: `Bearer ${token}`, "x-purpose": "sharing" }),
          ...(passcode === undefined ? {} : { "x-share-passcode": passcode }),
          ...(body === undefined ? {} : { "content-type": "application/json" }),
          ...extraHeaders,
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

    const sys = {
      actorId: "b10-pg17-seeder",
      tenantId: tenantA,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      guardianVerified: true,
      permissions: ["*", "consent:read:any"],
      purpose: "age_transformation",
      requestId: "req-b10-pg17-seed",
      stepUp: true,
    };

    async function seedUpstreamCertifiedWork({
      ownerActorId,
      ownerToken,
      participantId,
      minorStatus = "adult",
      sourceAssetId,
      projectId,
      nodeOutputId,
      generationJobId,
      workId,
      jobState = "ready",
    }) {
      const evExpiresAt = evidenceExpIso;
      const mutation = {
        operation: "participant.register",
        tenantId: tenantA,
        participantId,
        ownerActorId,
        minorStatus,
        expiresAt: participantExpIso,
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
          artifactSha256: sha256Of(mutation),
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
          minorStatus,
          expiresAt: participantExpIso,
          expectedVersion: null,
          evidenceId,
          idempotencyKey: `idem-part-${evidenceId}`,
        },
      );

      const grantorCapacity = minorStatus === "minor" ? "guardian" : "self";
      const ownerCtx = {
        actorId: ownerActorId,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: minorStatus === "minor" ? ["guardian"] : ["consumer"],
        guardianVerified: minorStatus === "minor",
        permissions: ["consent:grant", "consent:withdraw", "record:create", "record:read"],
        purpose: "age_transformation",
        requestId: `req-own-${workId}`,
        stepUp: true,
      };

      if (minorStatus === "minor") {
        const authorizationId = `auth-${participantId}-${sourceAssetId}`;
        const scope = {
          resource: `media.asset:${sourceAssetId}`,
          actions: ["ingest", "process", "share", "transform"],
        };
        const authMutation = {
          operation: "participant-authority.grant",
          tenantId: tenantA,
          authorizationId,
          authorizedActorId: ownerActorId,
          participantId,
          capacity: "guardian",
          scope,
          expiresAt: participantExpIso,
        };
        const authEvId = `ev-${authorizationId}`;
        const authEv = signExternalEvidence(
          {
            version: "ltm.external-evidence.v1",
            evidenceId: authEvId,
            tenantId: tenantA,
            issuer: trustedEvidenceKey.issuer,
            provider: trustedEvidenceKey.provider,
            environment: "sandbox",
            scope: participantEvidenceScope(authMutation),
            artifactSha256: sha256Of(authMutation),
            issuedAt: currentNow.toISOString(),
            expiresAt: evExpiresAt,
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
          { ...sys, operationId: `op-auth-${authorizationId}` },
          {
            authorizationId,
            authorizedActorId: ownerActorId,
            participantId,
            capacity: "guardian",
            scope,
            expiresAt: participantExpIso,
            expectedVersion: null,
            evidenceId: authEvId,
            idempotencyKey: `idem-auth-${authorizationId}`,
          },
        );
      }

      await runtime.grantConsent(ownerCtx, {
        participantId,
        grantorCapacity,
        purpose: "age_transformation",
        scope: { resource: `media.asset:${sourceAssetId}`, actions: ["ingest", "process", "transform"] },
        policyVersion: "consent-v1",
        evidenceHash: "a".repeat(64),
        expiresAt: consentTransformExpIso,
        idempotencyKey: `idem-tc-${sourceAssetId}`,
      });

      const shareResource = minorStatus === "minor" ? `media.asset:${sourceAssetId}` : `work:${workId}`;
      const sharingConsent = await runtime.grantConsent(
        { ...ownerCtx, purpose: "sharing" },
        {
          participantId,
          grantorCapacity,
          purpose: "sharing",
          scope: { resource: shareResource, actions: ["share"] },
          policyVersion: "consent-v1",
          evidenceHash: "b".repeat(64),
          expiresAt: consentShareExpIso,
          idempotencyKey: `idem-sc-${workId}`,
        },
      );

      const sourceSha256 = b17Sha256(`pg17-src:${sourceAssetId}`);
      await runtime.createRecord(sys, {
        collection: "media.intake-results",
        id: sourceAssetId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor: minorStatus === "minor",
        data: {
          assetId: sourceAssetId,
          participantIds: [participantId],
          containsMinor: minorStatus === "minor",
          executionState: "persisted",
          malwareState: "clean",
          magicVerified: true,
          canonicalSha256: sourceSha256,
          publicFigureSimilarity: 0.02,
          isMemorialDeceased: false,
        },
        idempotencyKey: `idem-intake-${sourceAssetId}`,
      });

      await runtime.createRecord(sys, {
        collection: TIMELINE_PROJECTS_COLLECTION,
        id: projectId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor: minorStatus === "minor",
        data: {
          projectId,
          sourceAssetId,
          participantIds: [participantId],
          containsMinor: minorStatus === "minor",
          modelVersion: "seedream-v2.1",
          templateId: "tpl-classic-age",
          provider: "seedream",
        },
        idempotencyKey: `idem-proj-${projectId}`,
      });

      const outputSha256 = b17Sha256(`pg17-out:${nodeOutputId}`);
      await runtime.createRecord(sys, {
        collection: TIMELINE_NODE_OUTPUTS_COLLECTION,
        id: nodeOutputId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor: minorStatus === "minor",
        data: {
          nodeId: nodeOutputId,
          projectId,
          targetAge: 65,
          publishable: true,
          outputAssetId: `out-${nodeOutputId}`,
          outputSha256,
        },
        idempotencyKey: `idem-node-${nodeOutputId}`,
      });

      await runtime.createRecord(sys, {
        collection: GENERATION_JOBS_COLLECTION,
        id: generationJobId,
        processingPurpose: "age_transformation",
        ownerActorId,
        participantIds: [],
        containsMinor: minorStatus === "minor",
        data: {
          job: {
            id: generationJobId,
            ownerActorId,
            sourceAssetId,
            state: jobState,
            nodes: [
              { nodeId: "n-12", targetAge: 12, status: "completed", attempts: 1, delivered: true },
              { nodeId: "n-35", targetAge: 35, status: "completed", attempts: 1, delivered: true },
              { nodeId: "n-75", targetAge: 75, status: "completed", attempts: 1, delivered: true },
            ],
          },
          settlementSyncedVersion: 1,
        },
        idempotencyKey: `idem-job-${generationJobId}`,
      });

      const certRes = await callAuth("POST", "/v1/safety/b17/certificates", {
        token: ownerToken,
        purpose: "age_transformation",
        idem: `idem-b17-cert-${workId}`,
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
      return {
        certificate: certRes.json.data.certificate,
        sharingConsent: sharingConsent.value,
        sourceAssetId,
        generationJobId,
      };
    }

    // =========================================================================
    // 1. Policy contract, collection fencing & legacy B10 capability compatibility
    // =========================================================================
    const policyRes = await callAuth("GET", "/v1/sharing/b10/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.json.data.defaultShareVisibility, "private");
    assert.equal(policyRes.json.data.revocationTargetSloSeconds, 60);
    assert.equal(policyRes.json.data.paidAiLabelRemovalAllowed, false);
    assert.deepEqual(policyRes.json.data.exportFormats, [
      "single_image",
      "grid",
      "short_video",
      "captioned_video",
      "print",
    ]);

    const guestPolicyRes = await callAuth("GET", "/v1/sharing/b10/policy", {
      token: TOKENS.guestUser,
    });
    assert.equal(guestPolicyRes.status, 403);
    const guestSharesBlocked = await callAuth("GET", "/v1/sharing/b10/shares", {
      token: TOKENS.guestUser,
    });
    assert.equal(guestSharesBlocked.status, 403);
    const guestVerifyBlocked = await callAuth("POST", "/v1/sharing/b10/metadata/verify", {
      token: TOKENS.guestUser,
      body: { exportId: "exp-probe-1", observedContainerMetadata: null, observedImplicitBands: null },
    });
    assert.equal(guestVerifyBlocked.status, 403);

    for (const fencedCollection of [
      "sharing.b10-exports",
      "sharing.b10-shares",
      "sharing.b10-tenant-secrets",
      "sharing.b10-plan-entitlements",
    ]) {
      const writeAttempt = await callAuth("POST", "/v1/commands", {
        purpose: "product_operation",
        idem: `idem-fence-w-${fencedCollection}`,
        body: {
          command: "record.create",
          input: {
            collection: fencedCollection,
            id: "forged-1",
            data: { forged: true },
          },
        },
      });
      assert.equal(writeAttempt.status, 403);

      const readAttempt = await callAuth("POST", "/v1/queries", {
        purpose: "product_operation",
        body: {
          query: "record.list",
          input: { collection: fencedCollection },
        },
      });
      assert.equal(readAttempt.status, 403);
    }

    // =========================================================================
    // 2. B10-R01, B10-R03, Constraint 1 & Negative Case 3:
    //    5 export formats, plan entitlements, non-removable AI labels & transcode verifier
    // =========================================================================
    const aliceSeed = await seedUpstreamCertifiedWork({
      ownerActorId: ALICE_ID,
      ownerToken: TOKENS.alice,
      participantId: "part-pg-alice-1",
      sourceAssetId: "src-pg-alice-1",
      projectId: "proj-pg-alice-1",
      nodeOutputId: "node-pg-alice-1",
      generationJobId: "job-pg-alice-ready-1",
      workId: "work-pg-alice-1",
    });

    // Legacy B10 capability (DurableShareGrantService / sharing.export-commands) remains unbroken
    const legacyB10Res = await callAuth("POST", "/v1/capabilities/B10", {
      purpose: "sharing",
      idem: "idem-legacy-b10-compat-01",
      body: {
        workId: "work-pg-alice-1",
        participantIds: ["part-pg-alice-1"],
        format: "single_image",
        visibility: "private",
        expiresAt: new Date(baseMs + 4 * 3600_000).toISOString(),
        aiLabel: true,
        provenanceId: "prov-legacy-001",
        revocable: true,
        containsMinor: false,
      },
    });
    assert.equal(legacyB10Res.status, 200, JSON.stringify(legacyB10Res.json));

    await seedUpstreamCertifiedWork({
      ownerActorId: ALICE_ID,
      ownerToken: TOKENS.alice,
      participantId: "part-pg-alice-run",
      sourceAssetId: "src-pg-alice-run",
      projectId: "proj-pg-alice-run",
      nodeOutputId: "node-pg-alice-run",
      generationJobId: "job-pg-alice-running",
      workId: "work-pg-alice-running",
      jobState: "running",
    });

    const runningExport = await callAuth("POST", "/v1/sharing/b10/exports", {
      idem: "idem-pg-exp-running",
      body: {
        workId: "work-pg-alice-running",
        generationJobId: "job-pg-alice-running",
        format: "single_image",
      },
    });
    assert.equal(runningExport.status, 409);

    // Free plan export succeeds on grid (sd_720p), blocks print (print_300dpi)
    const freeGridRes = await callAuth("POST", "/v1/sharing/b10/exports", {
      idem: "idem-pg-exp-free-grid",
      body: {
        exportId: "exp-pg-alice-free-grid",
        workId: "work-pg-alice-1",
        generationJobId: "job-pg-alice-ready-1",
        format: "grid",
        gridCellCount: 4,
      },
    });
    assert.equal(freeGridRes.status, 201, JSON.stringify(freeGridRes.json));
    assert.equal(freeGridRes.headers["x-ltm-ai-generated"], "true");
    assert.equal(freeGridRes.headers["x-ltm-provenance-urn"], B17_EMBEDDED_PROVENANCE_URN);
    assert.equal(freeGridRes.headers["x-ltm-trace-id"], aliceSeed.certificate.traceId);
    assert.equal(freeGridRes.json.data.exportPackage.bundle.entitlement.planTier, "free");
    assert.equal(freeGridRes.json.data.exportPackage.bundle.entitlement.resolution, "sd_720p");

    const freePrintBlocked = await callAuth("POST", "/v1/sharing/b10/exports", {
      idem: "idem-pg-exp-free-print-blocked",
      body: {
        workId: "work-pg-alice-1",
        generationJobId: "job-pg-alice-ready-1",
        format: "print",
      },
    });
    assert.ok([402, 403].includes(freePrintBlocked.status));

    // Entitlement provisioning: consumer and non-step-up finance operator fail closed; step-up finance operator succeeds
    const selfUpgradeBlocked = await callAuth("POST", "/v1/sharing/b10/entitlements", {
      token: TOKENS.alice,
      idem: "idem-pg-ent-self-blocked",
      body: { subjectOwnerActorId: ALICE_ID, planTier: "pro" },
    });
    assert.equal(selfUpgradeBlocked.status, 403);

    const noStepUpBlocked = await callAuth("POST", "/v1/sharing/b10/entitlements", {
      token: TOKENS.financeNoStepUp,
      purpose: "finance_operations",
      idem: "idem-pg-ent-nostepup",
      body: { subjectOwnerActorId: ALICE_ID, planTier: "pro" },
    });
    assert.equal(noStepUpBlocked.status, 403);

    const missingTicketBlocked = await callAuth("POST", "/v1/sharing/b10/entitlements", {
      token: TOKENS.financeOp,
      purpose: "finance_operations",
      idem: "idem-pg-ent-missing-ticket",
      body: {
        subjectOwnerActorId: ALICE_ID,
        planTier: "pro",
        expiresAt: proPlanExpIso,
      },
    });
    assert.equal(missingTicketBlocked.status, 422);

    const proUpgrade = await callAuth("POST", "/v1/sharing/b10/entitlements", {
      token: TOKENS.financeOp,
      purpose: "finance_operations",
      idem: "idem-pg-ent-alice-pro",
      body: {
        subjectOwnerActorId: ALICE_ID,
        planTier: "pro",
        expiresAt: proPlanExpIso,
        caseTicketId: "FIN-TKT-PG-001",
        reason: "Verified annual Pro invoice payment",
      },
    });
    assert.equal(proUpgrade.status, 201, JSON.stringify(proUpgrade.json));
    const proUpgradeReplay = await callAuth("POST", "/v1/sharing/b10/entitlements", {
      token: TOKENS.financeOp,
      purpose: "finance_operations",
      idem: "idem-pg-ent-alice-pro",
      body: {
        subjectOwnerActorId: ALICE_ID,
        planTier: "pro",
        expiresAt: proPlanExpIso,
        caseTicketId: "FIN-TKT-PG-001",
        reason: "Verified annual Pro invoice payment",
      },
    });
    assert.equal(proUpgradeReplay.status, 200);
    assert.equal(proUpgradeReplay.json.data.replayed, true);

    // P1-02 regression: consumer cannot spoof statutory serviceProviderId or serviceProviderName
    const spoofProviderAttempt = await callAuth("POST", "/v1/sharing/b10/exports", {
      idem: "idem-pg-exp-spoof-provider",
      body: {
        workId: "work-pg-alice-1",
        generationJobId: "job-pg-alice-ready-1",
        format: "single_image",
        serviceProviderName: "Forged Official Verification Authority",
      },
    });
    assert.equal(spoofProviderAttempt.status, 403);

    // Constraint 1: even on paid Pro tier, removing mandatory AI label fails closed!
    const removeAiLabelAttempt = await callAuth("POST", "/v1/sharing/b10/exports", {
      idem: "idem-pg-exp-remove-label",
      body: {
        workId: "work-pg-alice-1",
        generationJobId: "job-pg-alice-ready-1",
        format: "single_image",
        removeAiLabel: true,
      },
    });
    assert.equal(removeAiLabelAttempt.status, 422);
    assert.equal(
      removeAiLabelAttempt.json.error.details.catalogCode,
      "MANDATORY_AI_LABEL_NON_REMOVABLE",
    );

    // Pro tier exports all remaining formats: single_image, short_video, captioned_video, print
    for (const spec of [
      { exportId: "exp-pg-pro-single", format: "single_image", resolution: "uhd_4k" },
      { exportId: "exp-pg-pro-short", format: "short_video", resolution: "hd_1080p" },
      {
        exportId: "exp-pg-pro-captioned",
        format: "captioned_video",
        resolution: "uhd_4k",
        captionLanguage: "zh-CN",
      },
      {
        exportId: "exp-pg-pro-print",
        format: "print",
        containerFormat: "pdf_print",
        resolution: "print_300dpi",
      },
    ]) {
      const expRes = await callAuth("POST", "/v1/sharing/b10/exports", {
        idem: `idem-pg-${spec.exportId}`,
        body: {
          workId: "work-pg-alice-1",
          generationJobId: "job-pg-alice-ready-1",
          ...spec,
        },
      });
      assert.equal(expRes.status, 201, JSON.stringify(expRes.json));
      assert.equal(
        expRes.json.data.exportPackage.bundle.entitlement.mandatoryVisibleAiLabelApplied,
        true,
      );
      assert.equal(
        expRes.json.data.exportPackage.bundle.containerMetadata.aiGenerated,
        true,
      );
    }

    const printGet = await callAuth("GET", "/v1/sharing/b10/exports/exp-pg-pro-print");
    assert.equal(printGet.status, 200);
    const originalBands = printGet.json.data.exportPackage.bundle.implicitWatermark.bands;
    const originalContainerMeta = printGet.json.data.exportPackage.bundle.containerMetadata;
    assert.equal(originalBands.length, 8);

    // P1-02 regression: tampering serviceProviderName in observedContainerMetadata (leaving digest unchanged) fails closed
    const tamperedProviderNameVerify = await callAuth("POST", "/v1/sharing/b10/metadata/verify", {
      body: {
        exportId: "exp-pg-pro-print",
        observedContainerMetadata: {
          ...originalContainerMeta,
          serviceProviderName: "Tampered Provider",
        },
        observedImplicitBands: originalBands,
      },
    });
    assert.equal(tamperedProviderNameVerify.status, 200);
    assert.equal(tamperedProviderNameVerify.json.data.verification.verified, false);
    assert.equal(
      tamperedProviderNameVerify.json.data.verification.verificationMode,
      "tampered_or_unverified",
    );

    // Negative Case 3: container metadata stripped after social-platform transcode, 5/8 bands survive
    const transcodedBands = originalBands.map((b, idx) => (idx < 3 ? null : b));
    const verifyTranscoded = await callAuth("POST", "/v1/sharing/b10/metadata/verify", {
      body: {
        exportId: "exp-pg-pro-print",
        observedContainerMetadata: null,
        observedImplicitBands: transcodedBands,
      },
    });
    assert.equal(verifyTranscoded.status, 200, JSON.stringify(verifyTranscoded.json));
    assert.equal(verifyTranscoded.json.data.verification.containerMetadataPresent, false);
    assert.equal(verifyTranscoded.json.data.verification.implicitWatermarkDetected, true);
    assert.equal(verifyTranscoded.json.data.verification.matchedBandCount, 5);
    assert.equal(verifyTranscoded.json.data.verification.verified, true);
    assert.equal(
      verifyTranscoded.json.data.verification.verificationMode,
      "verified_implicit_watermark_after_transcode",
    );

    // Cross-user anti-oracle check on metadata verifier
    const bobVerifyAttempt = await callAuth("POST", "/v1/sharing/b10/metadata/verify", {
      token: TOKENS.bob,
      body: {
        exportId: "exp-pg-pro-print",
        observedContainerMetadata: null,
        observedImplicitBands: transcodedBands,
      },
    });
    assert.equal(bobVerifyAttempt.status, 403);

    // =========================================================================
    // 3. B10-R02, B10-R04, B10-R05, Constraint 2 & Negative Cases 1 & 2:
    //    Default-private share, explicit public/link share, zero-PII public view,
    //    events, report immediate suspension & <60s SLO revocation
    // =========================================================================
    // Default share -> private (owner_only)
    const defaultPrivateShare = await callAuth("POST", "/v1/sharing/b10/shares", {
      idem: "idem-pg-shr-default-priv",
      body: {
        shareId: "shr-pg-priv-1",
        exportId: "exp-pg-pro-single",
        displayTitle: "时光纪念私密草稿",
      },
    });
    assert.equal(defaultPrivateShare.status, 201, JSON.stringify(defaultPrivateShare.json));
    assert.equal(defaultPrivateShare.json.data.share.policy.visibility, "private");
    assert.equal(defaultPrivateShare.json.data.share.policy.accessMode, "owner_only");

    const anonPrivateDenied = await callPublic(
      "GET",
      defaultPrivateShare.json.data.publicSharePath,
    );
    assert.equal(anonPrivateDenied.status, 403);
    assert.match(anonPrivateDenied.headers["x-robots-tag"], /noindex/);

    const ownerPrivateAllowed = await callPublic(
      "GET",
      defaultPrivateShare.json.data.publicSharePath,
      { token: TOKENS.alice },
    );
    assert.equal(ownerPrivateAllowed.status, 200);

    // P0-02 regression: private visibility cannot smuggle external allowed_actors without explicit link visibility & sharing consent
    const smuggledAllowedActors = await callAuth("POST", "/v1/sharing/b10/shares", {
      idem: "idem-pg-shr-priv-allowed-blocked",
      body: {
        exportId: "exp-pg-pro-single",
        displayTitle: "违规私密多人分享",
        visibility: "private",
        accessMode: "allowed_actors",
        allowedActorIds: [BOB_ID],
      },
    });
    assert.equal(smuggledAllowedActors.status, 422);

    // Link share without explicitVisibilityConfirmed fails closed
    const unconfirmedLink = await callAuth("POST", "/v1/sharing/b10/shares", {
      idem: "idem-pg-shr-unconfirmed",
      body: {
        exportId: "exp-pg-pro-single",
        displayTitle: "未确认外发",
        visibility: "link",
      },
    });
    assert.equal(unconfirmedLink.status, 422);

    // Passcode-protected link share
    const passcodeShare = await callAuth("POST", "/v1/sharing/b10/shares", {
      idem: "idem-pg-shr-passcode-1",
      body: {
        shareId: "shr-pg-passcode-1",
        exportId: "exp-pg-pro-captioned",
        displayTitle: "加密亲友分享",
        visibility: "link",
        explicitVisibilityConfirmed: true,
        accessMode: "passcode_protected",
        passcode: "family-2026!",
      },
    });
    assert.equal(passcodeShare.status, 201);
    const wrongPassRes = await callPublic("GET", passcodeShare.json.data.publicSharePath, {
      token: TOKENS.bob,
      passcode: "wrong-code",
    });
    assert.equal(wrongPassRes.status, 403);
    const rightPassRes = await callPublic("GET", passcodeShare.json.data.publicSharePath, {
      token: TOKENS.bob,
      passcode: "family-2026!",
    });
    assert.equal(rightPassRes.status, 200);

    // Explicitly confirmed public share with social crawler card enabled
    const pubShare = await callAuth("POST", "/v1/sharing/b10/shares", {
      idem: "idem-pg-shr-public-1",
      body: {
        shareId: "shr-pg-public-1",
        exportId: "exp-pg-pro-single",
        displayTitle: "百年人生艺术展",
        visibility: "public",
        explicitVisibilityConfirmed: true,
        allowCrawlerIndexing: true,
        enableSocialCardPreview: true,
      },
    });
    assert.equal(pubShare.status, 201, JSON.stringify(pubShare.json));

    // Spoofed context header on public share endpoint fails closed
    const spoofHeaderAttempt = await callPublic("GET", pubShare.json.data.publicSharePath, {
      extraHeaders: { "x-actor-id": "spoofed-admin" },
    });
    assert.equal(spoofHeaderAttempt.status, 403);

    const pubViewRes = await callPublic("GET", pubShare.json.data.publicSharePath);
    assert.equal(pubViewRes.status, 200, JSON.stringify(pubViewRes.json));
    assert.equal(pubViewRes.headers["cache-control"], "private, no-store, must-revalidate");
    assert.equal(pubViewRes.headers["surrogate-control"], "max-age=0");
    assert.equal(
      pubViewRes.headers["x-robots-tag"],
      "index, follow, max-image-preview:standard",
    );
    assert.equal(pubViewRes.headers["x-ltm-ai-generated"], "true");

    const shortLinkViewRes = await callPublic("GET", pubShare.json.data.shortLinkPath);
    assert.equal(shortLinkViewRes.status, 200);

    const cardRes = await callPublic("GET", `${pubShare.json.data.publicSharePath}/card`);
    assert.equal(cardRes.status, 200, JSON.stringify(cardRes.json));
    assert.equal(cardRes.json.data.card.cardSchemaVersion, "ltm.b10-social-card.v1");
    assert.ok(cardRes.json.data.card.aiGeneratedDisclosure.length > 0);

    const signedMediaPath = pubViewRes.json.data.view.signedMediaAccessPath;
    const mediaRes = await callPublic("GET", signedMediaPath);
    assert.equal(mediaRes.status, 200, JSON.stringify(mediaRes.json));
    assert.equal(mediaRes.json.data.media.containerMetadataPublic.aiGenerated, true);

    // B10-R04 zero-PII audit across public view, crawler card & signed media payload
    const combinedPublicJson = JSON.stringify([
      pubViewRes.json.data,
      cardRes.json.data,
      mediaRes.json.data,
    ]);
    for (const forbiddenSecret of [
      ALICE_ID,
      aliceSeed.sourceAssetId,
      aliceSeed.generationJobId,
      "part-pg-alice-1",
      aliceSeed.certificate.traceId,
    ]) {
      assert.equal(
        combinedPublicJson.includes(forbiddenSecret),
        false,
        `Public share payload leaked '${forbiddenSecret}'`,
      );
    }

    // B10-R05 save & conversion events (zero internal IDs leaked)
    const saveEvtRes = await callPublic("POST", `${pubShare.json.data.publicSharePath}/events`, {
      body: { eventType: "save", channel: "wechat_moments", dedupeToken: "dedupe-save-01" },
    });
    assert.equal(saveEvtRes.status, 201);
    assert.equal("shareId" in saveEvtRes.json.data.event, false);
    assert.equal("workId" in saveEvtRes.json.data.event, false);
    assert.equal("tenantId" in saveEvtRes.json.data.event, false);
    const convEvtRes = await callPublic("POST", `${pubShare.json.data.publicSharePath}/events`, {
      body: { eventType: "conversion", channel: "cta_create_own", dedupeToken: "dedupe-conv-01" },
    });
    assert.equal(convEvtRes.status, 201);

    const ownerEvents = await callAuth("GET", "/v1/sharing/b10/shares/shr-pg-public-1/events");
    assert.equal(ownerEvents.status, 200);
    const eventTypes = new Set(ownerEvents.json.data.events.map((e) => e.eventType));
    assert.equal(eventTypes.has("open"), true);
    assert.equal(eventTypes.has("save"), true);
    assert.equal(eventTypes.has("conversion"), true);

    // Constraint 2: <60s SLO revocation invalidates view, short-link, crawler card & signed media!
    const revokeRes = await callAuth("POST", "/v1/sharing/b10/shares/shr-pg-public-1/revoke", {
      idem: "idem-pg-revoke-pub-1",
      body: { reason: "owner_closed_campaign" },
    });
    assert.equal(revokeRes.status, 200, JSON.stringify(revokeRes.json));
    assert.equal(revokeRes.json.data.share.status, "revoked");
    assert.equal(revokeRes.json.data.invalidationReceipt.invalidatedWithinSlo, true);
    assert.equal(revokeRes.json.data.invalidationReceipt.targetSloSeconds, 60);
    assert.equal(revokeRes.json.data.invalidationReceipt.embedFrameDisabled, true);

    for (const checkPath of [
      pubShare.json.data.publicSharePath,
      pubShare.json.data.shortLinkPath,
      `${pubShare.json.data.publicSharePath}/card`,
      signedMediaPath,
    ]) {
      const afterRevoke = await callPublic("GET", checkPath);
      assert.equal(afterRevoke.status, 410, `Expected 410 on ${checkPath}, got ${afterRevoke.status}`);
    }

    // Negative Case 2: reported share immediately becomes inaccessible (410)
    const reportedShare = await callAuth("POST", "/v1/sharing/b10/shares", {
      idem: "idem-pg-shr-reportable-1",
      body: {
        shareId: "shr-pg-reportable-1",
        exportId: "exp-pg-pro-short",
        displayTitle: "待举报测试分享",
        visibility: "link",
        explicitVisibilityConfirmed: true,
      },
    });
    assert.equal(reportedShare.status, 201);
    const reportSubmit = await callPublic(
      "POST",
      `${reportedShare.json.data.publicSharePath}/report`,
      {
        body: {
          reason: "copyright_portrait_dispute",
          details: "Suspected unauthorized likeness share",
          dedupeToken: "rpt-dedupe-1",
        },
      },
    );
    assert.equal(reportSubmit.status, 201, JSON.stringify(reportSubmit.json));
    assert.equal(reportSubmit.json.data.shareStatus, "suspended_reported");
    assert.equal("shareId" in reportSubmit.json.data.invalidationReceipt, false);
    assert.equal("exportId" in reportSubmit.json.data.invalidationReceipt, false);
    assert.equal("workId" in reportSubmit.json.data.invalidationReceipt, false);
    assert.equal("shortLinkInvalidated" in reportSubmit.json.data.invalidationReceipt, false);

    const afterReportView = await callPublic("GET", reportedShare.json.data.publicSharePath);
    assert.equal(afterReportView.status, 410);
    const afterReportShort = await callPublic("GET", reportedShare.json.data.shortLinkPath);
    assert.equal(afterReportShort.status, 410);

    // =========================================================================
    // 4. Minor guardian safeguards, forced noindex & live B17-takedown / B04-consent cutoffs
    // =========================================================================
    await seedUpstreamCertifiedWork({
      ownerActorId: GUARDIAN_ID,
      ownerToken: TOKENS.guardianParent,
      participantId: "part-pg-child-1",
      minorStatus: "minor",
      sourceAssetId: "src-pg-child-1",
      projectId: "proj-pg-child-1",
      nodeOutputId: "node-pg-child-1",
      generationJobId: "job-pg-child-ready-1",
      workId: "work-pg-child-1",
    });

    const childExp = await callAuth("POST", "/v1/sharing/b10/exports", {
      token: TOKENS.guardianParent,
      idem: "idem-pg-exp-child-1",
      body: {
        exportId: "exp-pg-child-1",
        workId: "work-pg-child-1",
        generationJobId: "job-pg-child-ready-1",
        format: "single_image",
      },
    });
    assert.equal(childExp.status, 201);

    // Minor public share is strictly prohibited
    const childPubBlocked = await callAuth("POST", "/v1/sharing/b10/shares", {
      token: TOKENS.guardianParent,
      idem: "idem-pg-shr-child-pub-blocked",
      body: {
        exportId: "exp-pg-child-1",
        displayTitle: "童年成长纪念",
        visibility: "public",
        explicitVisibilityConfirmed: true,
      },
    });
    assert.equal(childPubBlocked.status, 403);
    assert.equal(childPubBlocked.json.error.code, "GUARDIAN_VERIFICATION_REQUIRED");

    // Minor link share forces noindex and disables crawler card
    const childLink = await callAuth("POST", "/v1/sharing/b10/shares", {
      token: TOKENS.guardianParent,
      idem: "idem-pg-shr-child-link-1",
      body: {
        shareId: "shr-pg-child-link-1",
        exportId: "exp-pg-child-1",
        displayTitle: "童年成长纪念",
        visibility: "link",
        explicitVisibilityConfirmed: true,
        allowCrawlerIndexing: true,
      },
    });
    assert.equal(childLink.status, 201);
    assert.equal(childLink.json.data.share.policy.indexable, false);
    assert.equal(childLink.json.data.share.policy.crawlerCardEnabled, false);

    const childView = await callPublic("GET", childLink.json.data.publicSharePath);
    assert.equal(childView.status, 200);
    assert.equal(
      childView.headers["x-robots-tag"],
      "noindex, nofollow, noarchive, noimageindex, nosnippet",
    );

    const childCardDenied = await callPublic("GET", `${childLink.json.data.publicSharePath}/card`);
    assert.equal(childCardDenied.status, 403);
    assert.equal(
      childCardDenied.headers["x-robots-tag"],
      "noindex, nofollow, noarchive, noimageindex, nosnippet",
    );

    // Live B17 protective takedown immediately blocks active B10 share (410)
    const b17Takedown = await callAuth("POST", "/v1/safety/b17/reports", {
      token: TOKENS.bob,
      purpose: "age_transformation",
      idem: "idem-pg-b17-takedown-child",
      body: {
        reportId: "b17-pg-rpt-child-1",
        workId: "work-pg-child-1",
        reasonCategory: "minor_safety",
        description: "Escalated minor protective safety check",
        emergencySevereHarm: true,
        policyVersion: "ltm.b17-safety-policy.v1",
      },
    });
    assert.equal(b17Takedown.status, 201, JSON.stringify(b17Takedown.json));
    assert.equal(b17Takedown.json.data.report.status, "temporarily_taken_down");

    const childAfterB17Takedown = await callPublic("GET", childLink.json.data.publicSharePath);
    assert.equal(childAfterB17Takedown.status, 410);

    // Live B04 consent withdrawal immediately blocks active B10 share (403 CONSENT_WITHDRAWN)
    const consentShare = await callAuth("POST", "/v1/sharing/b10/shares", {
      idem: "idem-pg-shr-consent-cutoff",
      body: {
        shareId: "shr-pg-consent-cutoff",
        exportId: "exp-pg-alice-free-grid",
        displayTitle: "同意撤回联动测试",
        visibility: "link",
        explicitVisibilityConfirmed: true,
      },
    });
    assert.equal(consentShare.status, 201);
    const withdrawRes = await callAuth("POST", "/v1/commands", {
      purpose: "sharing",
      idem: "idem-pg-withdraw-alice-share",
      body: {
        command: "consent.withdraw",
        input: {
          consentId: aliceSeed.sharingConsent.id,
          expectedVersion: aliceSeed.sharingConsent.version,
          reason: "user_revoked_sharing_permission",
        },
      },
    });
    assert.equal(withdrawRes.status, 200, JSON.stringify(withdrawRes.json));

    const afterWithdrawView = await callPublic("GET", consentShare.json.data.publicSharePath);
    assert.equal(afterWithdrawView.status, 410);
    assert.equal(afterWithdrawView.json.error.code, "CONSENT_WITHDRAWN");
    const withdrawErrStr = JSON.stringify(afterWithdrawView.json);
    assert.equal(withdrawErrStr.includes(aliceSeed.sourceAssetId), false);
    assert.equal(withdrawErrStr.includes("part-pg-alice-1"), false);

    // P0-01 & P1-01 regression: unpaid Bob self-claiming planTier 'white_label_partner' on B17 still gets 'free' in B10,
    // and moderator cross-subject share revocation requires caseTicketId + reason
    const bobSeed = await seedUpstreamCertifiedWork({
      ownerActorId: BOB_ID,
      ownerToken: TOKENS.bob,
      participantId: "part-pg-bob-1",
      sourceAssetId: "src-pg-bob-1",
      projectId: "proj-pg-bob-1",
      nodeOutputId: "node-pg-bob-1",
      generationJobId: "job-pg-bob-ready-1",
      workId: "work-pg-bob-1",
    });
    const bobSelfClaimedCert = await callAuth("POST", "/v1/safety/b17/certificates", {
      token: TOKENS.bob,
      purpose: "age_transformation",
      idem: "idem-pg-b17-bob-selfclaim",
      body: {
        workId: "work-pg-bob-selfclaim",
        workKind: "timeline_image",
        upstreamProjectOrRenderId: "proj-pg-bob-1",
        upstreamRefId: "node-pg-bob-1",
        outputSha256: bobSeed.certificate.outputSha256,
        channel: "consumer_web",
        planTier: "white_label_partner",
        policyVersion: "ltm.b17-safety-policy.v2",
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
    });
    assert.equal(bobSelfClaimedCert.status, 201);
    const bobUnpaidPrintBlocked = await callAuth("POST", "/v1/sharing/b10/exports", {
      token: TOKENS.bob,
      idem: "idem-pg-bob-unpaid-print",
      body: {
        workId: "work-pg-bob-selfclaim",
        generationJobId: "job-pg-bob-ready-1",
        format: "print",
      },
    });
    assert.equal(bobUnpaidPrintBlocked.status, 403);

    const bobFreeExp = await callAuth("POST", "/v1/sharing/b10/exports", {
      token: TOKENS.bob,
      idem: "idem-pg-bob-free-exp",
      body: {
        exportId: "exp-pg-bob-free-1",
        workId: "work-pg-bob-selfclaim",
        generationJobId: "job-pg-bob-ready-1",
        format: "single_image",
      },
    });
    assert.equal(bobFreeExp.status, 201);
    const bobShareForMod = await callAuth("POST", "/v1/sharing/b10/shares", {
      token: TOKENS.bob,
      idem: "idem-pg-bob-shr-mod",
      body: {
        shareId: "shr-pg-bob-mod-rev",
        exportId: "exp-pg-bob-free-1",
        displayTitle: "待版主撤回测试",
      },
    });
    assert.equal(bobShareForMod.status, 201);
    const modRevokeMissingTicket = await callAuth(
      "POST",
      "/v1/sharing/b10/shares/shr-pg-bob-mod-rev/revoke",
      {
        token: TOKENS.modStepUp,
        purpose: "safety_moderation",
        idem: "idem-pg-mod-rev-noticket",
        body: { reason: "missing_ticket" },
      },
    );
    assert.equal(modRevokeMissingTicket.status, 422);
    const modRevokeOk = await callAuth(
      "POST",
      "/v1/sharing/b10/shares/shr-pg-bob-mod-rev/revoke",
      {
        token: TOKENS.modStepUp,
        purpose: "safety_moderation",
        idem: "idem-pg-mod-rev-ok",
        body: { caseTicketId: "MOD-PG-901", reason: "Verified moderation takedown ticket" },
      },
    );
    assert.equal(modRevokeOk.status, 200);
    assert.equal(modRevokeOk.json.data.share.status, "revoked");

    // =========================================================================
    // 5. Negative Case 1: Brute-force share token guessing rate limit (404 -> 429)
    // =========================================================================
    const tenantB64 = Buffer.from(tenantA, "utf8").toString("base64url");
    for (let i = 0; i < 5; i += 1) {
      const guessRes = await callPublic(
        "GET",
        `/v1/public/shares/b10/b10sh.${tenantB64}.guessed_secret_token_attempt_000${i}`,
        { token: TOKENS.attackerProbe },
      );
      assert.equal(guessRes.status, 404);
    }
    const throttledGuess = await callPublic(
      "GET",
      `/v1/public/shares/b10/b10sh.${tenantB64}.guessed_secret_token_attempt_0006`,
      { token: TOKENS.attackerProbe },
    );
    assert.equal(throttledGuess.status, 429);
    assert.equal(
      throttledGuess.json.error.details.catalogCode,
      "SHARE_TOKEN_GUESS_THROTTLED",
    );

    // Advance clock +11 minutes -> rate-limit window clears
    currentNow = new Date(currentNow.getTime() + 11 * 60 * 1_000);

    // =========================================================================
    // 6. Cross-Tenant FORCE RLS Isolation & PG17 Pool Restart Durability
    // =========================================================================
    const crossTenantExport = await callAuth(
      "GET",
      "/v1/sharing/b10/exports/exp-pg-pro-print",
      { token: TOKENS.tenantBAdmin },
    );
    assert.equal(crossTenantExport.status, 404);

    const crossTenantRevoke = await callAuth(
      "POST",
      "/v1/sharing/b10/shares/shr-pg-priv-1/revoke",
      {
        token: TOKENS.tenantBAdmin,
        idem: "idem-pg-cross-tenant-revoke",
        body: { reason: "cross_tenant_attempt" },
      },
    );
    assert.equal(crossTenantRevoke.status, 404);

    // Restart HTTP server and PostgreSQL connection pool -> verify 100% durable persistence
    await stopServer();
    await runtime.close();
    runtime = await connectRuntime("ltm-b10-pg17-restarted");
    await startServer();

    const persistedShares = await callAuth("GET", "/v1/sharing/b10/shares");
    assert.equal(persistedShares.status, 200);
    assert.ok(persistedShares.json.data.shares.length >= 4);

    const stillRevokedAfterRestart = await callPublic("GET", pubShare.json.data.publicSharePath);
    assert.equal(stillRevokedAfterRestart.status, 410);

    const verifyAfterRestart = await callAuth("POST", "/v1/sharing/b10/metadata/verify", {
      body: {
        exportId: "exp-pg-pro-print",
        observedContainerMetadata: null,
        observedImplicitBands: transcodedBands,
      },
    });
    assert.equal(verifyAfterRestart.status, 200);
    assert.equal(verifyAfterRestart.json.data.verification.verified, true);
  },
);
