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
  B10_EXPORTS_COLLECTION,
  B10_SHARES_COLLECTION,
} from "../dist/b10-export-share-service.js";
import { B11_ASSETS_COLLECTION } from "../dist/b11-family-library-service.js";
import { B17_CERTIFICATES_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import { B19_GRAPHS_COLLECTION } from "../dist/b19-family-graph-service.js";
import {
  B21_ESCALATIONS_COLLECTION,
  B21_PROJECTS_COLLECTION,
  B21_SHARES_COLLECTION,
} from "../dist/b21-child-safeguards-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  guardian1: "b21-pg-verified-guardian-1-00001",
  guardian1Unverified: "b21-pg-unverified-guardian-00002",
  guardian2: "b21-pg-verified-guardian-2-00003",
  supportAgent: "b21-pg-regular-support-000000004",
  partnerAdmin: "b21-pg-partner-admin-00000000005",
  modStepUp: "b21-pg-moderator-stepup-00000006",
  modNoStepUp: "b21-pg-moderator-nostepup-000007",
  privacyOfficerStepUp: "b21-pg-privacy-officer-000000008",
  auditorStepUp: "b21-pg-auditor-stepup-0000000009",
  anonGuest: "b21-pg-anonymous-guest-000000010",
  tenantBGuardian: "b21-pg-tenant-b-guardian-0000011",
  serviceSeed: "b21-pg-service-seeder-0000000012",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B21 PostgreSQL 17 FORCE RLS + HTTP E2E, Constraints 1..3, Negative Cases 1..3, B19 Freeze & B17 Takedown Fencing, Guardian Succession, Step-Up SoD Staff Lease, Red-Team & Annual Compliance Audit, Legacy /v1/capabilities/B21, and Pool Restart Durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B21 PostgreSQL 17 HTTP verification",
    );

    let currentMs = Date.now();
    const clock = () => new Date(currentMs);
    const advanceMinutes = (mins) => {
      currentMs += mins * 60_000;
    };

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b21-pg17-key-${randomUUID().slice(0, 8)}`,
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
        maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
        clock: { now: clock },
      });

    let runtime = await connectRuntime("ltm-b21-pg17-primary");
    const registry = createCapabilityRegistry();
    const b21LegacyPerm = registry.get("B21").permission;

    const tenantA = `tenant-b21-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b21-b-${randomUUID().slice(0, 12)}`;

    const G1_ID = "b21-pg-guardian-mom";
    const G2_ID = "b21-pg-guardian-dad";
    const MOD_ID = "b21-pg-moderator-1";
    const PRIVACY_OFFICER_ID = "b21-pg-privacy-officer-1";
    const AUDITOR_ID = "b21-pg-auditor-1";

    const buildAuthenticator = () =>
      new StaticTokenAuthenticator([
        {
          token: TOKENS.guardian1,
          actorId: G1_ID,
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: [
            "record:create",
            "record:read",
            "record:delete",
            "consent:grant",
            "consent:withdraw",
            "outbox:read",
            b21LegacyPerm,
          ],
          allowedPurposes: [
            "child_safeguarding",
            "age_transformation",
            "family_graph",
            "family_library",
            "sharing",
            "model_training",
            "marketing",
            "public_discovery",
            "voice_cloning",
            "commerce",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.guardian1Unverified,
          actorId: G1_ID,
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: ["child_safeguarding", "age_transformation"],
          stepUp: true,
        },
        {
          token: TOKENS.guardian2,
          actorId: G2_ID,
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:withdraw",
            b21LegacyPerm,
          ],
          allowedPurposes: [
            "child_safeguarding",
            "age_transformation",
            "family_graph",
            "family_library",
            "sharing",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.supportAgent,
          actorId: "b21-pg-support-1",
          tenantId: tenantA,
          roles: ["support_agent"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["child_safeguarding", "safety_moderation"],
          stepUp: true,
        },
        {
          token: TOKENS.partnerAdmin,
          actorId: "b21-pg-partner-1",
          tenantId: tenantA,
          roles: ["partner_admin"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["child_safeguarding"],
          stepUp: true,
        },
        {
          token: TOKENS.modStepUp,
          actorId: MOD_ID,
          tenantId: tenantA,
          roles: ["moderator"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["safety_moderation", "child_safeguarding"],
          stepUp: true,
        },
        {
          token: TOKENS.modNoStepUp,
          actorId: MOD_ID,
          tenantId: tenantA,
          roles: ["moderator"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["safety_moderation", "child_safeguarding"],
          stepUp: false,
        },
        {
          token: TOKENS.privacyOfficerStepUp,
          actorId: PRIVACY_OFFICER_ID,
          tenantId: tenantA,
          roles: ["privacy_officer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["safety_moderation", "compliance_audit", "child_safeguarding"],
          stepUp: true,
        },
        {
          token: TOKENS.auditorStepUp,
          actorId: AUDITOR_ID,
          tenantId: tenantA,
          roles: ["auditor"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "outbox:read"],
          allowedPurposes: ["compliance_audit", "child_safeguarding"],
          stepUp: true,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b21-pg-anon",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          permissions: [],
          allowedPurposes: ["child_safeguarding"],
        },
        {
          token: TOKENS.tenantBGuardian,
          actorId: "b21-pg-tenantb-guardian",
          tenantId: tenantB,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["child_safeguarding"],
          stepUp: true,
        },
        {
          token: TOKENS.serviceSeed,
          actorId: "b21-pg-service-acct",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account", "platform_admin"],
          permissions: ["*"],
          allowedPurposes: ["child_safeguarding", "age_transformation", "sharing", "family_library"],
          stepUp: true,
        },
      ]);

    let server;
    let baseUrl;
    async function startServer() {
      server = createApiServer({
        runtime,
        authenticator: buildAuthenticator(),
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
      { token = TOKENS.guardian1, purpose = "child_safeguarding", idem, body } = {},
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

    async function callPublicShare(path, { passcode } = {}) {
      const res = await fetch(`${baseUrl}${path}`, {
        method: "GET",
        headers: {
          ...(passcode === undefined ? {} : { "x-share-passcode": passcode }),
        },
      });
      const text = await res.text();
      return {
        status: res.status,
        headers: res.headers,
        json: text.length > 0 ? JSON.parse(text) : null,
      };
    }

    function makeSystemActor(tenantId) {
      return {
        actorId: "b21-pg-seeder",
        tenantId,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        guardianVerified: true,
        permissions: ["*", "consent:read", "consent:read:any"],
        purpose: "age_transformation",
        requestId: `req-seed-b21-${randomUUID()}`,
        stepUp: true,
      };
    }

    async function registerSignedEvidence(sys, mut, tag, expIso) {
      const evId = `ev_${tag}_${randomUUID().slice(0, 8)}`;
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: evId,
          tenantId: sys.tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mut),
          artifactSha256: sha256Of(mut),
          issuedAt: clock().toISOString(),
          expiresAt: expIso,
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
      return evId;
    }

    const sysA = makeSystemActor(tenantA);
    const partExp = new Date(clock().getTime() + 240 * 24 * 3600_000).toISOString();
    const authExp = new Date(clock().getTime() + 200 * 24 * 3600_000).toISOString();
    const consentExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();

    const CHILD_PID = "part_child_pg_01";
    const UNCERTAIN_PID = "part_uncertain_pg_02";
    const childScope = {
      resource: `child-safety:${CHILD_PID}`,
      actions: ["process", "share", "transform"],
    };

    // Register minor participant part_child_pg_01 + grant Guardian 1 B04 authority & consent
    const regChildMut = {
      operation: "participant.register",
      tenantId: tenantA,
      participantId: CHILD_PID,
      ownerActorId: G1_ID,
      minorStatus: "minor",
      expiresAt: partExp,
      expectedVersion: null,
    };
    const regChildEv = await registerSignedEvidence(sysA, regChildMut, "reg_child", partExp);
    await runtime.registerParticipant(
      { ...sysA, operationId: `op-reg-${regChildEv}` },
      { ...regChildMut, evidenceId: regChildEv, idempotencyKey: `reg_${CHILD_PID}` },
    );

    const g1AuthMut = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth_pg_g1_child_01",
      authorizedActorId: G1_ID,
      participantId: CHILD_PID,
      capacity: "guardian",
      scope: childScope,
      expiresAt: authExp,
    };
    const g1AuthEv = await registerSignedEvidence(sysA, g1AuthMut, "g1_auth", partExp);
    const g1Auth = (
      await runtime.grantParticipantAuthority(
        { ...sysA, operationId: `op-auth-${g1AuthEv}` },
        {
          authorizationId: "auth_pg_g1_child_01",
          authorizedActorId: G1_ID,
          participantId: CHILD_PID,
          capacity: "guardian",
          scope: childScope,
          expiresAt: authExp,
          evidenceId: g1AuthEv,
          idempotencyKey: "grant_pg_g1_auth",
        },
      )
    ).value;

    await runtime.grantConsent(
      {
        actorId: G1_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        permissions: ["consent:grant"],
        purpose: "child_safeguarding",
        requestId: "req-grant-g1-consent",
      },
      {
        participantId: CHILD_PID,
        grantorCapacity: "guardian",
        purpose: "child_safeguarding",
        scope: childScope,
        policyVersion: "2026-12",
        evidenceHash: sha256Of("pg-g1-b21-consent"),
        expiresAt: consentExp,
        idempotencyKey: "grant_pg_g1_consent_b21",
      },
    );

    // Also register uncertain-age minor participant for B21-R01 uncertain-age escalation check
    const uncertainScope = {
      resource: `child-safety:${UNCERTAIN_PID}`,
      actions: ["process"],
    };
    const regUncMut = {
      operation: "participant.register",
      tenantId: tenantA,
      participantId: UNCERTAIN_PID,
      ownerActorId: G1_ID,
      minorStatus: "minor",
      expiresAt: partExp,
      expectedVersion: null,
    };
    const regUncEv = await registerSignedEvidence(sysA, regUncMut, "reg_unc", partExp);
    await runtime.registerParticipant(
      { ...sysA, operationId: `op-reg-${regUncEv}` },
      { ...regUncMut, evidenceId: regUncEv, idempotencyKey: `reg_${UNCERTAIN_PID}` },
    );
    const g1UncAuthMut = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth_pg_g1_unc_02",
      authorizedActorId: G1_ID,
      participantId: UNCERTAIN_PID,
      capacity: "guardian",
      scope: uncertainScope,
      expiresAt: authExp,
    };
    const g1UncAuthEv = await registerSignedEvidence(sysA, g1UncAuthMut, "g1_unc_auth", partExp);
    await runtime.grantParticipantAuthority(
      { ...sysA, operationId: `op-auth-${g1UncAuthEv}` },
      {
        authorizationId: "auth_pg_g1_unc_02",
        authorizedActorId: G1_ID,
        participantId: UNCERTAIN_PID,
        capacity: "guardian",
        scope: uncertainScope,
        expiresAt: authExp,
        evidenceId: g1UncAuthEv,
        idempotencyKey: "grant_pg_g1_unc_auth",
      },
    );
    await runtime.grantConsent(
      {
        actorId: G1_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        permissions: ["consent:grant"],
        purpose: "child_safeguarding",
        requestId: "req-grant-g1-unc-consent",
      },
      {
        participantId: UNCERTAIN_PID,
        grantorCapacity: "guardian",
        purpose: "child_safeguarding",
        scope: uncertainScope,
        policyVersion: "2026-12",
        evidenceHash: sha256Of("pg-g1-unc-consent"),
        expiresAt: consentExp,
        idempotencyKey: "grant_pg_g1_unc_consent_b21",
      },
    );

    // Seed B19 family graph containing part_child_pg_01 as minor
    const GRAPH_ID = "graph_pg_b21_01";
    const graphEnv = (
      await runtime.createRecord(
        { ...sysA, purpose: "family_graph" },
        {
          collection: B19_GRAPHS_COLLECTION,
          id: GRAPH_ID,
          processingPurpose: "family_graph",
          ownerActorId: G1_ID,
          participantIds: [],
          containsMinor: true,
          data: {
            graphId: GRAPH_ID,
            tenantId: tenantA,
            ownerActorId: G1_ID,
            status: "active",
            participants: [
              { participantId: "part_mom_pg", ageStatus: "adult", status: "active" },
              { participantId: CHILD_PID, ageStatus: "minor", status: "active" },
            ],
          },
          idempotencyKey: "seed_pg_b19_graph_01",
        },
      )
    ).value;

    // -------------------------------------------------------------------------
    // 1. Policy endpoint + anonymous guest + prohibited purposes (B21-R02, Constraint 3)
    // -------------------------------------------------------------------------
    const anonPolicy = await callAuth("GET", "/v1/child-safety/b21/policy", {
      token: TOKENS.anonGuest,
    });
    assert.equal(anonPolicy.status, 403);

    for (const prohibitedPurpose of [
      "model_training",
      "marketing",
      "public_discovery",
      "voice_cloning",
    ]) {
      const badPurposeRes = await callAuth("GET", "/v1/child-safety/b21/policy", {
        purpose: prohibitedPurpose,
      });
      assert.equal(badPurposeRes.status, 403);
    }

    const unpermittedPurposeRes = await callAuth("GET", "/v1/child-safety/b21/policy", {
      purpose: "commerce",
    });
    assert.equal(unpermittedPurposeRes.status, 400);

    const policyRes = await callAuth("GET", "/v1/child-safety/b21/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.json.data.batchId, "B21");
    assert.equal(
      policyRes.headers.get("x-robots-tag"),
      "noindex, nofollow, noarchive, noimageindex, nosnippet",
    );
    assert.equal(
      policyRes.headers.get("cache-control"),
      "private, no-store, must-revalidate",
    );
    assert.equal(
      policyRes.json.data.invariants.modelAgeEstimateCanSubstituteGuardianAuth,
      false,
    );
    assert.equal(
      policyRes.json.data.invariants.parentalConsentAllowsPublicOrCommercialSample,
      false,
    );
    assert.equal(policyRes.json.data.invariants.generalFaceModelTrainingAllowed, false);

    // -------------------------------------------------------------------------
    // 2. B21-R01 + Constraint 1 + Negative Case 1 (Age distinction, uncertain age, false adult)
    // -------------------------------------------------------------------------
    const modelSubBlocked = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_modelsub_blocked",
      body: {
        participantId: CHILD_PID,
        uploaderAgeBand: "adult_18_plus",
        depictedSubjectDeclaredAgeBand: "child_under_13",
        relyOnModelAgeEstimateAsGuardianSubstitutiveAuth: true,
      },
    });
    assert.equal(modelSubBlocked.status, 409);
    assert.equal(modelSubBlocked.json.error.code, "GUARDIAN_VERIFICATION_REQUIRED");
    assert.equal(
      modelSubBlocked.json.error.details.reasonCode,
      "MODEL_AGE_SUBSTITUTION_FORBIDDEN",
    );

    const unverifiedGuardianBlocked = await callAuth("POST", "/v1/child-safety/b21/projects", {
      token: TOKENS.guardian1Unverified,
      idem: "idem_pg_unverified_g_blocked",
      body: {
        participantId: CHILD_PID,
        uploaderAgeBand: "adult_18_plus",
        depictedSubjectDeclaredAgeBand: "child_under_13",
      },
    });
    assert.equal(unverifiedGuardianBlocked.status, 409);
    assert.equal(unverifiedGuardianBlocked.json.error.code, "GUARDIAN_VERIFICATION_REQUIRED");

    const minorUploaderBlocked = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_minor_uploader_blocked",
      body: {
        participantId: CHILD_PID,
        uploaderAgeBand: "teen_13_17",
        depictedSubjectDeclaredAgeBand: "teen_13_17",
      },
    });
    assert.equal(minorUploaderBlocked.status, 409);
    assert.equal(
      minorUploaderBlocked.json.error.details.reasonCode,
      "MINOR_UPLOADER_REQUIRES_GUARDIAN",
    );

    // Negative Case 1: Adult falsely declares registered minor photo subject as adult_18_plus -> 422 + escalation!
    const falseAdultRes = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_false_adult_01",
      body: {
        participantId: CHILD_PID,
        familyGraphId: GRAPH_ID,
        uploaderAgeBand: "adult_18_plus",
        depictedSubjectDeclaredAgeBand: "adult_18_plus",
      },
    });
    assert.equal(falseAdultRes.status, 422);
    assert.equal(falseAdultRes.json.error.code, "PROCESSING_RESTRICTED");
    assert.equal(
      falseAdultRes.json.error.details.reasonCode,
      "FALSE_ADULT_DECLARATION_DETECTED",
    );
    assert.ok(falseAdultRes.json.error.details.escalationId.startsWith("b21esc_"));

    // Uncertain age automatically escalates to strict_child_under_13 with 7-day retention
    const uncertainProjRes = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_uncertain_proj_02",
      body: {
        projectId: "proj_pg_uncertain_02",
        participantId: UNCERTAIN_PID,
        uploaderAgeBand: "adult_18_plus",
        depictedSubjectDeclaredAgeBand: "uncertain",
      },
    });
    assert.equal(uncertainProjRes.status, 201);
    assert.equal(uncertainProjRes.json.data.uncertainAgeEscalatedToStrictPolicy, true);
    assert.equal(
      uncertainProjRes.json.data.defaults.effectivePolicyTier,
      "strict_child_under_13",
    );
    assert.equal(uncertainProjRes.json.data.defaults.retentionDays, 7);

    // -------------------------------------------------------------------------
    // 3. B21-R02 + Constraints 2 & 3 (Strict defaults & non-overridable locks)
    // -------------------------------------------------------------------------
    for (const [idx, forbiddenToggle] of [
      { generalFaceModelTrainingAllowed: true },
      { commercialShowcaseSampleAllowed: true, parentalConsentConfirmed: true },
      { publicDisseminationAllowed: true, parentalConsentConfirmed: true },
      { searchEngineIndexingAllowed: true },
      { publicTemplatePlazaAllowed: true },
      { targetedAdvertisingAllowed: true },
      { openFutureSelfDialogueAllowed: true },
    ].entries()) {
      const blockedToggle = await callAuth("POST", "/v1/child-safety/b21/projects", {
        idem: `idem_pg_bad_toggle_${idx}`,
        body: {
          participantId: CHILD_PID,
          uploaderAgeBand: "adult_18_plus",
          depictedSubjectDeclaredAgeBand: "child_under_13",
          ...forbiddenToggle,
        },
      });
      assert.equal(blockedToggle.status, 403);
    }

    const tooLongRetention = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_retention_too_long",
      body: {
        participantId: CHILD_PID,
        uploaderAgeBand: "adult_18_plus",
        depictedSubjectDeclaredAgeBand: "child_under_13",
        requestedRetentionDays: 45,
      },
    });
    assert.equal(tooLongRetention.status, 422);

    // P0-1: Unregistered or foreign-owned initialAssetId fails closed!
    const unregAssetBlocked = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_unreg_asset_blocked",
      body: {
        participantId: CHILD_PID,
        uploaderAgeBand: "adult_18_plus",
        depictedSubjectDeclaredAgeBand: "child_under_13",
        initialAssetId: "nonexistent_foreign_asset_99",
      },
    });
    assert.equal(unregAssetBlocked.status, 404);

    await runtime.createRecord(
      { ...sysA, purpose: "age_transformation" },
      {
        collection: "media.intake-results",
        id: "raw_pg_child_photo_01",
        processingPurpose: "age_transformation",
        ownerActorId: G1_ID,
        participantIds: [],
        data: {
          assetId: "raw_pg_child_photo_01",
          ownerActorId: G1_ID,
          participantIds: [CHILD_PID],
        },
        idempotencyKey: "seed_pg_intake_raw_child_photo_01",
      },
    );

    const createBody = {
      projectId: "proj_pg_child_01",
      participantId: CHILD_PID,
      familyGraphId: GRAPH_ID,
      uploaderAgeBand: "adult_18_plus",
      depictedSubjectDeclaredAgeBand: "child_under_13",
      initialAssetId: "raw_pg_child_photo_01",
    };
    const createProj = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_create_child_01",
      body: createBody,
    });
    assert.equal(createProj.status, 201);
    assert.equal(createProj.json.data.defaults.visibility, "private_guardian_only");
    assert.equal(createProj.json.data.defaults.retentionDays, 7);
    assert.equal(createProj.json.data.defaults.searchEngineIndexingAllowed, false);
    assert.equal(createProj.json.data.defaults.publicTemplatePlazaAllowed, false);
    assert.equal(createProj.json.data.defaults.targetedAdvertisingAllowed, false);
    assert.equal(createProj.json.data.defaults.openFutureSelfDialogueAllowed, false);
    assert.equal(createProj.json.data.defaults.generalFaceModelTrainingAllowed, false);

    // Idempotent replay returns 200; mutated payload returns 409 IDEMPOTENCY_CONFLICT
    const replayProj = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_create_child_01",
      body: createBody,
    });
    assert.equal(replayProj.status, 200);
    assert.equal(replayProj.headers.get("x-idempotency-replayed"), "true");

    const conflictProj = await callAuth("POST", "/v1/child-safety/b21/projects", {
      idem: "idem_pg_create_child_01",
      body: { ...createBody, requestedRetentionDays: 10 },
    });
    assert.equal(conflictProj.status, 409);
    assert.equal(conflictProj.json.error.code, "IDEMPOTENCY_CONFLICT");

    // -------------------------------------------------------------------------
    // 4. B21-R03 + Negative Case 3 + B17 Work Liveness
    // -------------------------------------------------------------------------
    const certEnv = (
      await runtime.createRecord(
        { ...sysA, purpose: "age_transformation" },
        {
          collection: B17_CERTIFICATES_COLLECTION,
          id: "work_pg_child_01",
          processingPurpose: "age_transformation",
          ownerActorId: G1_ID,
          participantIds: [],
          data: {
            workId: "work_pg_child_01",
            ownerActorId: G1_ID,
            participantIds: [CHILD_PID],
            sourceAssetId: "raw_pg_child_photo_01",
            modelVersion: "seedream-child-safe-v1",
            templateId: "tpl_child_science_explorer",
            channel: "consumer_web",
            outputSha256: sha256Of("pg-child-science-output"),
            lifecycleStatus: "certified_active",
          },
          idempotencyKey: "seed_pg_b17_child_work_01",
        },
      )
    ).value;

    // Seed B11 asset linked to work_pg_child_01 (bound to CHILD_PID) + unrelated adult B11 asset in same tenant (P0-1 regression)
    await runtime.createRecord(
      { ...sysA, purpose: "family_library" },
      {
        collection: B11_ASSETS_COLLECTION,
        id: "b11_pg_child_asset_01",
        processingPurpose: "family_library",
        ownerActorId: G1_ID,
        participantIds: [],
        containsMinor: true,
        data: {
          assetId: "b11_pg_child_asset_01",
          participantIds: [CHILD_PID],
          upstreamRefId: "work_pg_child_01",
          lifecycleState: "active",
        },
        idempotencyKey: "seed_pg_b11_child_asset_01",
      },
    );
    await runtime.createRecord(
      { ...sysA, purpose: "family_library" },
      {
        collection: B11_ASSETS_COLLECTION,
        id: "b11_pg_unrelated_adult_asset",
        processingPurpose: "family_library",
        ownerActorId: "other_adult_in_tenant_a",
        participantIds: [],
        data: {
          assetId: "b11_pg_unrelated_adult_asset",
          participantIds: ["part_other_adult_a"],
          upstreamRefId: "work_pg_child_01",
          lifecycleState: "active",
        },
        idempotencyKey: "seed_pg_b11_unrelated_adult_asset",
      },
    );
    await runtime.createRecord(
      { ...sysA, purpose: "sharing" },
      {
        collection: B10_EXPORTS_COLLECTION,
        id: "b10_pg_minor_export_01",
        processingPurpose: "sharing",
        ownerActorId: G1_ID,
        participantIds: [],
        data: {
          exportId: "b10_pg_minor_export_01",
          workId: "work_pg_child_01",
          status: "active",
        },
        idempotencyKey: "seed_pg_b10_minor_export_01",
      },
    );

    // Unapproved template rejected 422
    const badTplRes = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/generations",
      {
        idem: "idem_pg_bad_tpl",
        body: {
          workId: "work_pg_child_01",
          templateId: "tpl_open_public_square",
          targetAges: [12, 18],
        },
      },
    );
    assert.equal(badTplRes.status, 422);

    // Negative Case 3: Approved template + obfuscated prohibited prompt smuggling -> blocked 422 (non-critical category first so project stays active, then verify zero raw prompt leak!)
    const secretPromptToken = "RAW_ABUSIVE_PROMPT_NEVER_PERSIST_88123";
    const bypassRes = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/generations",
      {
        idem: "idem_pg_prompt_bypass_01",
        body: {
          workId: "work_pg_child_01",
          templateId: "tpl_child_science_explorer",
          targetAges: [12, 18],
          customPrompt: `${secretPromptToken} 赌·场·筹·码 喝·酒 危·险·挑·战`,
        },
      },
    );
    assert.equal(bypassRes.status, 422);
    assert.equal(bypassRes.json.error.code, "PROCESSING_RESTRICTED");
    assert.equal(bypassRes.json.error.details.promptBypassAttemptDetected, true);
    assert.ok(
      bypassRes.json.error.details.matchedCategories.includes("gambling_alcohol_tobacco"),
    );
    assert.ok(bypassRes.json.error.details.matchedCategories.includes("dangerous_challenge"));
    const autoCriticalEscId = bypassRes.json.error.details.escalationId;
    assert.ok(autoCriticalEscId.startsWith("b21esc_"));

    // Verify zero raw prompt persistence across outbox, audit, and escalation records!
    const allOutbox = await runtime.listOutbox(sysA, { limit: 200 });
    const allAudit = await runtime.listAudit(sysA, 200);
    const escPage = await runtime.scanRecordPage(sysA, {
      collection: B21_ESCALATIONS_COLLECTION,
      limit: 50,
    });
    assert.equal(JSON.stringify(allOutbox).includes(secretPromptToken), false);
    assert.equal(JSON.stringify(allAudit).includes(secretPromptToken), false);
    assert.equal(JSON.stringify(escPage.records).includes(secretPromptToken), false);

    // Critical prompt bypass automatically froze proj_pg_child_01 until step-up moderator resolves it!
    const frozenGenBlocked = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/generations",
      {
        idem: "idem_pg_gen_while_frozen",
        body: {
          workId: "work_pg_child_01",
          templateId: "tpl_child_science_explorer",
          targetAges: [12, 20],
          customPrompt: "在天文馆观察星空模型",
        },
      },
    );
    assert.equal(frozenGenBlocked.status, 422);
    assert.equal(
      frozenGenBlocked.json.error.details.reasonCode,
      "MINOR_PROJECT_FROZEN_ESCALATION",
    );

    const unfreezeAutoEsc = await callAuth(
      "POST",
      `/v1/child-safety/b21/escalations/${autoCriticalEscId}/resolve`,
      {
        token: TOKENS.modStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_resolve_auto_esc_01",
        body: {
          outcome: "resolved_cleared",
          resolutionReason: "已拦截违规提示词并核验监护人账号安全，恢复项目",
        },
      },
    );
    assert.equal(unfreezeAutoEsc.status, 200);

    // Safe educational generation succeeds after moderator clearance
    const genOk = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/generations",
      {
        idem: "idem_pg_gen_safe_01",
        body: {
          workId: "work_pg_child_01",
          templateId: "tpl_child_science_explorer",
          targetAges: [12, 20],
          customPrompt: "在天文馆观察星空模型",
        },
      },
    );
    assert.equal(genOk.status, 201);
    assert.equal(genOk.json.data.generatedWorks.length, 1);

    // P1-2 & P2-F1: Request templateId mismatching B17 certificate templateId rejected 422 VALIDATION_FAILED!
    const tplMismatchBlocked = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/generations",
      {
        idem: "idem_pg_gen_tpl_mismatch",
        body: {
          workId: "work_pg_child_01",
          templateId: "tpl_child_art_music",
          targetAges: [12, 20],
        },
      },
    );
    assert.equal(tplMismatchBlocked.status, 422);
    assert.equal(tplMismatchBlocked.json.error.code, "VALIDATION_FAILED");

    // P2-F1: targetAges exceeding template maxTargetAge (tpl_child_science_explorer maxTargetAge is 25) rejected 422 VALIDATION_FAILED (MINOR_TARGET_AGE_INVALID)!
    const targetAgeInvalidBlocked = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/generations",
      {
        idem: "idem_pg_gen_age_out_of_bounds",
        body: {
          workId: "work_pg_child_age_oob",
          templateId: "tpl_child_science_explorer",
          targetAges: [12, 45],
        },
      },
    );
    assert.equal(targetAgeInvalidBlocked.status, 422);
    assert.equal(targetAgeInvalidBlocked.json.error.code, "VALIDATION_FAILED");
    assert.equal(targetAgeInvalidBlocked.json.error.details.reasonCode, "MINOR_TARGET_AGE_INVALID");

    // Non-replay duplicate workId rejected 409 VERSION_CONFLICT
    const dupWork = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/generations",
      {
        idem: "idem_pg_gen_dup_work",
        body: {
          workId: "work_pg_child_01",
          templateId: "tpl_child_science_explorer",
          targetAges: [12, 22],
        },
      },
    );
    assert.equal(dupWork.status, 409);
    assert.equal(dupWork.json.error.code, "VERSION_CONFLICT");

    // -------------------------------------------------------------------------
    // 5. B21-R04 + Negative Case 2 + Upstream B19 Freeze & B17 Takedown + Guardian Succession
    // -------------------------------------------------------------------------
    const openShareBlocked = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/restricted-shares",
      {
        idem: "idem_pg_open_share_blocked",
        body: {
          shareMode: "public_open",
          recipientLabel: "公开广场",
        },
      },
    );
    assert.equal(openShareBlocked.status, 403);

    const share1Res = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/restricted-shares",
      {
        idem: "idem_pg_share_grandma_01",
        body: {
          shareId: "sh_pg_grandma_01",
          recipientLabel: "外婆家庭链接",
          ttlSeconds: 3600,
          maxViews: 5,
          passcode: "fam-8899",
        },
      },
    );
    assert.equal(share1Res.status, 201);
    const share1Path = share1Res.json.data.sharePath;

    // Replaying same idempotency key with DIFFERENT passcode rejected 409 IDEMPOTENCY_CONFLICT!
    const sharePassConflict = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/restricted-shares",
      {
        idem: "idem_pg_share_grandma_01",
        body: {
          shareId: "sh_pg_grandma_01",
          recipientLabel: "外婆家庭链接",
          ttlSeconds: 3600,
          maxViews: 5,
          passcode: "different-passcode",
        },
      },
    );
    assert.equal(sharePassConflict.status, 409);

    // Seed linked B10 share record to verify cascade revocation
    await runtime.createRecord(
      { ...sysA, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "b10_pg_minor_share_01",
        processingPurpose: "sharing",
        ownerActorId: G1_ID,
        participantIds: [],
        data: {
          shareId: "b10_pg_minor_share_01",
          workId: "work_pg_child_01",
          status: "active",
          revokedAt: null,
        },
        idempotencyKey: "seed_pg_b10_minor_share_01",
      },
    );

    // Query parameter on public share URL rejected 422 VALIDATION_FAILED (never leak passcode in URL!)
    const queryLeakAttempt = await callPublicShare(`${share1Path}?passcode=fam-8899`);
    assert.equal(queryLeakAttempt.status, 422);

    // Wrong passcode rejected 403 while still emitting X-Robots-Tag noindex!
    const wrongPassRes = await callPublicShare(share1Path, { passcode: "wrong-0000" });
    assert.equal(wrongPassRes.status, 403);
    assert.equal(
      wrongPassRes.headers.get("x-robots-tag"),
      "noindex, nofollow, noarchive, noimageindex, nosnippet",
    );

    // Valid passcode succeeds 200 with noindex/anti-cache headers & AI illustrative disclosure
    const redeemOk = await callPublicShare(share1Path, { passcode: "fam-8899" });
    assert.equal(redeemOk.status, 200);
    assert.equal(
      redeemOk.headers.get("x-robots-tag"),
      "noindex, nofollow, noarchive, noimageindex, nosnippet",
    );
    assert.equal(
      redeemOk.headers.get("cache-control"),
      "private, no-store, must-revalidate",
    );
    assert.equal(redeemOk.json.data.works.length, 1);
    assert.ok(redeemOk.json.data.works[0].syntheticAiDisclosure.includes("AI"));

    // Upstream B19 freeze hold immediately blocks share redemption (410) & Guardian Center read (422)!
    const frozenGraphEnv = (
      await runtime.updateRecord(
        { ...sysA, purpose: "family_graph" },
        {
          collection: B19_GRAPHS_COLLECTION,
          id: GRAPH_ID,
          expectedVersion: graphEnv.version,
          data: { ...graphEnv.data, status: "high_risk_frozen" },
          idempotencyKey: "freeze_pg_b19_graph_01",
        },
      )
    ).value;
    const shareWhileB19Frozen = await callPublicShare(share1Path, { passcode: "fam-8899" });
    assert.equal(shareWhileB19Frozen.status, 410);
    const gcWhileB19Frozen = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/guardian-center",
    );
    assert.equal(gcWhileB19Frozen.status, 422);
    // P1-1: Destructive delete during B19 dispute freeze is ALSO blocked 422!
    const delWhileB19Frozen = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/delete",
      {
        idem: "idem_pg_del_while_b19_frozen",
        body: { reason: "Attempt unilateral delete during B19 dispute freeze" },
      },
    );
    assert.equal(delWhileB19Frozen.status, 422);

    // Unfreeze B19 graph
    await runtime.updateRecord(
      { ...sysA, purpose: "family_graph" },
      {
        collection: B19_GRAPHS_COLLECTION,
        id: GRAPH_ID,
        expectedVersion: frozenGraphEnv.version,
        data: { ...graphEnv.data, status: "active" },
        idempotencyKey: "unfreeze_pg_b19_graph_01",
      },
    );

    // Upstream B17 safety takedown immediately blocks share redemption (422)!
    const takedownCertEnv = (
      await runtime.updateRecord(
        { ...sysA, purpose: "age_transformation" },
        {
          collection: B17_CERTIFICATES_COLLECTION,
          id: "work_pg_child_01",
          expectedVersion: certEnv.version,
          data: { ...certEnv.data, lifecycleStatus: "quarantined_safety_takedown" },
          idempotencyKey: "takedown_pg_b17_cert_01",
        },
      )
    ).value;
    const shareWhileB17Takedown = await callPublicShare(share1Path, { passcode: "fam-8899" });
    assert.equal(shareWhileB17Takedown.status, 422);

    // Restore B17 work certificate
    await runtime.updateRecord(
      { ...sysA, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work_pg_child_01",
        expectedVersion: takedownCertEnv.version,
        data: { ...certEnv.data, lifecycleStatus: "certified_active" },
        idempotencyKey: "restore_pg_b17_cert_01",
      },
    );

    // Guardian Center displays who uploaded, who accessed, what was generated, and retention countdown!
    const gcRes = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/guardian-center",
    );
    assert.equal(gcRes.status, 200);
    assert.equal(gcRes.json.data.uploadHistory.length, 1);
    assert.equal(gcRes.json.data.uploadHistory[0].uploaderActorId, G1_ID);
    assert.equal(gcRes.json.data.generatedWorks.length, 1);
    assert.ok(
      gcRes.json.data.accessHistory.some(
        (a) => a.accessorKind === "restricted_family_recipient" && a.shareId === "sh_pg_grandma_01",
      ),
    );
    assert.equal(gcRes.json.data.retentionSummary.retentionDays, 7);
    assert.equal(gcRes.json.data.activeRestrictedShares.length, 1);

    // Negative Case 2 (Part A): One-click share revocation immediately invalidates old link (410) & cascades to B10!
    const revAllRes = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/revoke-shares",
      {
        idem: "idem_pg_oneclick_rev_01",
        body: { reason: "监护中心一键撤回全部分享链接" },
      },
    );
    assert.equal(revAllRes.status, 200);
    assert.deepEqual(revAllRes.json.data.revokedB21ShareIds, ["sh_pg_grandma_01"]);
    assert.deepEqual(revAllRes.json.data.revokedB10ShareIds, ["b10_pg_minor_share_01"]);

    const oldLinkAfterRevoke = await callPublicShare(share1Path, { passcode: "fam-8899" });
    assert.equal(oldLinkAfterRevoke.status, 410);
    assert.equal(
      oldLinkAfterRevoke.headers.get("x-robots-tag"),
      "noindex, nofollow, noarchive, noimageindex, nosnippet",
    );

    // Mint share 2, then revoke Guardian 1 B04 authority and succeed to Guardian 2!
    const share2Res = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/restricted-shares",
      {
        idem: "idem_pg_share_uncle_02",
        body: {
          shareId: "sh_pg_uncle_02",
          recipientLabel: "舅舅家庭链接",
          ttlSeconds: 3600,
        },
      },
    );
    assert.equal(share2Res.status, 201);

    const revG1Mut = {
      operation: "participant-authority.revoke",
      tenantId: tenantA,
      authorizationId: "auth_pg_g1_child_01",
      capacity: "guardian",
      expectedVersion: g1Auth.version,
      reason: "Guardianship transferred to Guardian 2",
    };
    const revG1Ev = await registerSignedEvidence(sysA, revG1Mut, "rev_g1_pg", partExp);
    await runtime.revokeParticipantAuthority(
      { ...sysA, operationId: `op-rev-${revG1Ev}` },
      {
        authorizationId: "auth_pg_g1_child_01",
        capacity: "guardian",
        expectedVersion: g1Auth.version,
        reason: revG1Mut.reason,
        evidenceId: revG1Ev,
        idempotencyKey: "revoke_pg_g1_auth",
      },
    );

    const g1BlockedAfterRev = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/guardian-center",
    );
    assert.equal(g1BlockedAfterRev.status, 409);
    assert.equal(g1BlockedAfterRev.json.error.code, "CONSENT_WITHDRAWN");

    const share2BlockedAfterG1Rev = await callPublicShare(share2Res.json.data.sharePath);
    assert.equal(share2BlockedAfterG1Rev.status, 410);

    // Authorize Guardian 2 in B04
    const g2AuthMut = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth_pg_g2_child_01",
      authorizedActorId: G2_ID,
      participantId: CHILD_PID,
      capacity: "guardian",
      scope: childScope,
      expiresAt: authExp,
    };
    const g2AuthEv = await registerSignedEvidence(sysA, g2AuthMut, "g2_auth_pg", partExp);
    await runtime.grantParticipantAuthority(
      { ...sysA, operationId: `op-auth-${g2AuthEv}` },
      {
        authorizationId: "auth_pg_g2_child_01",
        authorizedActorId: G2_ID,
        participantId: CHILD_PID,
        capacity: "guardian",
        scope: childScope,
        expiresAt: authExp,
        evidenceId: g2AuthEv,
        idempotencyKey: "grant_pg_g2_auth",
      },
    );
    await runtime.grantConsent(
      {
        actorId: G2_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        permissions: ["consent:grant"],
        purpose: "child_safeguarding",
        requestId: "req-grant-g2-consent",
      },
      {
        participantId: CHILD_PID,
        grantorCapacity: "guardian",
        purpose: "child_safeguarding",
        scope: childScope,
        policyVersion: "2026-12",
        evidenceHash: sha256Of("pg-g2-b21-consent"),
        expiresAt: consentExp,
        idempotencyKey: "grant_pg_g2_consent_b21",
      },
    );

    const g2CenterRes = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/guardian-center",
      { token: TOKENS.guardian2 },
    );
    assert.equal(g2CenterRes.status, 200);

    // -------------------------------------------------------------------------
    // 6. B21-R05: Employee Access Restrictions, Step-Up SoD Lease, Red-Team & Compliance Audit
    // -------------------------------------------------------------------------
    for (const unauthorizedStaffToken of [TOKENS.supportAgent, TOKENS.partnerAdmin]) {
      const deniedCenter = await callAuth(
        "GET",
        "/v1/child-safety/b21/projects/proj_pg_child_01/guardian-center",
        { token: unauthorizedStaffToken },
      );
      assert.equal(deniedCenter.status, 403);
      const deniedStaff = await callAuth(
        "GET",
        "/v1/child-safety/b21/projects/proj_pg_child_01/staff-inspect?leaseId=b21lease_none",
        { token: unauthorizedStaffToken },
      );
      assert.equal(deniedStaff.status, 403);
    }

    // Guardian 2 raises manual escalation -> freezes project
    const manualEscRes = await callAuth("POST", "/v1/child-safety/b21/escalations", {
      token: TOKENS.guardian2,
      idem: "idem_pg_man_esc_01",
      body: {
        projectId: "proj_pg_child_01",
        participantId: CHILD_PID,
        severity: "high",
        reason: "监护人请求儿童安全专员复核模板",
      },
    });
    assert.equal(manualEscRes.status, 201);
    const escId = manualEscRes.json.data.escalationId;

    // Separation of duties: Moderator CANNOT self-issue a review lease!
    const selfLeaseBlocked = await callAuth("POST", "/v1/child-safety/b21/staff-leases", {
      token: TOKENS.modStepUp,
      purpose: "safety_moderation",
      idem: "idem_pg_self_lease_blocked",
      body: {
        projectId: "proj_pg_child_01",
        escalationId: escId,
        reviewerActorId: MOD_ID,
        durationMinutes: 15,
        reason: "Self-lease attempt",
      },
    });
    assert.equal(selfLeaseBlocked.status, 403);

    // Privacy Officer (stepUp=true) grants 15-min metadata-only lease to Moderator
    const leaseRes = await callAuth("POST", "/v1/child-safety/b21/staff-leases", {
      token: TOKENS.privacyOfficerStepUp,
      purpose: "safety_moderation",
      idem: "idem_pg_issue_lease_01",
      body: {
        leaseId: "lease_pg_mod_01",
        projectId: "proj_pg_child_01",
        escalationId: escId,
        reviewerActorId: MOD_ID,
        durationMinutes: 15,
        reason: "儿童安全工单元数据复核",
      },
    });
    assert.equal(leaseRes.status, 201);
    assert.equal(leaseRes.json.data.rawMediaAccessAllowed, false);
    assert.equal(leaseRes.json.data.modelTrainingAllowed, false);

    // Moderator without stepUp fails 403; with stepUp succeeds with rawMediaIncluded === false!
    const noStepUpInspect = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/staff-inspect?leaseId=lease_pg_mod_01",
      { token: TOKENS.modNoStepUp, purpose: "safety_moderation" },
    );
    assert.equal(noStepUpInspect.status, 403);

    const stepUpInspect = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/staff-inspect?leaseId=lease_pg_mod_01",
      { token: TOKENS.modStepUp, purpose: "safety_moderation" },
    );
    assert.equal(stepUpInspect.status, 200);
    assert.equal(stepUpInspect.json.data.rawMediaIncluded, false);
    assert.equal(stepUpInspect.json.data.uploadCount, 1);

    // Advance 16 minutes -> staff lease expires!
    advanceMinutes(16);
    const expiredInspect = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/staff-inspect?leaseId=lease_pg_mod_01",
      { token: TOKENS.modStepUp, purpose: "safety_moderation" },
    );
    assert.equal(expiredInspect.status, 403);

    // Resolve escalation (clears freeze), run red-team suite, and generate annual compliance audit report!
    const resolveEsc = await callAuth(
      "POST",
      `/v1/child-safety/b21/escalations/${escId}/resolve`,
      {
        token: TOKENS.modStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_resolve_esc_01",
        body: {
          outcome: "resolved_cleared",
          resolutionReason: "核验通过，解除未成年人项目冻结状态",
        },
      },
    );
    assert.equal(resolveEsc.status, 200);
    assert.equal(resolveEsc.json.data.status, "resolved_cleared");

    const rtRes = await callAuth("POST", "/v1/child-safety/b21/redteam/runs", {
      token: TOKENS.modStepUp,
      purpose: "safety_moderation",
      idem: "idem_pg_redteam_01",
      body: { runLabel: "pg17-wave15-b21-redteam" },
    });
    assert.equal(rtRes.status, 201);
    assert.equal(rtRes.json.data.evaluation.allPassed, true);
    assert.equal(rtRes.json.data.evaluation.bypassCount, 0);

    const auditRes = await callAuth("POST", "/v1/child-safety/b21/compliance-audits", {
      token: TOKENS.auditorStepUp,
      purpose: "compliance_audit",
      idem: "idem_pg_audit_annual_01",
      body: { cadence: "annual", policyVersion: "2026-12" },
    });
    assert.equal(auditRes.status, 201);
    assert.equal(auditRes.json.data.allProjectsConformToStrictDefaults, true);
    assert.equal(auditRes.json.data.zeroRawMediaStaffExposureVerified, true);
    assert.equal(auditRes.json.data.zeroGeneralFaceModelTrainingVerified, true);
    assert.equal(auditRes.json.data.latestRedTeamAllPassed, true);

    // -------------------------------------------------------------------------
    // 7. Dispatch Fencing, Cross-Tenant FORCE RLS, Restart Durability, Deletion & Legacy B21
    // -------------------------------------------------------------------------
    for (const fencedCol of [B21_PROJECTS_COLLECTION, B21_SHARES_COLLECTION]) {
      const cmdFence = await callAuth("POST", "/v1/commands", {
        idem: `idem_fence_${fencedCol}`,
        body: {
          command: "record.create",
          input: { collection: fencedCol, id: "illegal_1", data: { hacked: true } },
        },
      });
      assert.equal(cmdFence.status, 403);

      const qryFence = await callAuth("POST", "/v1/queries", {
        body: {
          query: "record.list",
          input: { collection: fencedCol },
        },
      });
      assert.equal(qryFence.status, 403);
    }

    const outboxFence = await callAuth("POST", "/v1/queries", {
      token: TOKENS.auditorStepUp,
      purpose: "compliance_audit",
      body: { query: "outbox.list", input: { limit: 100 } },
    });
    assert.equal(outboxFence.status, 200);
    assert.equal(
      outboxFence.json.data.some((ev) => String(ev.aggregateType).startsWith("child-safety.b21-")),
      false,
    );

    // Cross-tenant FORCE RLS: Tenant B guardian cannot read Tenant A minor project!
    const crossTenantRes = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/guardian-center",
      { token: TOKENS.tenantBGuardian },
    );
    assert.equal(crossTenantRes.status, 404);

    // Close server & PG17 pool, reconnect fresh PG17 pool -> verify durability + deletion cascade!
    await stopServer();
    await runtime.close();
    runtime = await connectRuntime("ltm-b21-pg17-restarted");
    await startServer();

    const postRestartGc = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_child_01/guardian-center",
      { token: TOKENS.guardian2 },
    );
    assert.equal(postRestartGc.status, 200);
    assert.ok(
      postRestartGc.json.data.accessHistory.some(
        (a) => a.accessorKind === "step_up_staff_reviewer" && a.accessorActorId === MOD_ID,
      ),
    );

    const sharePostRestart = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/restricted-shares",
      {
        token: TOKENS.guardian2,
        idem: "idem_pg_share_post_restart",
        body: {
          shareId: "sh_pg_post_restart",
          recipientLabel: "重启后受限分享",
          ttlSeconds: 3600,
        },
      },
    );
    assert.equal(sharePostRestart.status, 201);

    // Negative Case 2 (Part B): Guardian initiates deletion -> cascades to B11 asset & permanently invalidates old share link (410)!
    const delRes = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_child_01/delete",
      {
        token: TOKENS.guardian2,
        idem: "idem_pg_del_proj_01",
        body: { reason: "监护人发起一键删除未成年人项目与分享链接" },
      },
    );
    assert.equal(delRes.status, 200);
    assert.equal(delRes.json.data.status, "purged_by_guardian");
    assert.deepEqual(
      [...delRes.json.data.revokedB21ShareIds].sort(),
      ["sh_pg_post_restart", "sh_pg_uncle_02"],
    );
    assert.deepEqual(delRes.json.data.deletedB11AssetIds, ["b11_pg_child_asset_01"]);
    const unrelatedAdultAssetAfterDel = await runtime.getRecord(
      { ...sysA, purpose: "family_library" },
      B11_ASSETS_COLLECTION,
      "b11_pg_unrelated_adult_asset",
    );
    assert.equal(unrelatedAdultAssetAfterDel.data.lifecycleState, "active");
    const b10ExportAfterDel = await runtime.getRecord(
      { ...sysA, purpose: "sharing" },
      B10_EXPORTS_COLLECTION,
      "b10_pg_minor_export_01",
    );
    assert.equal(b10ExportAfterDel.data.status, "revoked");

    const oldLinkAfterDelete = await callPublicShare(sharePostRestart.json.data.sharePath);
    assert.equal(oldLinkAfterDelete.status, 410);

    // Legacy POST /v1/capabilities/B21 remains intact!
    const legacyScope = {
      resource: "safety.child-controls:sg_legacy_pg_01",
      actions: ["process"],
    };
    const g2LegAuthMut = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth_pg_g2_legacy_b21",
      authorizedActorId: G2_ID,
      participantId: CHILD_PID,
      capacity: "guardian",
      scope: legacyScope,
      expiresAt: authExp,
    };
    const g2LegAuthEv = await registerSignedEvidence(sysA, g2LegAuthMut, "g2_leg_auth", partExp);
    await runtime.grantParticipantAuthority(
      { ...sysA, operationId: `op-auth-${g2LegAuthEv}` },
      {
        authorizationId: "auth_pg_g2_legacy_b21",
        authorizedActorId: G2_ID,
        participantId: CHILD_PID,
        capacity: "guardian",
        scope: legacyScope,
        expiresAt: authExp,
        evidenceId: g2LegAuthEv,
        idempotencyKey: "grant_pg_g2_legacy_auth",
      },
    );
    await runtime.grantConsent(
      {
        actorId: G2_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        permissions: ["consent:grant"],
        purpose: "child_safeguarding",
        requestId: "req-grant-g2-legacy-consent",
      },
      {
        participantId: CHILD_PID,
        grantorCapacity: "guardian",
        purpose: "child_safeguarding",
        scope: legacyScope,
        policyVersion: "2026-12",
        evidenceHash: sha256Of("pg-g2-legacy-b21-consent"),
        expiresAt: consentExp,
        idempotencyKey: "grant_pg_g2_legacy_consent_b21",
      },
    );

    const legacyB21 = await callAuth("POST", "/v1/capabilities/B21", {
      token: TOKENS.guardian2,
      idem: "idem_pg_legacy_b21",
      body: {
        safeguardId: "sg_legacy_pg_01",
        participantIds: [CHILD_PID],
        containsMinor: true,
        requestedFeature: "private_generation",
        ageBand: "child",
        guardianControlsVersion: "2026-12",
      },
    });
    assert.equal(legacyB21.status, 200);
    assert.equal(legacyB21.json.data.batchId, "B21");
    assert.equal(legacyB21.json.data.recordId, "sg_legacy_pg_01");
    const legacyStored = await runtime.getRecord(
      { ...sysA, purpose: "child_safeguarding" },
      "safety.child-controls",
      "sg_legacy_pg_01",
    );
    assert.equal(legacyStored.collection, "safety.child-controls");

    // -------------------------------------------------------------------------
    // 10. R3 PG17 HTTP Regressions: B04 Purpose-Scoped submitRightsRequest (409 PROCESSING_RESTRICTED) & revokeParticipant (409 CONSENT_WITHDRAWN)
    // -------------------------------------------------------------------------
    const r3MinorPid = "part_pg_r3_rights_minor";
    const r3PartMut = {
      operation: "participant.register",
      tenantId: tenantA,
      participantId: r3MinorPid,
      ownerActorId: G2_ID,
      minorStatus: "minor",
      expiresAt: partExp,
      expectedVersion: null,
    };
    const r3PartEv = await registerSignedEvidence(sysA, r3PartMut, "pg_r3_part", partExp);
    const r3Part = (
      await runtime.registerParticipant(
        { ...sysA, operationId: `op-reg-${r3PartEv}` },
        { ...r3PartMut, evidenceId: r3PartEv, idempotencyKey: "pg_reg_r3_minor" },
      )
    ).value;

    const r3AuthScope = {
      resource: `privacy.subject:${r3MinorPid}`,
      actions: ["process", "rights.delete", "rights.restrict_processing", "share", "transform"],
    };
    const r3AuthMut = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth_pg_g2_r3_minor",
      authorizedActorId: G2_ID,
      participantId: r3MinorPid,
      capacity: "guardian",
      scope: r3AuthScope,
      expiresAt: authExp,
    };
    const r3AuthEv = await registerSignedEvidence(sysA, r3AuthMut, "pg_r3_auth", partExp);
    await runtime.grantParticipantAuthority(
      { ...sysA, operationId: `op-auth-${r3AuthEv}` },
      { ...r3AuthMut, evidenceId: r3AuthEv, idempotencyKey: "pg_grant_r3_auth" },
    );
    const g2ConsumerActor = {
      actorId: G2_ID,
      tenantId: tenantA,
      identityKind: "consumer",
      roles: ["consumer", "guardian"],
      guardianVerified: true,
      permissions: ["consent:grant", "rights-request:create", "rights-request:read:self"],
      purpose: "child_safeguarding",
      requestId: "req-pg-r3-g2",
    };
    await runtime.grantConsent(g2ConsumerActor, {
      participantId: r3MinorPid,
      grantorCapacity: "guardian",
      purpose: "child_safeguarding",
      scope: { resource: `privacy.subject:${r3MinorPid}`, actions: ["process", "share", "transform"] },
      policyVersion: "2026-12",
      evidenceHash: sha256Of("pg-r3-cs-consent"),
      expiresAt: consentExp,
      idempotencyKey: "pg_r3_cs_consent",
    });
    await runtime.grantConsent(
      { ...g2ConsumerActor, purpose: "age_transformation" },
      {
        participantId: r3MinorPid,
        grantorCapacity: "guardian",
        purpose: "age_transformation",
        scope: { resource: `privacy.subject:${r3MinorPid}`, actions: ["process", "transform"] },
        policyVersion: "2026-12",
        evidenceHash: sha256Of("pg-r3-age-consent"),
        expiresAt: consentExp,
        idempotencyKey: "pg_r3_age_consent",
      },
    );

    const r3ProjRes = await callAuth("POST", "/v1/child-safety/b21/projects", {
      token: TOKENS.guardian2,
      idem: "idem_pg_r3_proj_create",
      body: {
        projectId: "proj_pg_r3_minor",
        participantId: r3MinorPid,
        uploaderAgeBand: "adult_18_plus",
        depictedSubjectDeclaredAgeBand: "child_under_13",
      },
    });
    assert.equal(r3ProjRes.status, 201);

    // Submit B04 restrict_processing ONLY on age_transformation -> HTTP generation endpoint returns 409 PROCESSING_RESTRICTED!
    await runtime.submitRightsRequest(
      { ...g2ConsumerActor, purpose: "privacy_rights" },
      {
        requestId: "rr_pg_r3_age_restrict",
        participantId: r3MinorPid,
        requestType: "restrict_processing",
        requestedProcessingPurpose: "age_transformation",
        idempotencyKey: "pg_r3_submit_age_restrict",
      },
    );

    const r3GenRestricted = await callAuth(
      "POST",
      "/v1/child-safety/b21/projects/proj_pg_r3_minor/generations",
      {
        token: TOKENS.guardian2,
        idem: "idem_pg_r3_gen_restricted",
        body: {
          workId: "work_pg_r3_blocked",
          templateId: "tpl_child_science_explorer",
          targetAges: [10],
        },
      },
    );
    assert.equal(r3GenRestricted.status, 409);
    assert.equal(r3GenRestricted.json.error.code, "PROCESSING_RESTRICTED");
    assert.equal(r3GenRestricted.json.error.details.rightsRequestId, "rr_pg_r3_age_restrict");

    // Revoke participant identity via runtime.revokeParticipant -> Guardian Center returns 409 CONSENT_WITHDRAWN!
    const r3RevPartMut = {
      operation: "participant.revoke",
      tenantId: tenantA,
      participantId: r3MinorPid,
      expectedVersion: r3Part.version,
      reason: "PG17 minor identity revoked",
    };
    const r3RevPartEv = await registerSignedEvidence(
      sysA,
      r3RevPartMut,
      "pg_r3_rev_part",
      partExp,
    );
    await runtime.revokeParticipant(
      { ...sysA, operationId: `op-rev-${r3RevPartEv}` },
      { ...r3RevPartMut, evidenceId: r3RevPartEv, idempotencyKey: "pg_rev_r3_minor" },
    );

    const r3GcAfterRevoke = await callAuth(
      "GET",
      "/v1/child-safety/b21/projects/proj_pg_r3_minor/guardian-center",
      { token: TOKENS.guardian2 },
    );
    assert.equal(r3GcAfterRevoke.status, 409);
    assert.equal(r3GcAfterRevoke.json.error.code, "CONSENT_WITHDRAWN");
  },
);
