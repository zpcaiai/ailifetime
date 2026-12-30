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
import { B10_SHARES_COLLECTION } from "../dist/b10-export-share-service.js";
import { B11_ASSETS_COLLECTION } from "../dist/b11-family-library-service.js";
import { B17_CERTIFICATES_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import {
  B19_ACTIONS_COLLECTION,
  B19_CONSENT_DECISIONS_COLLECTION,
} from "../dist/b19-family-graph-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  dadAdmin: "b19-pg-consumer-dad-admin-000001",
  momCoGuardian: "b19-pg-consumer-mom-coguard-0002",
  auntInvitee: "b19-pg-consumer-aunt-invite-0003",
  silentUncle: "b19-pg-consumer-silent-unc-00004",
  forgerMallory: "b19-pg-consumer-mallory-00000005",
  studioPhotographer: "b19-pg-studio-photographer-00006",
  tempCollab: "b19-pg-temp-collaborator-0000007",
  minorTeen: "b19-pg-minor-teen-account-000008",
  anonGuest: "b19-pg-anonymous-guest-000000009",
  supportOp: "b19-pg-support-operator-00000010",
  privacyOfficer: "b19-pg-privacy-officer-000000011",
  privacyNoStepUp: "b19-pg-privacy-nostepup-00000012",
  serviceWorkload: "b19-pg-service-workload-00000013",
  tenantBUser: "b19-pg-tenant-b-consumer-0000014",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B19 PostgreSQL 17 FORCE RLS + HTTP E2E: declared-only relationships (no biometric/surname/ad/insurance profiling), unregistered HMAC invites & non-response fail-closed, 5-stage per-person authorization matrix, co-guardian conflict veto, independent role lease TTLs, forged kinship/divorce/guardianship/member-exit freezes with minimized digest evidence, cross-tenant RLS isolation, legacy /v1/capabilities/B19 compatibility & pool restart durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B19 PostgreSQL 17 HTTP verification",
    );

    const baseMs = Date.now();
    let currentNow = new Date(baseMs);
    const clock = () => currentNow;
    const advanceHours = (hours) => {
      currentNow = new Date(currentNow.getTime() + hours * 3600_000);
    };

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b19-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b19-pg17-primary");
    const registry = createCapabilityRegistry();
    const b19LegacyPerm = registry.get("B19").permission;

    const tenantA = `tenant-b19-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b19-b-${randomUUID().slice(0, 12)}`;

    const DAD_ID = "b19-pg-dad";
    const MOM_ID = "b19-pg-mom";
    const AUNT_ID = "b19-pg-aunt";
    const UNCLE_ID = "b19-pg-uncle";
    const MALLORY_ID = "b19-pg-mallory";
    const STUDIO_ID = "b19-pg-studio";
    const COLLAB_ID = "b19-pg-collab";
    const TEEN_ID = "b19-pg-teen";
    const TENANT_B_ID = "b19-pg-tenantb-user";

    const buildAuthenticator = () => {
      const freshStepUpExp = new Date(clock().getTime() + 14 * 60_000).toISOString();
      return new StaticTokenAuthenticator([
        {
          token: TOKENS.dadAdmin,
          actorId: DAD_ID,
          tenantId: tenantA,
          roles: ["consumer", "guardian", "household_admin"],
          guardianVerified: true,
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:withdraw",
            b19LegacyPerm,
          ],
          allowedPurposes: ["family_graph", "family_library", "sharing", "age_transformation"],
          stepUp: true,
          stepUpExpiresAt: freshStepUpExp,
        },
        {
          token: TOKENS.momCoGuardian,
          actorId: MOM_ID,
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: ["family_graph", "family_library", "sharing", "age_transformation"],
          stepUp: true,
          stepUpExpiresAt: freshStepUpExp,
        },
        {
          token: TOKENS.auntInvitee,
          actorId: AUNT_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: ["family_graph", "family_library", "sharing"],
          stepUp: true,
        },
        {
          token: TOKENS.silentUncle,
          actorId: UNCLE_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["family_graph"],
          stepUp: true,
        },
        {
          token: TOKENS.forgerMallory,
          actorId: MALLORY_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: ["family_graph"],
          stepUp: true,
        },
        {
          token: TOKENS.studioPhotographer,
          actorId: STUDIO_ID,
          tenantId: tenantA,
          roles: ["studio_operator"],
          permissions: ["record:read"],
          allowedPurposes: ["family_graph", "product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.tempCollab,
          actorId: COLLAB_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          permissions: ["record:read"],
          allowedPurposes: ["family_graph"],
          stepUp: true,
        },
        {
          token: TOKENS.minorTeen,
          actorId: TEEN_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["family_graph"],
          stepUp: false,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b19-pg-anon",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          permissions: [],
          allowedPurposes: ["family_graph"],
        },
        {
          token: TOKENS.supportOp,
          actorId: "b19-pg-support-1",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["support_agent"],
          permissions: ["record:read", "record:update"],
          allowedPurposes: ["family_graph", "product_operation"],
          stepUp: true,
          stepUpExpiresAt: freshStepUpExp,
        },
        {
          token: TOKENS.privacyOfficer,
          actorId: "b19-pg-privacy-1",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["privacy_officer"],
          permissions: ["record:read", "record:read:any", "record:update", "audit:append"],
          allowedPurposes: ["privacy_rights", "family_graph", "compliance_audit"],
          stepUp: true,
          stepUpExpiresAt: freshStepUpExp,
        },
        {
          token: TOKENS.privacyNoStepUp,
          actorId: "b19-pg-privacy-nostep",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["privacy_officer"],
          permissions: ["record:read", "record:update"],
          allowedPurposes: ["privacy_rights", "family_graph"],
          stepUp: false,
        },
        {
          token: TOKENS.serviceWorkload,
          actorId: "b19-pg-service-acct",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account"],
          permissions: ["*"],
          allowedPurposes: ["family_graph", "sharing", "family_library", "age_transformation"],
        },
        {
          token: TOKENS.tenantBUser,
          actorId: TENANT_B_ID,
          tenantId: tenantB,
          roles: ["consumer"],
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["family_graph"],
          stepUp: true,
        },
      ]);
    };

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

    async function refreshServerStepUp() {
      await stopServer();
      await startServer();
    }

    async function callAuth(
      method,
      path,
      { token = TOKENS.dadAdmin, purpose = "family_graph", idem, body } = {},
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

    function makeSystemActor(tenantId) {
      return {
        actorId: "b19-pg-seeder",
        tenantId,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        guardianVerified: true,
        permissions: ["*", "consent:read:any"],
        purpose: "age_transformation",
        requestId: `req-seed-${randomUUID()}`,
        stepUp: true,
      };
    }

    async function registerSignedEvidence(tenantId, evId, scopeStr, mutationObj, expiresAt) {
      const sys = makeSystemActor(tenantId);
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: evId,
          tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: scopeStr,
          artifactSha256: sha256Of(mutationObj),
          issuedAt: clock().toISOString(),
          expiresAt,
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
    }

    const registeredParticipants = new Set();

    async function seedParticipantAndConsentInB04({
      tenantId,
      participantId,
      ownerActorId,
      grantorActorId = ownerActorId,
      minorStatus = "adult",
      authId = null,
      scopes = [],
    }) {
      const sys = makeSystemActor(tenantId);
      const partExp = new Date(clock().getTime() + 240 * 24 * 3600_000).toISOString();
      const authExp = new Date(clock().getTime() + 210 * 24 * 3600_000).toISOString();
      const consentExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();

      if (!registeredParticipants.has(`${tenantId}:${participantId}`)) {
        const pMut = {
          operation: "participant.register",
          tenantId,
          participantId,
          ownerActorId,
          minorStatus,
          expiresAt: partExp,
          expectedVersion: null,
        };
        const pEvId = `ev-part-${participantId}`;
        await registerSignedEvidence(tenantId, pEvId, participantEvidenceScope(pMut), pMut, partExp);
        await runtime.registerParticipant(
          { ...sys, operationId: `op-part-${pEvId}` },
          {
            participantId,
            ownerActorId,
            minorStatus,
            expiresAt: partExp,
            expectedVersion: null,
            evidenceId: pEvId,
            idempotencyKey: `idem-part-${pEvId}`,
          },
        );
        registeredParticipants.add(`${tenantId}:${participantId}`);
      }

      if (minorStatus === "minor") {
        const effectiveAuthId = authId ?? `auth-${participantId}-${grantorActorId}`;
        const primaryMinorScope = scopes[0]
          ? {
              resource: scopes[0].resource,
              actions: scopes[0].actions ?? ["process", "transform"],
            }
          : {
              resource: `family.guardian:${participantId}:${grantorActorId}`,
              actions: ["process", "transform"],
            };
        const aMut = {
          operation: "participant-authority.grant",
          tenantId,
          authorizationId: effectiveAuthId,
          authorizedActorId: grantorActorId,
          participantId,
          capacity: "guardian",
          scope: primaryMinorScope,
          expiresAt: authExp,
        };
        const aEvId = `ev-auth-${effectiveAuthId}`;
        await registerSignedEvidence(tenantId, aEvId, participantEvidenceScope(aMut), aMut, authExp);
        await runtime.grantParticipantAuthority(
          { ...sys, operationId: `op-auth-${aEvId}` },
          {
            authorizationId: effectiveAuthId,
            authorizedActorId: grantorActorId,
            participantId,
            capacity: "guardian",
            scope: primaryMinorScope,
            expiresAt: authExp,
            evidenceId: aEvId,
            idempotencyKey: `idem-auth-${aEvId}`,
          },
        );

        await runtime.grantConsent(
          {
            actorId: grantorActorId,
            tenantId,
            identityKind: "consumer",
            roles: ["consumer", "guardian"],
            guardianVerified: true,
            permissions: ["consent:grant"],
            purpose: "family_graph",
            requestId: `req-gconsent-${effectiveAuthId}`,
          },
          {
            participantId,
            grantorCapacity: "guardian",
            purpose: "family_graph",
            scope: primaryMinorScope,
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`minor-gconsent:${effectiveAuthId}`),
            expiresAt: consentExp,
            idempotencyKey: `idem-gconsent-${effectiveAuthId}`,
          },
        );
        return;
      }

      for (const sc of scopes) {
        await runtime.grantConsent(
          {
            actorId: grantorActorId,
            tenantId,
            identityKind: "consumer",
            roles: minorStatus === "minor" ? ["consumer", "guardian"] : ["consumer"],
            guardianVerified: minorStatus === "minor",
            permissions: ["consent:grant"],
            purpose: sc.purpose ?? "family_graph",
            requestId: `req-sc-${participantId}-${sc.resource}`,
          },
          {
            participantId,
            grantorCapacity: minorStatus === "minor" ? "guardian" : "self",
            purpose: sc.purpose ?? "family_graph",
            scope: {
              resource: sc.resource,
              actions: sc.actions ?? ["process", "share", "transform"],
            },
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`consent:${participantId}:${sc.resource}`),
            expiresAt: consentExp,
            idempotencyKey: `idem-sc-${participantId}-${grantorActorId}-${sc.resource}`,
          },
        );
      }
    }

    // =========================================================================
    // 1. Policy Discovery, Auth Guards, Dispatch Collection Fencing & Legacy B19
    // =========================================================================
    const policyRes = await callAuth("GET", "/v1/family/b19/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.json.data.batchId, "B19");
    assert.equal(policyRes.json.data.invariants.noBiometricOrSurnameKinshipProof, true);
    assert.equal(policyRes.json.data.invariants.householdAdminCannotProxyAdultConsent, true);

    // Anonymous guest is rejected with 403
    const anonRes = await callAuth("GET", "/v1/family/b19/policy", { token: TOKENS.anonGuest });
    assert.equal(anonRes.status, 403);

    // Direct record.create / record.list on family.b19-* collections via /v1/commands & /v1/queries is fenced!
    const directMutBlocked = await callAuth("POST", "/v1/commands", {
      idem: "idem-fence-mut-b19",
      body: {
        command: "record.create",
        input: {
          collection: "family.b19-graphs",
          id: "bypass-fg",
          processingPurpose: "family_graph",
          data: { title: "Bypass" },
          idempotencyKey: "idem-fence-inner-b19",
        },
      },
    });
    assert.equal(directMutBlocked.status, 403);

    const directQueryBlocked = await callAuth("POST", "/v1/queries", {
      body: {
        query: "record.list",
        input: { collection: "family.b19-graphs" },
      },
    });
    assert.equal(directQueryBlocked.status, 403);

    // Seed B04 participants & consents (including legacy B19 record scope)
    const legacyB19Idem = "idem-legacy-b19-compat";
    const legacyB19RecordId = `B19:${sha256Of(`${tenantA}\0B19\0${legacyB19Idem}`)}`;
    await seedParticipantAndConsentInB04({
      tenantId: tenantA,
      participantId: "part-pg-dad",
      ownerActorId: DAD_ID,
      scopes: [
        { resource: `family.graph-operations:${legacyB19RecordId}`, actions: ["process"] },
        { resource: "work:work-pg-reunion-v1", actions: ["process", "share", "transform"] },
      ],
    });
    await seedParticipantAndConsentInB04({
      tenantId: tenantA,
      participantId: "part-pg-mom",
      ownerActorId: MOM_ID,
      scopes: [
        { resource: `family.graph-operations:${legacyB19RecordId}`, actions: ["process"] },
        { resource: "work:work-pg-reunion-v1", actions: ["process", "share", "transform"] },
      ],
    });
    await seedParticipantAndConsentInB04({
      tenantId: tenantA,
      participantId: "part-pg-aunt",
      ownerActorId: AUNT_ID,
      scopes: [{ resource: "work:work-pg-reunion-v1", actions: ["process", "share", "transform"] }],
    });
    // Register Mallory in B04 WITHOUT any B04 consent records so we also verify F-03 zero-consent fail-closed!
    await seedParticipantAndConsentInB04({
      tenantId: tenantA,
      participantId: "part-pg-mallory",
      ownerActorId: MALLORY_ID,
      scopes: [],
    });
    await seedParticipantAndConsentInB04({
      tenantId: tenantA,
      participantId: "part-pg-child",
      ownerActorId: DAD_ID,
      grantorActorId: DAD_ID,
      minorStatus: "minor",
      authId: "auth-pg-dad-child",
      scopes: [{ resource: "work:work-pg-reunion-v1", actions: ["process", "transform"] }],
    });
    await seedParticipantAndConsentInB04({
      tenantId: tenantA,
      participantId: "part-pg-child",
      ownerActorId: DAD_ID,
      grantorActorId: MOM_ID,
      minorStatus: "minor",
      authId: "auth-pg-mom-child",
    });

    // Legacy POST /v1/capabilities/B19 remains 100% compatible
    const legacyB19 = await callAuth("POST", "/v1/capabilities/B19", {
      token: TOKENS.dadAdmin,
      purpose: "family_graph",
      idem: legacyB19Idem,
      body: {
        familyId: "fam-legacy-01",
        participantIds: ["part-pg-dad", "part-pg-mom"],
        relationship: "spouse",
        action: "invite",
        containsMinor: false,
      },
    });
    assert.equal(legacyB19.status, 200);
    assert.equal(legacyB19.json.data.batchId, "B19");
    assert.equal(legacyB19.json.data.operation, "updateFamilyGraph");

    // =========================================================================
    // 2. Verified Identities, Graph Creation, Unregistered Invites & Anti-Profiling
    // =========================================================================
    // Consumer cannot self-bind verified identity
    const selfBindBlocked = await callAuth("POST", "/v1/family/b19/verified-identities", {
      token: TOKENS.forgerMallory,
      idem: "idem-self-bind-blocked",
      body: {
        subjectActorId: MALLORY_ID,
        verifiedEmail: "mallory.pg@example.com",
        verifiedAgeStatus: "adult",
      },
    });
    assert.equal(selfBindBlocked.status, 403);

    // F-04: Human support operator cannot self-bind their own verified identity (separation of duties)
    const supportSelfBindBlocked = await callAuth("POST", "/v1/family/b19/verified-identities", {
      token: TOKENS.supportOp,
      idem: "idem-support-self-bind-blocked",
      body: {
        subjectActorId: "b19-pg-support-1",
        verifiedEmail: "support.self@example.com",
        verifiedAgeStatus: "adult",
        caseTicketId: "TICKET_SELF_BIND",
        reason: "Attempted operator self-verification",
      },
    });
    assert.equal(supportSelfBindBlocked.status, 403);

    // F-05: Unverified actor (before KYC identity binding) fails closed when attempting to create a family graph
    const unverifiedGraphBlocked = await callAuth("POST", "/v1/family/b19/graphs", {
      token: TOKENS.dadAdmin,
      idem: "idem-unverified-fg-blocked",
      body: {
        graphId: "fg-unverified-blocked",
        title: "Unverified Graph",
        creatorParticipantId: "part-pg-dad",
        creatorDisplayLabel: "Dad Chen",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
    });
    assert.equal(unverifiedGraphBlocked.status, 403);

    for (const [actorId, email, ageStatus] of [
      [DAD_ID, "dad.pg@example.com", "adult"],
      [MOM_ID, "mom.pg@example.com", "adult"],
      [AUNT_ID, "aunt.pg@example.com", "adult"],
      [UNCLE_ID, "uncle.pg@example.com", "adult"],
      [MALLORY_ID, "mallory.pg@example.com", "adult"],
      [STUDIO_ID, "studio.pg@example.com", "adult"],
      [COLLAB_ID, "collab.pg@example.com", "adult"],
      [TEEN_ID, "teen.pg@example.com", "minor"],
    ]) {
      const bindRes = await callAuth("POST", "/v1/family/b19/verified-identities", {
        token: TOKENS.supportOp,
        idem: `idem-bind-${actorId}`,
        body: {
          subjectActorId: actorId,
          verifiedEmail: email,
          verifiedAgeStatus: ageStatus,
          caseTicketId: `TICKET_${actorId}`,
          reason: "KYC email & age verification completed",
        },
      });
      assert.equal(bindRes.status, 201);
    }

    // Verified minor cannot create a family graph
    const teenGraphBlocked = await callAuth("POST", "/v1/family/b19/graphs", {
      token: TOKENS.minorTeen,
      idem: "idem-teen-fg-blocked",
      body: {
        graphId: "fg-teen-blocked",
        title: "Teen Graph",
        creatorParticipantId: "part-pg-teen",
        creatorDisplayLabel: "Teen",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
    });
    assert.equal(teenGraphBlocked.status, 403);

    // Dad creates primary family graph (plus idempotency replay check)
    const createGraphRes = await callAuth("POST", "/v1/family/b19/graphs", {
      token: TOKENS.dadAdmin,
      idem: "idem-create-fg-chen",
      body: {
        graphId: "fg-pg-chen",
        title: "Chen Family Generations",
        creatorParticipantId: "part-pg-dad",
        creatorDisplayLabel: "Dad Chen",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
    });
    assert.equal(createGraphRes.status, 201);
    assert.equal(createGraphRes.headers.get("x-idempotency-replayed"), "false");

    const createGraphReplay = await callAuth("POST", "/v1/family/b19/graphs", {
      token: TOKENS.dadAdmin,
      idem: "idem-create-fg-chen",
      body: {
        graphId: "fg-pg-chen",
        title: "Chen Family Generations",
        creatorParticipantId: "part-pg-dad",
        creatorDisplayLabel: "Dad Chen",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
    });
    assert.equal(createGraphReplay.status, 200);
    assert.equal(createGraphReplay.headers.get("x-idempotency-replayed"), "true");

    // Cross-tenant RLS isolation: Tenant B user gets 404 when attempting to fetch Tenant A's graph
    const crossTenantBlocked = await callAuth("GET", "/v1/family/b19/graphs/fg-pg-chen", {
      token: TOKENS.tenantBUser,
    });
    assert.equal(crossTenantBlocked.status, 404);

    // Invite Mom, Aunt, Mallory, and Silent Uncle (who will never respond!)
    const momInv = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/invitations", {
      idem: "idem-inv-mom",
      body: {
        invitationId: "inv-pg-mom",
        targetParticipantId: "part-pg-mom",
        targetDisplayLabel: "Mom Chen",
        inviteeEmail: "mom.pg@example.com",
        proposedRole: "adult_participant",
        projectIds: [],
        requestedStages: ["generation", "print_fulfillment"],
        expiresInHours: 72,
      },
    });
    assert.equal(momInv.status, 201);

    const auntInv = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/invitations", {
      idem: "idem-inv-aunt",
      body: {
        invitationId: "inv-pg-aunt",
        targetParticipantId: "part-pg-aunt",
        targetDisplayLabel: "Aunt Mei",
        inviteeEmail: "aunt.pg@example.com",
        proposedRole: "adult_participant",
        projectIds: [],
        requestedStages: ["generation", "public_sharing", "print_fulfillment"],
        expiresInHours: 72,
      },
    });
    assert.equal(auntInv.status, 201);

    const uncleInv = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/invitations", {
      idem: "idem-inv-uncle",
      body: {
        invitationId: "inv-pg-uncle-silent",
        targetParticipantId: "part-pg-uncle",
        targetDisplayLabel: "Silent Uncle",
        inviteeEmail: "uncle.pg@example.com",
        proposedRole: "adult_participant",
        projectIds: [],
        requestedStages: ["generation"],
        expiresInHours: 12,
      },
    });
    assert.equal(uncleInv.status, 201);

    const malloryInv = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/invitations", {
      idem: "idem-inv-mallory",
      body: {
        invitationId: "inv-pg-mallory",
        targetParticipantId: "part-pg-mallory",
        targetDisplayLabel: "Mallory Guest",
        inviteeEmail: "mallory.pg@example.com",
        proposedRole: "adult_participant",
        projectIds: [],
        requestedStages: ["generation"],
        expiresInHours: 72,
      },
    });
    assert.equal(malloryInv.status, 201);

    // P2-F02: While Silent Uncle's unregistered adult invitation ("part-pg-uncle") is pending,
    // Mallory CANNOT squat "part-pg-uncle" by creating another family graph with creatorParticipantId: "part-pg-uncle"!
    const squatUnregBlocked = await callAuth("POST", "/v1/family/b19/graphs", {
      token: TOKENS.forgerMallory,
      idem: "idem-mallory-squat-unreg-uncle",
      body: {
        graphId: "fg-mallory-squat-uncle",
        title: "Squat Pending Uncle",
        creatorParticipantId: "part-pg-uncle",
        creatorDisplayLabel: "Squatted Uncle",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
    });
    assert.equal(squatUnregBlocked.status, 403);

    // Wrong email (Mallory) cannot steal Aunt's invitation token
    const stealAttempt = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/invitations/inv-pg-aunt/claim",
      {
        token: TOKENS.forgerMallory,
        idem: "idem-mallory-steal-aunt",
        body: { inviteToken: auntInv.json.data.inviteToken },
      },
    );
    assert.equal(stealAttempt.status, 403);

    // F-02: Mallory cannot create a graph spoofing Dad's B04-owned participantId ("part-pg-dad")
    const spoofedCreatorBlocked = await callAuth("POST", "/v1/family/b19/graphs", {
      token: TOKENS.forgerMallory,
      idem: "idem-mallory-spoof-dad-part",
      body: {
        graphId: "fg-mallory-spoof",
        title: "Spoofed Graph",
        creatorParticipantId: "part-pg-dad",
        creatorDisplayLabel: "Fake Dad",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
    });
    assert.equal(spoofedCreatorBlocked.status, 403);

    // Mom, Aunt, and Mallory claim their respective invitations
    for (const [invId, tok, actorTok] of [
      ["inv-pg-mom", momInv.json.data.inviteToken, TOKENS.momCoGuardian],
      ["inv-pg-aunt", auntInv.json.data.inviteToken, TOKENS.auntInvitee],
      ["inv-pg-mallory", malloryInv.json.data.inviteToken, TOKENS.forgerMallory],
    ]) {
      const claimRes = await callAuth(
        "POST",
        `/v1/family/b19/graphs/fg-pg-chen/invitations/${invId}/claim`,
        {
          token: actorTok,
          idem: `idem-claim-${invId}`,
          body: { inviteToken: tok },
        },
      );
      assert.equal(claimRes.status, 200);
    }

    // F-01: Household admin cannot rebind an already-claimed adult participant ("part-pg-aunt") to another email/actor
    const rebindAdultBlocked = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/invitations", {
      idem: "idem-rebind-aunt-blocked",
      body: {
        invitationId: "inv-pg-rebind-aunt",
        targetParticipantId: "part-pg-aunt",
        targetDisplayLabel: "Hijacked Aunt",
        inviteeEmail: "mallory.pg@example.com",
        proposedRole: "adult_participant",
        projectIds: [],
        requestedStages: ["generation"],
        expiresInHours: 24,
      },
    });
    assert.equal(rebindAdultBlocked.status, 403);

    // F-01 & F-06: Revoke-before-claim validation (malformed revoke body -> 422, valid revoke -> 200, subsequent claim -> 403)
    const revocableInv = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/invitations", {
      idem: "idem-inv-revocable",
      body: {
        invitationId: "inv-pg-revocable",
        targetParticipantId: "part-pg-temp-invitee",
        targetDisplayLabel: "Temp Invitee",
        inviteeEmail: "collab.pg@example.com",
        proposedRole: "adult_participant",
        projectIds: [],
        requestedStages: ["generation"],
        expiresInHours: 24,
      },
    });
    assert.equal(revocableInv.status, 201);

    const malformedRevoke = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/invitations/inv-pg-revocable/revoke",
      {
        idem: "idem-revoke-malformed",
        body: { reason: 99999 },
      },
    );
    assert.equal(malformedRevoke.status, 422);

    const cleanRevoke = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/invitations/inv-pg-revocable/revoke",
      {
        idem: "idem-revoke-clean",
        body: { reason: "Invitation cancelled before acceptance" },
      },
    );
    assert.equal(cleanRevoke.status, 200);

    const claimAfterRevoke = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/invitations/inv-pg-revocable/claim",
      {
        token: TOKENS.tempCollab,
        idem: "idem-claim-after-revoke",
        body: { inviteToken: revocableInv.json.data.inviteToken },
      },
    );
    assert.equal(claimAfterRevoke.status, 403);

    // B19-R01: Biometric similarity / surname matching / insurance pricing in relationship declaration fails closed (422)
    for (const badPayload of [
      { faceSimilarityScore: 0.99 },
      { surnameMatchProof: "same-surname-chen" },
      { insuranceRiskTier: "low" },
      { adTargetSegment: "affluent_family" },
    ]) {
      const badRel = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/relationships", {
        idem: `idem-bad-rel-${Object.keys(badPayload)[0]}`,
        body: {
          fromParticipantId: "part-pg-dad",
          toParticipantId: "part-pg-mom",
          relationshipType: "spouse",
          declarationBasis: "user_explicit_declaration",
          ...badPayload,
        },
      });
      assert.equal(badRel.status, 422);
    }

    // Dad declares spouse relationship to Mom -> pending counterparty confirmation until Mom confirms!
    const spouseDecl = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/relationships", {
      idem: "idem-decl-spouse",
      body: {
        edgeId: "edge-dad-mom-spouse",
        fromParticipantId: "part-pg-dad",
        toParticipantId: "part-pg-mom",
        relationshipType: "spouse",
        declarationBasis: "user_explicit_declaration",
      },
    });
    assert.equal(spouseDecl.status, 201);
    assert.equal(spouseDecl.json.data.status, "pending_counterparty_confirmation");

    const momConfirmSpouse = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/relationships/edge-dad-mom-spouse/respond",
      {
        token: TOKENS.momCoGuardian,
        idem: "idem-mom-confirm-spouse",
        body: { response: "confirm" },
      },
    );
    assert.equal(momConfirmSpouse.status, 200);
    assert.equal(momConfirmSpouse.json.data.edge.status, "active_confirmed");

    // =========================================================================
    // 3. Co-Guardianship, Independent Role Leases, 5-Stage Matrix & Negative Cases
    // =========================================================================
    // Register minor child with Dad as co_guardian and assign Mom as co_guardian
    const regMinor = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/minors", {
      idem: "idem-reg-minor-child",
      body: {
        participantId: "part-pg-child",
        displayLabel: "Little Chen",
        coGuardianQuorumMode: "all_guardians_required",
        guardianRole: "co_guardian",
      },
    });
    assert.equal(regMinor.status, 201);

    const momCgLease = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/role-leases", {
      idem: "idem-lease-mom-cg",
      body: {
        leaseId: "lease-mom-cg",
        subjectActorId: MOM_ID,
        role: "co_guardian",
        targetParticipantIds: ["part-pg-child"],
        projectScopeIds: [],
        expiresAt: new Date(clock().getTime() + 90 * 24 * 3600_000).toISOString(),
      },
    });
    assert.equal(momCgLease.status, 201);

    // Seed B17 works (authorized + outsider), B11 library asset, and B10 shares (active + suspended_reported) BEFORE project creation
    const sysA = makeSystemActor(tenantA);
    await runtime.createRecord(
      { ...sysA, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work-pg-reunion-v1",
        processingPurpose: "age_transformation",
        ownerActorId: DAD_ID,
        participantIds: [],
        data: {
          workId: "work-pg-reunion-v1",
          participantIds: ["part-pg-dad", "part-pg-mom", "part-pg-aunt", "part-pg-child"],
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "seed-pg-b17cert-1",
      },
    );
    await runtime.createRecord(
      { ...sysA, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work-pg-outsider-victim",
        processingPurpose: "age_transformation",
        ownerActorId: "b19-pg-outsider-victim",
        participantIds: [],
        data: {
          workId: "work-pg-outsider-victim",
          participantIds: ["part-pg-outsider-victim"],
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "seed-pg-b17cert-outsider",
      },
    );
    await runtime.createRecord(
      { ...sysA, purpose: "family_library" },
      {
        collection: B11_ASSETS_COLLECTION,
        id: "b11asset-pg-reunion-1",
        processingPurpose: "family_library",
        ownerActorId: DAD_ID,
        participantIds: [],
        data: {
          assetId: "b11asset-pg-reunion-1",
          projectId: "proj-family-reunion",
          title: "Reunion Framed Print Preview",
          participantIds: ["part-pg-dad", "part-pg-mom", "part-pg-aunt", "part-pg-child"],
          lifecycleState: "active",
        },
        idempotencyKey: "seed-pg-b11asset-1",
      },
    );
    await runtime.createRecord(
      { ...sysA, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "b10sh-pg-reunion-1",
        processingPurpose: "sharing",
        ownerActorId: DAD_ID,
        participantIds: [],
        data: {
          shareId: "b10sh-pg-reunion-1",
          workId: "work-pg-reunion-v1",
          ownerActorId: DAD_ID,
          status: "active",
          policy: {
            visibility: "unlisted_link",
            expiresAt: new Date(clock().getTime() + 30 * 24 * 3600_000).toISOString(),
          },
        },
        idempotencyKey: "seed-pg-b10sh-1",
      },
    );
    await runtime.createRecord(
      { ...sysA, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "b10sh-pg-reunion-suspended",
        processingPurpose: "sharing",
        ownerActorId: DAD_ID,
        participantIds: [],
        data: {
          shareId: "b10sh-pg-reunion-suspended",
          workId: "work-pg-reunion-v1",
          ownerActorId: DAD_ID,
          status: "suspended_reported",
          policy: {
            visibility: "unlisted_link",
            expiresAt: new Date(clock().getTime() + 30 * 24 * 3600_000).toISOString(),
          },
        },
        idempotencyKey: "seed-pg-b10sh-suspended",
      },
    );

    // F-02: Project creation linking a foreign/outsider work ("work-pg-outsider-victim") is rejected (403)
    const foreignWorkProjBlocked = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/projects", {
      idem: "idem-proj-foreign-work-blocked",
      body: {
        projectId: "proj-foreign-work-sabotage",
        title: "Attempted Cross-Account Share Sabotage",
        participantIds: ["part-pg-dad"],
        linkedWorkIds: ["work-pg-outsider-victim"],
      },
    });
    assert.equal(foreignWorkProjBlocked.status, 403);

    // Create projects:
    // - proj-uncle-silent (depicts Dad + Silent Uncle)
    // - proj-family-reunion (depicts Dad + Mom + Aunt + Minor Child, bound to work-pg-reunion-v1)
    // - proj-mallory-noconsent (depicts Dad + Mallory, testing F-03 zero-B04-consent fail-closed & F-07 exit auto-withdraw)
    const projUncle = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/projects", {
      idem: "idem-proj-uncle",
      body: {
        projectId: "proj-uncle-silent",
        title: "Uncle Reunion Draft",
        participantIds: ["part-pg-dad", "part-pg-uncle"],
      },
    });
    assert.equal(projUncle.status, 201);

    const projReunion = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/projects", {
      idem: "idem-proj-reunion",
      body: {
        projectId: "proj-family-reunion",
        title: "Chen Four-Person Reunion",
        participantIds: ["part-pg-dad", "part-pg-mom", "part-pg-aunt", "part-pg-child"],
        linkedWorkIds: ["work-pg-reunion-v1"],
      },
    });
    assert.equal(projReunion.status, 201);

    const projMallory = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/projects", {
      idem: "idem-proj-mallory-noconsent",
      body: {
        projectId: "proj-mallory-noconsent",
        title: "Mallory Zero-B04-Consent Check",
        participantIds: ["part-pg-dad", "part-pg-mallory"],
      },
    });
    assert.equal(projMallory.status, 201);

    // F-03: Even when Dad and Mallory both record B19 project consent "accept", Mallory has 0 B04 consent records -> fail closed!
    await callAuth("POST", "/v1/family/b19/projects/proj-mallory-noconsent/consents", {
      idem: "idem-dad-accept-malloryproj",
      body: {
        participantId: "part-pg-dad",
        decision: "accept",
        allowedStages: ["generation"],
      },
    });
    const malloryProjConsent = await callAuth(
      "POST",
      "/v1/family/b19/projects/proj-mallory-noconsent/consents",
      {
        token: TOKENS.forgerMallory,
        idem: "idem-mallory-accept-malloryproj",
        body: {
          participantId: "part-pg-mallory",
          decision: "accept",
          allowedStages: ["generation"],
        },
      },
    );
    assert.equal(malloryProjConsent.status, 201);
    const zeroB04Matrix = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-mallory-noconsent/stage-matrix?stage=generation",
    );
    assert.equal(zeroB04Matrix.status, 200);
    assert.equal(zeroB04Matrix.json.data.allowed, false);
    assert.ok(
      zeroB04Matrix.json.data.blockingReasonCodes.includes("UPSTREAM_B04_CONSENT_INACTIVE"),
    );

    // F-01: Role invitation ("temporary_collaborator") mints a scoped TTL role lease WITHOUT inserting a permanent graph.participants node
    const roleInv = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/invitations", {
      idem: "idem-role-inv-collab",
      body: {
        invitationId: "inv-pg-role-collab",
        targetParticipantId: "role-seat-collab-only",
        targetDisplayLabel: "Scoped Collaborator Role Invite",
        inviteeEmail: "collab.pg@example.com",
        proposedRole: "temporary_collaborator",
        projectIds: ["proj-family-reunion"],
        requestedStages: ["generation"],
        expiresInHours: 6,
      },
    });
    assert.equal(roleInv.status, 201);
    const roleClaim = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/invitations/inv-pg-role-collab/claim",
      {
        token: TOKENS.tempCollab,
        idem: "idem-claim-role-collab",
        body: { inviteToken: roleInv.json.data.inviteToken },
      },
    );
    assert.equal(roleClaim.status, 200);
    assert.equal(roleClaim.json.data.grantedRoleLease.role, "temporary_collaborator");
    assert.equal(
      roleClaim.json.data.graph.participants.some((p) => p.participantId === "role-seat-collab-only"),
      false,
    );

    // F-05: Secondary time-bounded household_admin cannot mint a lease outliving their own admin lease TTL
    const momShortAdmin = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/role-leases", {
      idem: "idem-mom-short-admin",
      body: {
        leaseId: "lease-mom-short-admin-4h",
        subjectActorId: MOM_ID,
        role: "household_admin",
        targetParticipantIds: [],
        projectScopeIds: [],
        expiresAt: new Date(clock().getTime() + 4 * 3600_000).toISOString(),
      },
    });
    assert.equal(momShortAdmin.status, 201);
    const momEscalatedLeaseBlocked = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/role-leases",
      {
        token: TOKENS.momCoGuardian,
        idem: "idem-mom-escalated-lease-blocked",
        body: {
          leaseId: "lease-mom-illegal-72h",
          subjectActorId: COLLAB_ID,
          role: "temporary_collaborator",
          targetParticipantIds: ["part-pg-mom"],
          projectScopeIds: ["proj-family-reunion"],
          expiresAt: new Date(clock().getTime() + 72 * 3600_000).toISOString(),
        },
      },
    );
    assert.equal(momEscalatedLeaseBlocked.status, 403);

    // P2-F03: Mom (holding delegated 4h household_admin lease) sends a 2h photographer role invitation,
    // then Dad revokes Mom's household_admin lease -> pending role invitation becomes unclaimable (403)!
    const momAdminRoleInv = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/invitations", {
      token: TOKENS.momCoGuardian,
      idem: "idem-mom-admin-role-inv",
      body: {
        invitationId: "inv-pg-from-mom-admin",
        targetParticipantId: "role-seat-mom-studio",
        targetDisplayLabel: "Mom Delegated Studio Invite",
        inviteeEmail: "studio.pg@example.com",
        proposedRole: "photographer_agent",
        projectIds: ["proj-family-reunion"],
        requestedStages: ["generation"],
        expiresInHours: 2,
      },
    });
    assert.equal(momAdminRoleInv.status, 201);
    const revokeMomAdmin = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/role-leases/lease-mom-short-admin-4h/revoke",
      {
        idem: "idem-revoke-mom-short-admin",
        body: { reason: "Temporary admin delegation ended" },
      },
    );
    assert.equal(revokeMomAdmin.status, 200);
    const claimRevokedAdminRoleInv = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/invitations/inv-pg-from-mom-admin/claim",
      {
        token: TOKENS.studioPhotographer,
        idem: "idem-claim-revoked-admin-role",
        body: { inviteToken: momAdminRoleInv.json.data.inviteToken },
      },
    );
    assert.equal(claimRevokedAdminRoleInv.status, 403);

    // Assign studio photographer (24h TTL) and temporary collaborator (48h TTL) scoped ONLY to proj-family-reunion
    const studioLease = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/role-leases", {
      idem: "idem-lease-studio-24h",
      body: {
        leaseId: "lease-studio-24h",
        subjectActorId: STUDIO_ID,
        role: "photographer_agent",
        targetParticipantIds: [],
        projectScopeIds: ["proj-family-reunion"],
        expiresAt: new Date(clock().getTime() + 24 * 3600_000).toISOString(),
      },
    });
    assert.equal(studioLease.status, 201);

    const collabLease = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/role-leases", {
      idem: "idem-lease-collab-48h",
      body: {
        leaseId: "lease-collab-48h",
        subjectActorId: COLLAB_ID,
        role: "temporary_collaborator",
        targetParticipantIds: [],
        projectScopeIds: ["proj-family-reunion"],
        expiresAt: new Date(clock().getTime() + 48 * 3600_000).toISOString(),
      },
    });
    assert.equal(collabLease.status, 201);

    // Studio photographer cannot inspect proj-uncle-silent outside their projectScopeIds (403)
    const studioOutOfScope = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-uncle-silent/stage-matrix?stage=generation",
      { token: TOKENS.studioPhotographer },
    );
    assert.equal(studioOutOfScope.status, 403);

    // F-05: Project-scoped studio photographer cannot dump the full family graph via GET /v1/family/b19/graphs/:graphId (403)
    const studioFullGraphBlocked = await callAuth("GET", "/v1/family/b19/graphs/fg-pg-chen", {
      token: TOKENS.studioPhotographer,
    });
    assert.equal(studioFullGraphBlocked.status, 403);

    // Negative Case 1 ("成员长期不响应邀请"): Advance 16h -> Silent Uncle's 12h invitation expires unanswered
    advanceHours(16);
    await refreshServerStepUp();

    await callAuth("POST", "/v1/family/b19/projects/proj-uncle-silent/consents", {
      idem: "idem-dad-consent-uncleproj",
      body: {
        participantId: "part-pg-dad",
        decision: "accept",
        allowedStages: ["generation"],
      },
    });
    const uncleMatrix = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-uncle-silent/stage-matrix?stage=generation",
    );
    assert.equal(uncleMatrix.status, 200);
    assert.equal(uncleMatrix.json.data.allowed, false);
    assert.ok(
      uncleMatrix.json.data.blockingReasonCodes.includes("PARTICIPANT_INVITATION_EXPIRED_NO_RESPONSE"),
    );

    // Silent Uncle tries to claim after expiry -> 403
    const lateClaim = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/invitations/inv-pg-uncle-silent/claim",
      {
        token: TOKENS.silentUncle,
        idem: "idem-uncle-late-claim",
        body: { inviteToken: uncleInv.json.data.inviteToken },
      },
    );
    assert.equal(lateClaim.status, 403);

    // Constraint 1 ("家庭管理员不是其他成年人的无限代理"): Dad cannot grant consent on Aunt's behalf (403)
    const dadProxyAuntBlocked = await callAuth(
      "POST",
      "/v1/family/b19/projects/proj-family-reunion/consents",
      {
        idem: "idem-dad-proxy-aunt",
        body: {
          participantId: "part-pg-aunt",
          decision: "accept",
          allowedStages: ["generation", "public_sharing"],
        },
      },
    );
    assert.equal(dadProxyAuntBlocked.status, 403);

    // Dad & Mom grant their adult consents (including public_sharing); Aunt restricts purposes to generation + print_fulfillment (revoking active B10 share!)
    await callAuth("POST", "/v1/family/b19/projects/proj-family-reunion/consents", {
      idem: "idem-dad-self-reunion",
      body: {
        participantId: "part-pg-dad",
        decision: "accept",
        allowedStages: ["generation", "public_sharing", "print_fulfillment", "partner_delivery"],
      },
    });
    await callAuth("POST", "/v1/family/b19/projects/proj-family-reunion/consents", {
      token: TOKENS.momCoGuardian,
      idem: "idem-mom-self-reunion",
      body: {
        participantId: "part-pg-mom",
        decision: "accept",
        allowedStages: ["generation", "public_sharing", "print_fulfillment", "partner_delivery"],
      },
    });
    const auntRestrict = await callAuth(
      "POST",
      "/v1/family/b19/projects/proj-family-reunion/consents",
      {
        token: TOKENS.auntInvitee,
        idem: "idem-aunt-restrict-reunion",
        body: {
          participantId: "part-pg-aunt",
          decision: "restrict_purposes",
          allowedStages: ["generation", "print_fulfillment"],
        },
      },
    );
    assert.equal(auntRestrict.status, 201);
    // F-02: Restricting away public_sharing immediately revoked BOTH active and suspended_reported B10 shares!
    assert.deepEqual(
      [...auntRestrict.json.data.revokedB10ShareIds].sort(),
      ["b10sh-pg-reunion-1", "b10sh-pg-reunion-suspended"],
    );

    // P2-N01: Client HTTP body supplying internal `isRollbackOrCancelOperation` key is rejected (422)
    const clientRollbackKeyBlocked = await callAuth(
      "POST",
      "/v1/family/b19/projects/proj-family-reunion/consents",
      {
        token: TOKENS.auntInvitee,
        idem: "idem-aunt-client-rollback-key",
        body: {
          participantId: "part-pg-aunt",
          decision: "accept",
          allowedStages: ["generation"],
          isRollbackOrCancelOperation: true,
        },
      },
    );
    assert.equal(clientRollbackKeyBlocked.status, 422);

    // Negative Case 2 ("两名监护人意见冲突"): Dad approves minor generation + print_fulfillment, Mom objects/rejects
    await callAuth("POST", "/v1/family/b19/projects/proj-family-reunion/consents", {
      idem: "idem-dad-cg-child",
      body: {
        participantId: "part-pg-child",
        decision: "restrict_purposes",
        allowedStages: ["generation", "print_fulfillment"],
      },
    });
    await callAuth("POST", "/v1/family/b19/projects/proj-family-reunion/consents", {
      token: TOKENS.momCoGuardian,
      idem: "idem-mom-cg-reject",
      body: {
        participantId: "part-pg-child",
        decision: "reject",
      },
    });

    const cgConflictMatrix = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=generation",
    );
    assert.equal(cgConflictMatrix.status, 200);
    assert.equal(cgConflictMatrix.json.data.allowed, false);
    assert.ok(cgConflictMatrix.json.data.blockingReasonCodes.includes("CO_GUARDIAN_CONFLICT_BLOCKED"));

    // Mom updates her co-guardian decision to approve generation + print_fulfillment
    await callAuth("POST", "/v1/family/b19/projects/proj-family-reunion/consents", {
      token: TOKENS.momCoGuardian,
      idem: "idem-mom-cg-approve",
      body: {
        participantId: "part-pg-child",
        decision: "restrict_purposes",
        allowedStages: ["generation", "print_fulfillment"],
      },
    });

    // Check all 5 stages:
    // - generation: ALLOWED
    // - print_fulfillment: ALLOWED (for Dad, NOT for temporary_collaborator who cannot trigger print_fulfillment!)
    // - partner_delivery: BLOCKED (Aunt restricted)
    // - public_sharing: BLOCKED (Aunt restricted + Minor statutory block)
    // - marketing: BLOCKED (Minor statutory block)
    const genOk = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=generation",
    );
    assert.equal(genOk.json.data.allowed, true);

    const printOkForDad = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=print_fulfillment",
    );
    assert.equal(printOkForDad.json.data.allowed, true);

    const printBlockedForTempCollab = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=print_fulfillment",
      { token: TOKENS.tempCollab },
    );
    assert.equal(printBlockedForTempCollab.json.data.allowed, false);
    assert.ok(
      printBlockedForTempCollab.json.data.blockingReasonCodes.includes(
        "REQUESTER_ROLE_CANNOT_TRIGGER_STAGE",
      ),
    );

    for (const blockedStage of ["partner_delivery", "public_sharing", "marketing"]) {
      const m = await callAuth(
        "GET",
        `/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=${blockedStage}`,
      );
      assert.equal(m.json.data.allowed, false);
    }

    // Advance +10h (total +26h from lease start): studio photographer's 24h lease has expired while tempCollab's 48h lease is still active!
    advanceHours(10);
    await refreshServerStepUp();

    const studioExpired = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=generation",
      { token: TOKENS.studioPhotographer },
    );
    assert.equal(studioExpired.status, 403);

    const collabStillActiveForGenView = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=generation",
      { token: TOKENS.tempCollab },
    );
    assert.equal(collabStillActiveForGenView.status, 200);
    assert.equal(collabStillActiveForGenView.json.data.allowed, true);

    // Aunt views her related works across B19 projects, B11 library assets, and B17 certificates
    const auntWorks = await callAuth(
      "GET",
      "/v1/family/b19/graphs/fg-pg-chen/participants/part-pg-aunt/related-works",
      { token: TOKENS.auntInvitee },
    );
    assert.equal(auntWorks.status, 200);
    assert.equal(auntWorks.json.data.works.length, 3);

    // =========================================================================
    // 4. B19-R05 & Negative Case 3: Forged Relationship Challenge, Minimized Evidence & Step-Up Adjudication
    // =========================================================================
    const malloryForge = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/relationships", {
      token: TOKENS.forgerMallory,
      idem: "idem-mallory-forge-parent",
      body: {
        edgeId: "edge-mallory-forged",
        fromParticipantId: "part-pg-mallory",
        toParticipantId: "part-pg-dad",
        relationshipType: "parent",
        declarationBasis: "user_explicit_declaration",
      },
    });
    assert.equal(malloryForge.status, 201);

    // Raw national ID, substring email, or URL in minimizedEvidence is rejected (422)
    for (const [idx, badIssuer] of [
      "CNID_31010119880101553X",
      "contact leak user@example.com",
      "evidence url https://leak.example/affidavit",
    ].entries()) {
      const rawPiiEvidenceBlocked = await callAuth(
        "POST",
        "/v1/family/b19/graphs/fg-pg-chen/relationships/edge-mallory-forged/respond",
        {
          idem: `idem-dad-report-rawpii-${idx}`,
          body: {
            response: "report_forged",
            minimizedEvidence: {
              evidenceClass: "identity_challenge_digest",
              evidenceDigestSha256: sha256Of(`raw-id-attempt-${idx}`),
              summaryCode: "FORGED_KINSHIP_CHALLENGE",
              caseTicketId: "CASE_PG_901",
              redactedIssuerCode: badIssuer,
            },
          },
        },
      );
      assert.equal(rawPiiEvidenceBlocked.status, 422);
    }

    // Dad reports forged relationship with minimized SHA-256 digest evidence -> immediately freezes high-risk stages!
    const forgedChallenge = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/relationships/edge-mallory-forged/respond",
      {
        idem: "idem-dad-report-forged-clean",
        body: {
          response: "report_forged",
          minimizedEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: sha256Of("minimized-signed-affidavit-v1"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_PG_901",
            redactedIssuerCode: "NOTARY_VERIFY_09",
          },
        },
      },
    );
    assert.equal(forgedChallenge.status, 200);
    const freezeId = forgedChallenge.json.data.openedFreeze.freezeId;
    assert.ok(freezeId);

    const printFrozenDuringDispute = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=print_fulfillment",
    );
    assert.equal(printFrozenDuringDispute.json.data.allowed, false);
    assert.ok(
      printFrozenDuringDispute.json.data.blockingReasonCodes.includes(
        "FROZEN_BY_RELATIONSHIP_DISPUTE",
      ),
    );

    // Privacy officer WITHOUT step-up is rejected (403)
    const noStepUpResolveBlocked = await callAuth(
      "POST",
      `/v1/family/b19/graphs/fg-pg-chen/freezes/${freezeId}/resolve`,
      {
        token: TOKENS.privacyNoStepUp,
        purpose: "privacy_rights",
        idem: "idem-resolve-nostepup",
        body: {
          outcome: "uphold_claim_and_sever",
          resolutionEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: sha256Of("resolution-digest-1"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_PG_901",
            redactedIssuerCode: "PRIVACY_BOARD_CN",
          },
        },
      },
    );
    assert.equal(noStepUpResolveBlocked.status, 403);

    // Step-up privacy officer adjudicates and severs the forged edge
    const resolvedFreeze = await callAuth(
      "POST",
      `/v1/family/b19/graphs/fg-pg-chen/freezes/${freezeId}/resolve`,
      {
        token: TOKENS.privacyOfficer,
        purpose: "privacy_rights",
        idem: "idem-resolve-forged-ok",
        body: {
          outcome: "uphold_claim_and_sever",
          resolutionEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: sha256Of("resolution-digest-1"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_PG_901",
            redactedIssuerCode: "PRIVACY_BOARD_CN",
          },
        },
      },
    );
    assert.equal(resolvedFreeze.status, 200);
    assert.equal(resolvedFreeze.json.data.status, "resolved");

    // F-04: Guardianship dispute preserves co-guardian leases pre-adjudication and unconfirmed edge restores priorStatusBeforeFreeze on dismiss_with_audit
    const cgFreeze = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/freezes", {
      token: TOKENS.momCoGuardian,
      idem: "idem-mom-cg-dispute-check",
      body: {
        trigger: "guardianship_change",
        affectedParticipantIds: ["part-pg-child"],
        minimizedEvidence: {
          evidenceClass: "notarized_guardianship_digest",
          evidenceDigestSha256: sha256Of("custody-review-pending"),
          summaryCode: "GUARDIANSHIP_REASSIGNMENT",
          caseTicketId: "CASE_PG_903",
          redactedIssuerCode: "FAMILY_COURT_FILING_DIGEST",
        },
      },
    });
    assert.equal(cgFreeze.status, 201);

    const graphDuringCgHold = await callAuth("GET", "/v1/family/b19/graphs/fg-pg-chen");
    const activeCgLeasesDuringHold = graphDuringCgHold.json.data.roleLeases.filter(
      (l) => l.role === "co_guardian" && l.status === "active",
    );
    // Neither Dad's nor Mom's co-guardian lease was stripped before step-up adjudication!
    assert.equal(activeCgLeasesDuringHold.length, 2);

    // P2-F04: `reassign_guardianship` without `revokedGuardianActorId` (when omitted on trigger too) is rejected (422)
    const missingRevokedGuardBlocked = await callAuth(
      "POST",
      `/v1/family/b19/graphs/fg-pg-chen/freezes/${cgFreeze.json.data.freezeId}/resolve`,
      {
        token: TOKENS.privacyOfficer,
        purpose: "privacy_rights",
        idem: "idem-resolve-cg-missing-revoked",
        body: {
          outcome: "reassign_guardianship",
          minorParticipantId: "part-pg-child",
          newGuardianActorId: AUNT_ID,
          resolutionEvidence: {
            evidenceClass: "notarized_guardianship_digest",
            evidenceDigestSha256: sha256Of("missing-revoked-guard-pg"),
            summaryCode: "GUARDIANSHIP_REASSIGNMENT",
            caseTicketId: "CASE_PG_903",
            redactedIssuerCode: "PRIVACY_BOARD_CN",
          },
        },
      },
    );
    assert.equal(missingRevokedGuardBlocked.status, 422);

    const cgDismissed = await callAuth(
      "POST",
      `/v1/family/b19/graphs/fg-pg-chen/freezes/${cgFreeze.json.data.freezeId}/resolve`,
      {
        token: TOKENS.privacyOfficer,
        purpose: "privacy_rights",
        idem: "idem-resolve-cg-dismiss",
        body: {
          outcome: "dismiss_with_audit",
          resolutionEvidence: {
            evidenceClass: "notarized_guardianship_digest",
            evidenceDigestSha256: sha256Of("custody-review-dismissed"),
            summaryCode: "GUARDIANSHIP_REASSIGNMENT",
            caseTicketId: "CASE_PG_903",
            redactedIssuerCode: "PRIVACY_BOARD_CN",
          },
        },
      },
    );
    assert.equal(cgDismissed.status, 200);

    // Unconfirmed edge challenged by dispute must return to pending_counterparty_confirmation (NOT active_confirmed) on dismiss_with_audit!
    const unconfEdge = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/relationships", {
      idem: "idem-unconf-dad-aunt-sibling",
      body: {
        edgeId: "edge-dad-aunt-unconfirmed",
        fromParticipantId: "part-pg-dad",
        toParticipantId: "part-pg-aunt",
        relationshipType: "sibling",
        declarationBasis: "user_explicit_declaration",
      },
    });
    assert.equal(unconfEdge.status, 201);
    assert.equal(unconfEdge.json.data.status, "pending_counterparty_confirmation");

    const unconfDispute = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/freezes", {
      token: TOKENS.auntInvitee,
      idem: "idem-aunt-dispute-unconf",
      body: {
        trigger: "relationship_dispute",
        affectedParticipantIds: ["part-pg-dad", "part-pg-aunt"],
        minimizedEvidence: {
          evidenceClass: "identity_challenge_digest",
          evidenceDigestSha256: sha256Of("unconf-edge-hold"),
          summaryCode: "FORGED_KINSHIP_CHALLENGE",
          caseTicketId: "CASE_PG_904",
          redactedIssuerCode: "PORTAL_HOLD_DIGEST",
        },
      },
    });
    assert.equal(unconfDispute.status, 201);

    await callAuth(
      "POST",
      `/v1/family/b19/graphs/fg-pg-chen/freezes/${unconfDispute.json.data.freezeId}/resolve`,
      {
        token: TOKENS.privacyOfficer,
        purpose: "privacy_rights",
        idem: "idem-dismiss-unconf-dispute",
        body: {
          outcome: "dismiss_with_audit",
          resolutionEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: sha256Of("unconf-edge-dismissed"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_PG_904",
            redactedIssuerCode: "PRIVACY_BOARD_CN",
          },
        },
      },
    );
    const graphAfterUnconfDismiss = await callAuth("GET", "/v1/family/b19/graphs/fg-pg-chen");
    const restoredUnconfEdge = graphAfterUnconfDismiss.json.data.graph.edges.find(
      (e) => e.edgeId === "edge-dad-aunt-unconfirmed",
    );
    assert.equal(restoredUnconfEdge.status, "pending_counterparty_confirmation");

    // Now Aunt explicitly confirms the sibling edge so high-risk print_fulfillment on proj-family-reunion is authorized
    const auntConfirmSibling = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/relationships/edge-dad-aunt-unconfirmed/respond",
      {
        token: TOKENS.auntInvitee,
        idem: "idem-aunt-confirm-sibling-after-dismiss",
        body: { response: "confirm" },
      },
    );
    assert.equal(auntConfirmSibling.status, 200);
    assert.equal(auntConfirmSibling.json.data.edge.status, "active_confirmed");

    // F-07: Benign secondary rejected edge between Dad & Mom does NOT DoS their already active_confirmed spouse relationship!
    const redundantEdge = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/relationships", {
      idem: "idem-redundant-dad-mom-other",
      body: {
        edgeId: "edge-dad-mom-redundant-other",
        fromParticipantId: "part-pg-dad",
        toParticipantId: "part-pg-mom",
        relationshipType: "friend_collaborator",
        declarationBasis: "user_explicit_declaration",
      },
    });
    assert.equal(redundantEdge.status, 201);
    const momRejectRedundant = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/relationships/edge-dad-mom-redundant-other/respond",
      {
        token: TOKENS.momCoGuardian,
        idem: "idem-mom-reject-redundant",
        body: { response: "reject" },
      },
    );
    assert.equal(momRejectRedundant.status, 200);
    assert.equal(momRejectRedundant.json.data.edge.status, "rejected_by_counterparty");

    // Mallory voluntarily exits graph via member_exit freeze workflow -> severs, freezes & auto-withdraws Mallory's project consents
    const malloryExit = await callAuth("POST", "/v1/family/b19/graphs/fg-pg-chen/freezes", {
      token: TOKENS.forgerMallory,
      idem: "idem-mallory-voluntary-exit",
      body: {
        trigger: "member_exit",
        affectedParticipantIds: ["part-pg-mallory"],
        minimizedEvidence: {
          evidenceClass: "member_exit_signed_notice_digest",
          evidenceDigestSha256: sha256Of("mallory-exit-notice"),
          summaryCode: "VOLUNTARY_MEMBER_EXIT",
          caseTicketId: "CASE_PG_902",
          redactedIssuerCode: "SELF_PORTAL_EXIT",
        },
      },
    });
    assert.equal(malloryExit.status, 201);

    await callAuth(
      "POST",
      `/v1/family/b19/graphs/fg-pg-chen/freezes/${malloryExit.json.data.freezeId}/resolve`,
      {
        token: TOKENS.privacyOfficer,
        purpose: "privacy_rights",
        idem: "idem-resolve-mallory-exit",
        body: {
          outcome: "confirm_member_exit_detach",
          resolutionEvidence: {
            evidenceClass: "member_exit_signed_notice_digest",
            evidenceDigestSha256: sha256Of("mallory-exit-confirmed"),
            summaryCode: "VOLUNTARY_MEMBER_EXIT",
            caseTicketId: "CASE_PG_902",
            redactedIssuerCode: "PRIVACY_BOARD_CN",
          },
        },
      },
    );

    // F-07: Mallory's prior "accept" consent on proj-mallory-noconsent was automatically flipped to "withdraw"
    const consentRecs = await runtime.listRecords(
      { ...sysA, purpose: "family_graph" },
      { collection: B19_CONSENT_DECISIONS_COLLECTION, limit: 200 },
    );
    const malloryConsentRec = consentRecs.find(
      (r) =>
        r.data.projectId === "proj-mallory-noconsent" &&
        r.data.participantId === "part-pg-mallory",
    );
    assert.ok(malloryConsentRec);
    assert.equal(malloryConsentRec.data.decision, "withdraw");
    assert.deepEqual(malloryConsentRec.data.allowedStages, []);

    // Chen family's own project (which never depicted Mallory, and where Dad & Mom still have active_confirmed spouse edge) passes print_fulfillment!
    const printRestored = await callAuth(
      "GET",
      "/v1/family/b19/projects/proj-family-reunion/stage-matrix?stage=print_fulfillment",
    );
    assert.equal(printRestored.status, 200);
    assert.equal(printRestored.json.data.allowed, true);

    // =========================================================================
    // 5. PG17 Pool Restart Durability & Tamper-Evident Audit Redaction Verification
    // =========================================================================
    await stopServer();
    await runtime.close();
    runtime = await connectRuntime("ltm-b19-pg17-restarted");
    await startServer();

    const graphAfterRestart = await callAuth("GET", "/v1/family/b19/graphs/fg-pg-chen");
    assert.equal(graphAfterRestart.status, 200);
    assert.equal(graphAfterRestart.json.data.graph.status, "active");
    const malloryAfterRestart = graphAfterRestart.json.data.graph.participants.find(
      (p) => p.participantId === "part-pg-mallory",
    );
    assert.equal(malloryAfterRestart.status, "exited");
    const forgedEdgeAfterRestart = graphAfterRestart.json.data.graph.edges.find(
      (e) => e.edgeId === "edge-mallory-forged",
    );
    assert.equal(forgedEdgeAfterRestart.status, "severed");

    const auditVerification = await runtime.verifyAuditChain(makeSystemActor(tenantA));
    assert.equal(auditVerification.valid, true);
    const audits = await runtime.listAudit(makeSystemActor(tenantA), 200);
    const serializedAudits = JSON.stringify(audits);
    // Raw emails and raw invite tokens must NEVER appear in audit logs or idempotent action records (F-06)
    assert.equal(serializedAudits.includes("aunt.pg@example.com"), false);
    assert.equal(serializedAudits.includes("mom.pg@example.com"), false);
    assert.equal(serializedAudits.includes(auntInv.json.data.inviteToken), false);

    const actionRecords = await runtime.listRecords(
      { ...makeSystemActor(tenantA), purpose: "family_graph" },
      { collection: B19_ACTIONS_COLLECTION, limit: 200 },
    );
    const serializedActions = JSON.stringify(actionRecords);
    assert.equal(serializedActions.includes("b19inv_"), false);
    assert.equal(serializedActions.includes(auntInv.json.data.inviteToken), false);
  },
);
