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
          permissions: ["record:create", "record:read"],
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

    // Create two projects:
    // - proj-uncle-silent (depicts Dad + Silent Uncle)
    // - proj-family-reunion (depicts Dad + Mom + Aunt + Minor Child, bound to work-pg-reunion-v1)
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

    // Seed B10 active share + B11 library asset + B17 certificate for related-works & share-revocation verification
    const sysA = makeSystemActor(tenantA);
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
    // Restricting away public_sharing immediately revoked b10sh-pg-reunion-1!
    assert.deepEqual(auntRestrict.json.data.revokedB10ShareIds, ["b10sh-pg-reunion-1"]);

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

    // Raw national ID in minimizedEvidence is rejected (422)
    const rawPiiEvidenceBlocked = await callAuth(
      "POST",
      "/v1/family/b19/graphs/fg-pg-chen/relationships/edge-mallory-forged/respond",
      {
        idem: "idem-dad-report-rawpii",
        body: {
          response: "report_forged",
          minimizedEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: sha256Of("raw-id-attempt"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_PG_901",
            redactedIssuerCode: "CNID_31010119880101553X",
          },
        },
      },
    );
    assert.equal(rawPiiEvidenceBlocked.status, 422);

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

    // Mallory voluntarily exits graph via member_exit freeze workflow -> severs & freezes Mallory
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

    // Chen family's own project (which never depicted Mallory) is active and print_fulfillment passes again!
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
    // Raw emails and raw invite tokens must NEVER appear in audit logs
    assert.equal(serializedAudits.includes("aunt.pg@example.com"), false);
    assert.equal(serializedAudits.includes("mom.pg@example.com"), false);
    assert.equal(serializedAudits.includes(auntInv.json.data.inviteToken), false);
  },
);
