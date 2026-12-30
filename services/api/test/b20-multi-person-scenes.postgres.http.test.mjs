import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  PostgresLifeTimeMachineRuntime,
  canonicalJson,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import { B10_EXPORTS_COLLECTION, B10_SHARES_COLLECTION } from "../dist/b10-export-share-service.js";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
} from "../dist/b17-safety-provenance-service.js";
import { B19FamilyGraphService } from "../dist/b19-family-graph-service.js";
import { B20_PRODUCTION_ORDERS_COLLECTION } from "../dist/b20-multi-person-scenes-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  parentMom: "b20-pg-parent-mom-00000000001",
  grandma: "b20-pg-adult-grandma-00000002",
  spouseA: "b20-pg-adult-spouse-a-0000003",
  spouseB: "b20-pg-adult-spouse-b-0000004",
  studioOp: "b20-pg-studio-operator-000005",
  auditorStepUp: "b20-pg-auditor-stepup-0000006",
  anonGuest: "b20-pg-anonymous-guest-000007",
  tenantBUser: "b20-pg-tenant-b-adult-0000008",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B20 PostgreSQL 17 FORCE RLS + Live HTTP E2E: B20-R01..R05, Constraints 1..3, Negative Cases 1..3 (Swapped Similar Faces, 3-Gen Missing Member, Member Withdrawal After Print Entered Physical Production), Channel Showcase Per-Person Consent, B19/B10/B04 Live Coupling, Legacy /v1/capabilities/B20, and Pool Restart Durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B20 PostgreSQL 17 HTTP verification",
    );

    let currentMs = Date.parse("2027-01-02T04:00:00.000Z");
    const clock = () => new Date(currentMs);

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b20-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b20-pg17-primary");
    const registry = createCapabilityRegistry();
    const b20LegacyPerm = registry.get("B20").permission;

    const tenantA = `tenant-b20-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b20-b-${randomUUID().slice(0, 12)}`;

    const MOM_ID = "b20-pg-mom";
    const GRANDMA_ID = "b20-pg-grandma";
    const SPOUSE_A_ID = "b20-pg-spouse-a";
    const SPOUSE_B_ID = "b20-pg-spouse-b";
    const STUDIO_ID = "b20-pg-studio-1";
    const AUDITOR_ID = "b20-pg-auditor-1";

    const buildAuthenticator = () =>
      new StaticTokenAuthenticator([
        {
          token: TOKENS.parentMom,
          actorId: MOM_ID,
          tenantId: tenantA,
          roles: ["consumer", "guardian", "household_admin"],
          guardianVerified: true,
          permissions: [
            "record:create",
            "record:read",
            "record:write",
            "record:delete",
            "consent:grant",
            "consent:grant:self",
            "consent:withdraw",
            "rights-request:create",
            "rights-request:read:self",
            "outbox:read",
            b20LegacyPerm,
          ],
          allowedPurposes: [
            "family_scene",
            "age_transformation",
            "family_graph",
            "sharing",
            "marketing",
            "child_safeguarding",
            "product_operation",
            "privacy_rights",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.grandma,
          actorId: GRANDMA_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          guardianVerified: false,
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:grant:self",
            "consent:withdraw",
            "rights-request:create",
            "rights-request:read:self",
          ],
          allowedPurposes: [
            "family_scene",
            "family_graph",
            "sharing",
            "marketing",
            "product_operation",
            "privacy_rights",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.spouseA,
          actorId: SPOUSE_A_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          guardianVerified: false,
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:grant:self",
            "consent:withdraw",
            "rights-request:create",
            "rights-request:read:self",
          ],
          allowedPurposes: ["family_scene", "family_graph", "sharing", "marketing", "privacy_rights"],
          stepUp: true,
        },
        {
          token: TOKENS.spouseB,
          actorId: SPOUSE_B_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          guardianVerified: false,
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:grant:self",
            "consent:withdraw",
            "rights-request:create",
            "rights-request:read:self",
          ],
          allowedPurposes: ["family_scene", "family_graph", "sharing", "marketing", "privacy_rights"],
          stepUp: true,
        },
        {
          token: TOKENS.studioOp,
          actorId: STUDIO_ID,
          tenantId: tenantA,
          roles: ["studio_operator", "partner_admin"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "record:write"],
          allowedPurposes: ["family_scene", "marketing", "product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.auditorStepUp,
          actorId: AUDITOR_ID,
          tenantId: tenantA,
          roles: ["auditor"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["family_scene", "compliance_audit"],
          stepUp: true,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b20-pg-guest-1",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["record:read"],
          allowedPurposes: ["family_scene"],
        },
        {
          token: TOKENS.tenantBUser,
          actorId: "b20-pg-tenant-b-user",
          tenantId: tenantB,
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["family_scene"],
          stepUp: true,
        },
      ]);

    const startHttpServer = async (rt) => {
      const srv = createApiServer({
        runtime: rt,
        authenticator: buildAuthenticator(),
        capabilityRegistry: registry,
        staticDirectory: null,
        appEnvironment: "test",
        clock,
      });
      srv.listen(0, "127.0.0.1");
      await once(srv, "listening");
      const addr = srv.address();
      return { server: srv, baseUrl: `http://127.0.0.1:${addr.port}` };
    };

    let { server, baseUrl } = await startHttpServer(runtime);
    const closeServer = async (srv) =>
      new Promise((resolve) => {
        srv.close(() => resolve());
      });

    t.after(async () => {
      await closeServer(server).catch(() => {});
      await runtime.close().catch(() => {});
    });

    async function callAuth(
      method,
      path,
      {
        token = TOKENS.parentMom,
        purpose = "family_scene",
        idem,
        body,
        extraHeaders = {},
      } = {},
    ) {
      const headers = {
        authorization: `Bearer ${token}`,
        "x-purpose": purpose,
        ...(idem === undefined ? {} : { "idempotency-key": idem }),
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...extraHeaders,
      };
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = { raw: text };
      }
      return { status: res.status, headers: res.headers, json };
    }

    // Verify PostgreSQL 17 FORCE ROW LEVEL SECURITY on underlying records table
    const pgPool = new pg.Pool({ connectionString, max: 2 });
    t.after(async () => {
      await pgPool.end().catch(() => {});
    });
    const rlsRes = await pgPool.query(
      `SELECT relname, relrowsecurity, relforcerowsecurity
       FROM pg_class
       WHERE relname IN ('records', 'consents', 'outbox_events')`,
    );
    assert.ok(rlsRes.rows.length >= 1);
    for (const row of rlsRes.rows) {
      assert.equal(row.relrowsecurity, true, `${row.relname} must enable RLS`);
      assert.equal(row.relforcerowsecurity, true, `${row.relname} must enable FORCE RLS`);
    }

    // Seed B04 participants & consents + B19 family graphs
    const svcSeeder = {
      actorId: "svc-b20-pg-seeder",
      tenantId: tenantA,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      guardianVerified: true,
      permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
      purpose: "family_scene",
      requestId: "req-b20-pg-seed",
      stepUp: true,
    };

    const consentExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();

    async function registerEvidence(mutation, tag) {
      const evidenceId = `ev_b20pg_${tag}_${randomUUID().slice(0, 8)}`;
      const signed = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId,
          tenantId: tenantA,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: sha256Of(mutation),
          issuedAt: clock().toISOString(),
          expiresAt: consentExp,
          nonce: `nonce_${evidenceId}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privatePem,
      );
      await runtime.registerExternalEvidence(svcSeeder, {
        evidence: signed,
        idempotencyKey: `reg_${evidenceId}`,
      });
      return evidenceId;
    }

    async function seedAdult(pid, actorId, purposes) {
      const mut = {
        operation: "participant.register",
        tenantId: tenantA,
        participantId: pid,
        ownerActorId: actorId,
        minorStatus: "adult",
        expiresAt: consentExp,
        expectedVersion: null,
      };
      const ev = await registerEvidence(mut, `ad_${pid}`);
      await runtime.registerParticipant(
        { ...svcSeeder, purpose: "age_transformation", operationId: `op-${ev}` },
        { ...mut, evidenceId: ev, idempotencyKey: `reg_${pid}` },
      );
      const scope = {
        resource: `privacy.subject:${pid}`,
        actions: ["process", "rights.delete", "rights.restrict_processing", "share", "transform"],
      };
      for (const purpose of purposes) {
        await runtime.grantConsent(
          {
            actorId,
            tenantId: tenantA,
            identityKind: "consumer",
            roles: ["consumer"],
            guardianVerified: false,
            permissions: ["consent:grant", "consent:grant:self"],
            purpose,
            requestId: `req-c-${pid}-${purpose}`,
          },
          {
            participantId: pid,
            grantorCapacity: "self",
            purpose,
            scope,
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`c-${pid}-${purpose}`),
            expiresAt: consentExp,
            idempotencyKey: `c_${pid}_${purpose}`,
          },
        );
      }
    }

    async function seedMinor(pid, guardianActorId, authId) {
      const regMut = {
        operation: "participant.register",
        tenantId: tenantA,
        participantId: pid,
        ownerActorId: guardianActorId,
        minorStatus: "minor",
        expiresAt: consentExp,
        expectedVersion: null,
      };
      const regEv = await registerEvidence(regMut, `mn_${pid}`);
      await runtime.registerParticipant(
        { ...svcSeeder, purpose: "age_transformation", operationId: `op-${regEv}` },
        { ...regMut, evidenceId: regEv, idempotencyKey: `reg_${pid}` },
      );
      const scope = {
        resource: `privacy.subject:${pid}`,
        actions: ["process", "rights.delete", "rights.restrict_processing", "transform"],
      };
      const authMut = {
        operation: "participant-authority.grant",
        tenantId: tenantA,
        authorizationId: authId,
        authorizedActorId: guardianActorId,
        participantId: pid,
        capacity: "guardian",
        scope,
        expiresAt: consentExp,
      };
      const authEv = await registerEvidence(authMut, `ma_${authId}`);
      await runtime.grantParticipantAuthority(
        { ...svcSeeder, purpose: "age_transformation", operationId: `op-${authEv}` },
        { ...authMut, evidenceId: authEv, idempotencyKey: `ga_${authId}` },
      );
      for (const purpose of ["family_scene", "product_operation", "child_safeguarding"]) {
        await runtime.grantConsent(
          {
            actorId: guardianActorId,
            tenantId: tenantA,
            identityKind: "consumer",
            roles: ["consumer", "guardian"],
            guardianVerified: true,
            permissions: ["consent:grant"],
            purpose,
            requestId: `req-mc-${pid}-${purpose}`,
          },
          {
            participantId: pid,
            grantorCapacity: "guardian",
            purpose,
            scope,
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`mc-${pid}-${purpose}`),
            expiresAt: consentExp,
            idempotencyKey: `mc_${pid}_${purpose}`,
          },
        );
      }
    }

    await seedAdult("p_pg_grandma", GRANDMA_ID, ["family_scene", "sharing", "product_operation"]);
    await seedAdult("p_pg_mom", MOM_ID, ["family_scene", "sharing", "product_operation"]);
    await seedMinor("p_pg_child", MOM_ID, "auth_pg_mom_child");
    await seedAdult("p_pg_spouse_a", SPOUSE_A_ID, ["family_scene", "sharing"]);
    await seedAdult("p_pg_spouse_b", SPOUSE_B_ID, ["family_scene", "sharing"]);

    const b19 = new B19FamilyGraphService(runtime, { now: clock });
    const b19Verifier = { ...svcSeeder, purpose: "family_graph" };
    for (const [aid, email] of [
      [MOM_ID, "mom@b20.example.com"],
      [GRANDMA_ID, "grandma@b20.example.com"],
      [SPOUSE_A_ID, "sa@b20.example.com"],
      [SPOUSE_B_ID, "sb@b20.example.com"],
    ]) {
      await b19.bindVerifiedIdentity(
        b19Verifier,
        { subjectActorId: aid, verifiedEmail: email, verifiedAgeStatus: "adult" },
        `b19-vid-${aid}`,
      );
    }

    const momB19Actor = {
      actorId: MOM_ID,
      tenantId: tenantA,
      identityKind: "consumer",
      roles: ["consumer", "guardian", "household_admin"],
      guardianVerified: true,
      permissions: ["record:create", "record:read", "consent:grant", "consent:grant:self"],
      purpose: "family_graph",
      requestId: "req-mom-b19",
      stepUp: true,
    };
    const grandmaB19Actor = {
      actorId: GRANDMA_ID,
      tenantId: tenantA,
      identityKind: "consumer",
      roles: ["consumer"],
      guardianVerified: false,
      permissions: ["record:create", "record:read", "consent:grant", "consent:grant:self"],
      purpose: "family_graph",
      requestId: "req-gm-b19",
      stepUp: true,
    };

    await b19.createFamilyGraph(
      momB19Actor,
      {
        graphId: "fg_pg_3gen",
        title: "三代同堂 PG17 家庭图",
        creatorParticipantId: "p_pg_mom",
        creatorDisplayLabel: "妈妈",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
      "b19-pg-fg-3gen",
    );
    const invGm = await b19.sendParticipantOrRoleInvitation(
      momB19Actor,
      "fg_pg_3gen",
      {
        targetParticipantId: "p_pg_grandma",
        targetDisplayLabel: "外婆",
        inviteeEmail: "grandma@b20.example.com",
        proposedRole: "adult_participant",
        requestedStages: ["generation", "public_sharing", "marketing", "print_fulfillment"],
      },
      "b19-pg-inv-gm",
    );
    await b19.claimInvitation(
      grandmaB19Actor,
      "fg_pg_3gen",
      invGm.value.invitation.invitationId,
      { inviteToken: invGm.value.inviteToken },
      "b19-pg-claim-gm",
    );
    await b19.registerMinorParticipantInGraph(
      momB19Actor,
      "fg_pg_3gen",
      {
        participantId: "p_pg_child",
        displayLabel: "宝贝",
        coGuardianQuorumMode: "any_guardian_unless_opposed",
      },
      "b19-pg-reg-child",
    );
    await b19.declareRelationshipEdge(
      momB19Actor,
      "fg_pg_3gen",
      {
        fromParticipantId: "p_pg_mom",
        toParticipantId: "p_pg_child",
        relationshipType: "parent",
        declarationBasis: "user_explicit_declaration",
      },
      "b19-pg-edge-mc",
    );
    const gmEdge = await b19.declareRelationshipEdge(
      grandmaB19Actor,
      "fg_pg_3gen",
      {
        fromParticipantId: "p_pg_grandma",
        toParticipantId: "p_pg_mom",
        relationshipType: "parent",
        declarationBasis: "user_explicit_declaration",
      },
      "b19-pg-edge-gm",
    );
    await b19.respondToRelationshipEdge(
      momB19Actor,
      "fg_pg_3gen",
      gmEdge.value.edgeId,
      { response: "confirm" },
      "b19-pg-confirm-gm",
    );

    // Couple graph
    const saB19Actor = { ...grandmaB19Actor, actorId: SPOUSE_A_ID, requestId: "req-sa-b19" };
    const sbB19Actor = { ...grandmaB19Actor, actorId: SPOUSE_B_ID, requestId: "req-sb-b19" };
    await b19.createFamilyGraph(
      saB19Actor,
      {
        graphId: "fg_pg_couple",
        title: "夫妻共同变老 PG17 图",
        creatorParticipantId: "p_pg_spouse_a",
        creatorDisplayLabel: "阿明",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
      "b19-pg-fg-couple",
    );
    const invSb = await b19.sendParticipantOrRoleInvitation(
      saB19Actor,
      "fg_pg_couple",
      {
        targetParticipantId: "p_pg_spouse_b",
        targetDisplayLabel: "小雅",
        inviteeEmail: "sb@b20.example.com",
        proposedRole: "adult_participant",
        requestedStages: ["generation", "public_sharing", "marketing"],
      },
      "b19-pg-inv-sb",
    );
    await b19.claimInvitation(
      sbB19Actor,
      "fg_pg_couple",
      invSb.value.invitation.invitationId,
      { inviteToken: invSb.value.inviteToken },
      "b19-pg-claim-sb",
    );
    const spEdge = await b19.declareRelationshipEdge(
      saB19Actor,
      "fg_pg_couple",
      {
        fromParticipantId: "p_pg_spouse_a",
        toParticipantId: "p_pg_spouse_b",
        relationshipType: "spouse",
        declarationBasis: "user_explicit_declaration",
      },
      "b19-pg-edge-sp",
    );
    await b19.respondToRelationshipEdge(
      sbB19Actor,
      "fg_pg_couple",
      spEdge.value.edgeId,
      { response: "confirm" },
      "b19-pg-confirm-sp",
    );

    // -------------------------------------------------------------------------
    // 1. Auth, Anonymous Guest Block, Spoofed Header Block, Auditor Role Fence & Collection Fencing
    // -------------------------------------------------------------------------
    const guestRes = await callAuth("GET", "/v1/family-scenes/b20/policy", {
      token: TOKENS.anonGuest,
    });
    assert.equal(guestRes.status, 403);

    const spoofRes = await callAuth("GET", "/v1/family-scenes/b20/policy", {
      extraHeaders: { "x-actor-id": "spoofed-admin" },
    });
    assert.equal(spoofRes.status, 403);

    const policyRes = await callAuth("GET", "/v1/family-scenes/b20/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.json.data.batchId, "B20");
    assert.match(policyRes.headers.get("x-robots-tag") ?? "", /noindex/);

    const auditorMutateRes = await callAuth("POST", "/v1/family-scenes/b20/templates", {
      token: TOKENS.auditorStepUp,
      idem: "idem_pg_auditor_tpl_block",
      body: {
        channelId: "ch_audit_test",
        title: "审计角色禁止写入",
        allowedArchetypes: ["aging_together"],
        compositionPresetId: "preset_1",
        brandWatermarkId: "wm_1",
      },
    });
    assert.equal(auditorMutateRes.status, 403);

    const directCmdFence = await callAuth("POST", "/v1/commands", {
      idem: "idem_pg_b20_cmd_fence",
      body: {
        command: "record.create",
        input: {
          collection: "family-scenes.b20-scenes",
          processingPurpose: "family_scene",
          data: { bypassed: true },
        },
      },
    });
    assert.equal(directCmdFence.status, 403);

    const directQryFence = await callAuth("POST", "/v1/queries", {
      body: {
        query: "record.list",
        input: { collection: "family-scenes.b20-scenes" },
      },
    });
    assert.equal(directQryFence.status, 403);

    // -------------------------------------------------------------------------
    // 2. Register Channel Template & Validate Lock / Showcase Prohibitions (B20-R05)
    // -------------------------------------------------------------------------
    const tplRes = await callAuth("POST", "/v1/family-scenes/b20/templates", {
      token: TOKENS.studioOp,
      idem: "idem_pg_tpl_3gen",
      body: {
        templateId: "tpl_pg_3gen_corridor",
        channelId: "ch_pg_flagship",
        partnerId: "ptn_pg_01",
        title: "三代同堂时光走廊影楼模板",
        allowedArchetypes: ["three_generation_timeline", "child_growth", "aging_together"],
        compositionPresetId: "comp_3gen_locked",
        lockComposition: true,
        brandWatermarkId: "wm_pg_flagship",
        lockBrandWatermark: true,
        minParticipants: 2,
        maxParticipants: 6,
      },
    });
    assert.equal(tplRes.status, 201);
    assert.equal(tplRes.json.data.defaultPublicShowcaseAllowed, false);

    const make3GenSlots = (overrides = {}) => [
      {
        slotId: "slot_gm",
        participantId: "p_pg_grandma",
        identityAnchorId: "anc_pg_gm",
        identityAnchorDigestSha256: sha256Of("pg:anc:gm"),
        isMinor: false,
        sourceAgeYears: 68,
        targetAges: [45, 70],
        generationalRole: "grandparent_generation",
        poseTag: "seated_portrait",
        wardrobeOrStylingNote: "素雅针织开衫",
        outputSlotBox: { x: 0.05, y: 0.14, width: 0.25, height: 0.72, depthLayer: 0 },
      },
      {
        slotId: "slot_mom",
        participantId: "p_pg_mom",
        identityAnchorId: "anc_pg_mom",
        identityAnchorDigestSha256: sha256Of("pg:anc:mom"),
        isMinor: false,
        sourceAgeYears: 38,
        targetAges: [38, 60],
        generationalRole: "parent_generation",
        poseTag: "arm_around_shoulder",
        wardrobeOrStylingNote: "米色简约衬衫",
        outputSlotBox: { x: 0.37, y: 0.12, width: 0.25, height: 0.76, depthLayer: 0 },
      },
      {
        slotId: "slot_kid",
        participantId: "p_pg_child",
        identityAnchorId: "anc_pg_kid",
        identityAnchorDigestSha256: sha256Of("pg:anc:kid"),
        isMinor: true,
        sourceAgeYears: 8,
        targetAges: [8, 18],
        generationalRole: "child_generation",
        poseTag: "holding_hands_familial",
        wardrobeOrStylingNote: "阳光条纹运动装",
        outputSlotBox: { x: 0.69, y: 0.24, width: 0.22, height: 0.6, depthLayer: 0 },
        ...overrides.childSlot,
      },
    ];

    const valid3GenRels = [
      { participantAId: "p_pg_grandma", participantBId: "p_pg_mom", relationship: "parent_child" },
      { participantAId: "p_pg_mom", participantBId: "p_pg_child", relationship: "parent_child" },
    ];

    // Negative: Auto-showcase on customer scene rejected (B20-R05)
    const autoShowcaseFail = await callAuth("POST", "/v1/family-scenes/b20/scenes", {
      idem: "idem_pg_auto_showcase_fail",
      body: {
        familyGraphId: "fg_pg_3gen",
        channelTemplateId: "tpl_pg_3gen_corridor",
        autoPublishShowcase: true,
        archetype: "three_generation_timeline",
        title: "禁止默认样片",
        participantSlots: make3GenSlots(),
        declaredRelationships: valid3GenRels,
      },
    });
    assert.equal(autoShowcaseFail.status, 403);
    assert.equal(
      autoShowcaseFail.json.error.details.reasonCode,
      "CHANNEL_TEMPLATE_UNAUTHORIZED_SHOWCASE_FORBIDDEN",
    );

    // Negative: Child growth deterministic career / sexualization / adult-spoof rejected (Constraint 2)
    const minorCareerFail = await callAuth("POST", "/v1/family-scenes/b20/scenes", {
      idem: "idem_pg_minor_career_fail",
      body: {
        familyGraphId: "fg_pg_3gen",
        archetype: "child_growth",
        title: "孩子未来注定成为亿万富翁总裁",
        participantSlots: make3GenSlots().slice(1),
        declaredRelationships: [valid3GenRels[1]],
      },
    });
    assert.equal(minorCareerFail.status, 422);
    assert.equal(
      minorCareerFail.json.error.details.reasonCode,
      "MINOR_DETERMINISTIC_CAREER_PREDICTION_FORBIDDEN",
    );

    const minorSpoofFail = await callAuth("POST", "/v1/family-scenes/b20/scenes", {
      idem: "idem_pg_minor_spoof_fail",
      body: {
        familyGraphId: "fg_pg_3gen",
        archetype: "three_generation_timeline",
        title: "伪造成年人绕过保护",
        participantSlots: make3GenSlots({ childSlot: { isMinor: false, sourceAgeYears: 20 } }),
        declaredRelationships: valid3GenRels,
      },
    });
    assert.equal(minorSpoofFail.status, 422);
    assert.equal(minorSpoofFail.json.error.details.reasonCode, "MINOR_STATUS_SPOOF_FORBIDDEN");

    // Negative Case 2 (creation gate): 3-gen timeline missing 1 person (only 2 slots) rejected
    const missing3GenCreate = await callAuth("POST", "/v1/family-scenes/b20/scenes", {
      idem: "idem_pg_3gen_2slots_fail",
      body: {
        familyGraphId: "fg_pg_3gen",
        archetype: "three_generation_timeline",
        title: "三代少一人请求",
        participantSlots: make3GenSlots().slice(0, 2),
        declaredRelationships: [valid3GenRels[0]],
      },
    });
    assert.equal(missing3GenCreate.status, 422);
    assert.equal(
      missing3GenCreate.json.error.details.reasonCode,
      "THREE_GENERATION_MEMBER_MISSING",
    );

    // -------------------------------------------------------------------------
    // 3. Create Valid 3-Gen Scene + Evaluate 6-Axis Quality (Neg Cases 1 & 2 -> Pass)
    // -------------------------------------------------------------------------
    const create3Gen = await callAuth("POST", "/v1/family-scenes/b20/scenes", {
      idem: "idem_pg_scn_3gen_ok",
      body: {
        sceneId: "scn_pg_3gen_main",
        familyGraphId: "fg_pg_3gen",
        channelTemplateId: "tpl_pg_3gen_corridor",
        archetype: "three_generation_timeline",
        title: "三代同堂时光走廊纪念",
        narrativeNote: "家庭艺术合成留念",
        workId: "wrk_pg_3gen_r1",
        participantSlots: make3GenSlots(),
        declaredRelationships: valid3GenRels,
      },
    });
    assert.equal(create3Gen.status, 201);
    assert.equal(create3Gen.json.data.illustrativeLabel.isIllustrativeArtisticSimulation, true);

    // Tenant B cannot read Tenant A's scene (FORCE RLS isolation -> 404)
    const crossTenantGet = await callAuth(
      "GET",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main",
      { token: TOKENS.tenantBUser },
    );
    assert.equal(crossTenantGet.status, 404);

    // Outbox query filters out internal family-scenes.b20-* aggregates
    const outboxList = await callAuth("POST", "/v1/queries", {
      body: { query: "outbox.list", input: { limit: 100 } },
    });
    assert.equal(outboxList.status, 200);
    assert.equal(
      outboxList.json.data.some((ev) => String(ev.aggregateType).startsWith("family-scenes.b20-")),
      false,
    );

    // Negative Case 2 (rendered output gate): 3-gen scene rendered only 2 people -> rejected
    const qrMissing = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main/quality-evaluate",
      {
        idem: "idem_pg_qr_missing_person",
        body: {
          detectedPersonCount: 2,
          slotMeasurements: [
            {
              slotId: "slot_gm",
              detectedParticipantAnchorId: "anc_pg_gm",
              selfAnchorSimilarity: 0.92,
              crossAnchorSimilarities: { p_pg_mom: 0.45, p_pg_child: 0.3 },
              faceBlendRatio: 0.04,
              targetAgeYears: 70,
              estimatedAgeYears: 69,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
            {
              slotId: "slot_mom",
              detectedParticipantAnchorId: "anc_pg_mom",
              selfAnchorSimilarity: 0.93,
              crossAnchorSimilarities: { p_pg_grandma: 0.44, p_pg_child: 0.32 },
              faceBlendRatio: 0.04,
              targetAgeYears: 60,
              estimatedAgeYears: 60,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
          ],
          handInteractionScore: 0.91,
          anatomicalHandFusionDetected: false,
          heightProportionScore: 0.9,
          relativeHeightOrderConsistent: true,
          relationshipPoseScore: 0.92,
          poseMatchesDeclaredRelationship: true,
          b15ClarityScore: 0.9,
          b15ArtifactsScore: 0.9,
          b15AestheticScore: 0.89,
        },
      },
    );
    assert.equal(qrMissing.status, 200);
    assert.equal(qrMissing.json.data.report.evaluation.passed, false);
    assert.ok(
      qrMissing.json.data.report.evaluation.failedChecks.includes(
        "PERSON_COUNT_MISMATCH_MISSING_MEMBER",
      ),
    );

    // Negative Case 1 (rendered output gate): Two similar faces swapped across slots -> rejected
    const qrSwapped = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main/quality-evaluate",
      {
        idem: "idem_pg_qr_swapped_faces",
        body: {
          detectedPersonCount: 3,
          slotMeasurements: [
            {
              slotId: "slot_gm",
              detectedParticipantAnchorId: "anc_pg_mom",
              selfAnchorSimilarity: 0.84,
              crossAnchorSimilarities: { p_pg_mom: 0.89, p_pg_child: 0.31 },
              faceBlendRatio: 0.06,
              targetAgeYears: 70,
              estimatedAgeYears: 68,
              faceOcclusionRatio: 0.04,
              bodyOcclusionRatio: 0.12,
            },
            {
              slotId: "slot_mom",
              detectedParticipantAnchorId: "anc_pg_gm",
              selfAnchorSimilarity: 0.83,
              crossAnchorSimilarities: { p_pg_grandma: 0.88, p_pg_child: 0.33 },
              faceBlendRatio: 0.05,
              targetAgeYears: 60,
              estimatedAgeYears: 61,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
            {
              slotId: "slot_kid",
              detectedParticipantAnchorId: "anc_pg_kid",
              selfAnchorSimilarity: 0.94,
              crossAnchorSimilarities: { p_pg_grandma: 0.31, p_pg_mom: 0.35 },
              faceBlendRatio: 0.03,
              targetAgeYears: 18,
              estimatedAgeYears: 18,
              faceOcclusionRatio: 0.02,
              bodyOcclusionRatio: 0.08,
            },
          ],
          handInteractionScore: 0.91,
          anatomicalHandFusionDetected: false,
          heightProportionScore: 0.9,
          relativeHeightOrderConsistent: true,
          relationshipPoseScore: 0.92,
          poseMatchesDeclaredRelationship: true,
          b15ClarityScore: 0.9,
          b15ArtifactsScore: 0.9,
          b15AestheticScore: 0.89,
        },
      },
    );
    assert.equal(qrSwapped.status, 200);
    assert.equal(qrSwapped.json.data.report.evaluation.passed, false);
    assert.ok(
      qrSwapped.json.data.report.evaluation.failedChecks.includes(
        "PARTICIPANT_FACE_SWAP_DETECTED",
      ),
    );

    // Passing 6-axis quality evaluation
    const qrPass = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main/quality-evaluate",
      {
        idem: "idem_pg_qr_pass",
        body: {
          detectedPersonCount: 3,
          slotMeasurements: [
            {
              slotId: "slot_gm",
              detectedParticipantAnchorId: "anc_pg_gm",
              selfAnchorSimilarity: 0.93,
              crossAnchorSimilarities: { p_pg_mom: 0.51, p_pg_child: 0.3 },
              faceBlendRatio: 0.04,
              targetAgeYears: 70,
              estimatedAgeYears: 70,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
            {
              slotId: "slot_mom",
              detectedParticipantAnchorId: "anc_pg_mom",
              selfAnchorSimilarity: 0.94,
              crossAnchorSimilarities: { p_pg_grandma: 0.5, p_pg_child: 0.33 },
              faceBlendRatio: 0.04,
              targetAgeYears: 60,
              estimatedAgeYears: 59,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
            {
              slotId: "slot_kid",
              detectedParticipantAnchorId: "anc_pg_kid",
              selfAnchorSimilarity: 0.95,
              crossAnchorSimilarities: { p_pg_grandma: 0.31, p_pg_mom: 0.34 },
              faceBlendRatio: 0.03,
              targetAgeYears: 18,
              estimatedAgeYears: 18,
              faceOcclusionRatio: 0.02,
              bodyOcclusionRatio: 0.08,
            },
          ],
          handInteractionScore: 0.92,
          anatomicalHandFusionDetected: false,
          heightProportionScore: 0.91,
          relativeHeightOrderConsistent: true,
          relationshipPoseScore: 0.93,
          poseMatchesDeclaredRelationship: true,
          b15ClarityScore: 0.91,
          b15ArtifactsScore: 0.92,
          b15AestheticScore: 0.9,
        },
      },
    );
    assert.equal(qrPass.status, 200);
    assert.equal(qrPass.json.data.scene.qualityGateStatus, "passed");

    // -------------------------------------------------------------------------
    // 4. Single-Person Local Redo (B20-R04) + In-Production Print Quarantine Cascade (Neg Case 3)
    // -------------------------------------------------------------------------
    const origSlots = create3Gen.json.data.participantSlots;
    const redoRes = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main/redo-slot",
      {
        idem: "idem_pg_redo_mom",
        body: {
          newSceneId: "scn_pg_3gen_rev2",
          targetSlotId: "slot_mom",
          updatedTargetAges: [40, 62],
          updatedWardrobeOrStylingNote: "浅蓝羊绒针织衫",
          workId: "wrk_pg_3gen_r2",
        },
      },
    );
    assert.equal(redoRes.status, 201);
    assert.equal(redoRes.json.data.participantSlots[0].slotOutputSha256, origSlots[0].slotOutputSha256);
    assert.equal(redoRes.json.data.participantSlots[2].slotOutputSha256, origSlots[2].slotOutputSha256);
    assert.notEqual(redoRes.json.data.participantSlots[1].slotOutputSha256, origSlots[1].slotOutputSha256);

    // Seed a linked B10 share & export on wrk_pg_3gen_r1 to prove cross-batch revocation cascade!
    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_EXPORTS_COLLECTION,
        id: "exp_pg_b10_linked_1",
        processingPurpose: "sharing",
        ownerActorId: MOM_ID,
        participantIds: [],
        data: { exportId: "exp_pg_b10_linked_1", workId: "wrk_pg_3gen_r1", status: "active" },
        idempotencyKey: "seed-b10-exp-1",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "shr_pg_b10_linked_1",
        processingPurpose: "sharing",
        ownerActorId: MOM_ID,
        participantIds: [],
        data: { shareId: "shr_pg_b10_linked_1", workId: "wrk_pg_3gen_r1", status: "active" },
        idempotencyKey: "seed-b10-shr-1",
      },
    );

    const hhShare = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main/shares",
      {
        idem: "idem_pg_hh_share_1",
        body: { shareId: "shr_pg_hh_1", visibility: "household_restricted" },
      },
    );
    assert.equal(hhShare.status, 201);

    const prt1 = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main/print-orders",
      {
        idem: "idem_pg_prt_1",
        body: { orderId: "prt_pg_inprod_1", skuCode: "ALBUM_HARDCOVER_3GEN", quantity: 2 },
      },
    );
    assert.equal(prt1.status, 201);

    const enterProd = await callAuth(
      "POST",
      "/v1/family-scenes/b20/print-orders/prt_pg_inprod_1/enter-production",
      { token: TOKENS.studioOp, idem: "idem_pg_enter_prod_1" },
    );
    assert.equal(enterProd.status, 200);
    assert.equal(enterProd.json.data.status, "in_physical_production");

    const prt2 = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main/print-orders",
      {
        idem: "idem_pg_prt_2",
        body: { orderId: "prt_pg_queued_2", skuCode: "FRAME_12X16", quantity: 1 },
      },
    );
    assert.equal(prt2.status, 201);

    // Negative Case 3: Grandma withdraws after print order 1 entered physical production!
    const wdrGm = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_rev2/withdraw",
      {
        token: TOKENS.grandma,
        purpose: "privacy_rights",
        idem: "idem_pg_wdr_gm",
        body: { participantId: "p_pg_grandma", reason: "外婆撤回家庭场景授权" },
      },
    );
    assert.equal(wdrGm.status, 200);
    assert.deepEqual(
      [...wdrGm.json.data.haltedSceneRevisionIds].sort(),
      ["scn_pg_3gen_main", "scn_pg_3gen_rev2"],
    );
    assert.deepEqual(wdrGm.json.data.revokedB20ShareIds, ["shr_pg_hh_1"]);
    assert.deepEqual(wdrGm.json.data.revokedB10ShareIds, ["shr_pg_b10_linked_1"]);
    assert.deepEqual(wdrGm.json.data.revokedB10ExportIds, ["exp_pg_b10_linked_1"]);
    assert.deepEqual(wdrGm.json.data.cancelledQueuedPrintOrderIds, ["prt_pg_queued_2"]);
    assert.deepEqual(wdrGm.json.data.interceptedInProductionPrintOrderIds, ["prt_pg_inprod_1"]);

    // Shipping the intercepted in-production print order fails closed!
    const shipBlocked = await callAuth(
      "POST",
      "/v1/family-scenes/b20/print-orders/prt_pg_inprod_1/ship",
      { token: TOKENS.studioOp, idem: "idem_pg_ship_blocked_1" },
    );
    assert.equal(shipBlocked.status, 409);
    assert.equal(shipBlocked.json.error.code, "CONSENT_WITHDRAWN");
    assert.equal(
      shipBlocked.json.error.details.reasonCode,
      "PRINT_PRODUCTION_INTERCEPTED_SHIPMENT_BLOCKED",
    );

    // -------------------------------------------------------------------------
    // 5. Couple Aging-Together Showcase Consent & B04 Rights Request + Pool Restart Durability
    // -------------------------------------------------------------------------
    const coupleCreate = await callAuth("POST", "/v1/family-scenes/b20/scenes", {
      token: TOKENS.spouseA,
      idem: "idem_pg_couple_scn",
      body: {
        sceneId: "scn_pg_couple_1",
        familyGraphId: "fg_pg_couple",
        channelTemplateId: "tpl_pg_3gen_corridor",
        archetype: "aging_together",
        title: "携手变老艺术纪念",
        participantSlots: [
          {
            slotId: "slot_sa",
            participantId: "p_pg_spouse_a",
            identityAnchorId: "anc_pg_sa",
            identityAnchorDigestSha256: sha256Of("pg:anc:sa"),
            isMinor: false,
            sourceAgeYears: 30,
            targetAges: [30, 75],
            generationalRole: "peer_partner_or_sibling",
            poseTag: "couple_romantic_embrace",
            outputSlotBox: { x: 0.12, y: 0.15, width: 0.32, height: 0.75, depthLayer: 0 },
          },
          {
            slotId: "slot_sb",
            participantId: "p_pg_spouse_b",
            identityAnchorId: "anc_pg_sb",
            identityAnchorDigestSha256: sha256Of("pg:anc:sb"),
            isMinor: false,
            sourceAgeYears: 29,
            targetAges: [29, 74],
            generationalRole: "peer_partner_or_sibling",
            poseTag: "couple_romantic_embrace",
            outputSlotBox: { x: 0.54, y: 0.15, width: 0.32, height: 0.75, depthLayer: 0 },
          },
        ],
        declaredRelationships: [
          { participantAId: "p_pg_spouse_a", participantBId: "p_pg_spouse_b", relationship: "spouse_partner" },
        ],
      },
    });
    assert.equal(coupleCreate.status, 201);

    const coupleQr = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_couple_1/quality-evaluate",
      {
        token: TOKENS.spouseA,
        idem: "idem_pg_couple_qr",
        body: {
          detectedPersonCount: 2,
          slotMeasurements: [
            {
              slotId: "slot_sa",
              detectedParticipantAnchorId: "anc_pg_sa",
              selfAnchorSimilarity: 0.93,
              crossAnchorSimilarities: { p_pg_spouse_b: 0.42 },
              faceBlendRatio: 0.04,
              targetAgeYears: 75,
              estimatedAgeYears: 74,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
            {
              slotId: "slot_sb",
              detectedParticipantAnchorId: "anc_pg_sb",
              selfAnchorSimilarity: 0.94,
              crossAnchorSimilarities: { p_pg_spouse_a: 0.41 },
              faceBlendRatio: 0.04,
              targetAgeYears: 74,
              estimatedAgeYears: 74,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
          ],
          handInteractionScore: 0.92,
          anatomicalHandFusionDetected: false,
          heightProportionScore: 0.9,
          relativeHeightOrderConsistent: true,
          relationshipPoseScore: 0.94,
          poseMatchesDeclaredRelationship: true,
          b15ClarityScore: 0.91,
          b15ArtifactsScore: 0.92,
          b15AestheticScore: 0.91,
        },
      },
    );
    assert.equal(coupleQr.status, 200);

    const mktSa = await runtime.grantConsent(
      {
        actorId: SPOUSE_A_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "marketing",
        requestId: "req-mkt-sa",
      },
      {
        participantId: "p_pg_spouse_a",
        purpose: "marketing",
        scope: { resource: "public-showcase:p_pg_spouse_a", actions: ["publish_showcase"] },
        policyVersion: "2026-12",
        grantorCapacity: "self",
        evidenceHash: sha256Of("pg-mkt-sa"),
        expiresAt: consentExp,
        idempotencyKey: "pg_mkt_sa",
      },
    );
    const shcSa = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_couple_1/showcase-consents",
      {
        token: TOKENS.spouseA,
        purpose: "marketing",
        idem: "idem_pg_shc_sa",
        body: {
          participantId: "p_pg_spouse_a",
          channelId: "ch_pg_flagship",
          upstreamB04ConsentId: mktSa.value.id,
        },
      },
    );
    assert.equal(shcSa.status, 201);

    // Missing spouse B showcase consent -> fails closed (403)
    const pubMissingSb = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_couple_1/showcase-samples",
      {
        token: TOKENS.studioOp,
        purpose: "marketing",
        idem: "idem_pg_pub_missing_sb",
        body: { templateId: "tpl_pg_3gen_corridor" },
      },
    );
    assert.equal(pubMissingSb.status, 403);
    assert.equal(
      pubMissingSb.json.error.details.reasonCode,
      "PUBLIC_SHOWCASE_PER_PERSON_CONSENT_REQUIRED",
    );

    const mktSb = await runtime.grantConsent(
      {
        actorId: SPOUSE_B_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "marketing",
        requestId: "req-mkt-sb",
      },
      {
        participantId: "p_pg_spouse_b",
        purpose: "marketing",
        scope: { resource: "public-showcase:p_pg_spouse_b", actions: ["publish_showcase"] },
        policyVersion: "2026-12",
        grantorCapacity: "self",
        evidenceHash: sha256Of("pg-mkt-sb"),
        expiresAt: consentExp,
        idempotencyKey: "pg_mkt_sb",
      },
    );
    await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_couple_1/showcase-consents",
      {
        token: TOKENS.spouseB,
        purpose: "marketing",
        idem: "idem_pg_shc_sb",
        body: {
          participantId: "p_pg_spouse_b",
          channelId: "ch_pg_flagship",
          upstreamB04ConsentId: mktSb.value.id,
        },
      },
    );

    const pubOk = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_couple_1/showcase-samples",
      {
        token: TOKENS.studioOp,
        purpose: "marketing",
        idem: "idem_pg_pub_ok",
        body: { sampleId: "smp_pg_couple_1", templateId: "tpl_pg_3gen_corridor" },
      },
    );
    assert.equal(pubOk.status, 201);
    assert.equal(pubOk.json.data.status, "published");

    // B04 Rights Request on spouse B (age_transformation -> 422 PROCESSING_RESTRICTED; family_scene -> 409 CONSENT_WITHDRAWN)!
    await runtime.submitRightsRequest(
      {
        actorId: SPOUSE_B_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["rights-request:create", "rights-request:read:self"],
        purpose: "privacy_rights",
        requestId: "req-sb-rr-age",
      },
      {
        requestId: "rr_pg_b20_sb_restrict_age",
        participantId: "p_pg_spouse_b",
        requestType: "restrict_processing",
        requestedProcessingPurpose: "age_transformation",
        idempotencyKey: "pg_rr_b20_sb_age",
      },
    );
    const redoBlockedByAgeRr = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_couple_1/redo-slot",
      {
        token: TOKENS.spouseA,
        idem: "idem_pg_couple_redo_rr_age_block",
        body: { targetSlotId: "slot_sa", updatedTargetAges: [35, 80] },
      },
    );
    assert.equal(redoBlockedByAgeRr.status, 422);
    assert.equal(redoBlockedByAgeRr.json.error.code, "PROCESSING_RESTRICTED");
    // P0-5: rightsRequestId of spouse B MUST NOT leak to spouse A!
    assert.equal(redoBlockedByAgeRr.json.error.details?.rightsRequestId, undefined);

    // P0-5: Unrelated stranger (parentMom) probing couple scene gets 403 AUTH_FORBIDDEN (no DSR/state oracle leak!)
    const strangerProbeCouple = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_couple_1/redo-slot",
      {
        token: TOKENS.parentMom,
        idem: "idem_pg_stranger_probe_couple",
        body: { targetSlotId: "slot_sa", updatedTargetAges: [35, 80] },
      },
    );
    assert.equal(strangerProbeCouple.status, 403);
    assert.equal(strangerProbeCouple.json.error.code, "AUTH_FORBIDDEN");
    assert.equal(strangerProbeCouple.json.error.details?.rightsRequestId, undefined);

    await runtime.submitRightsRequest(
      {
        actorId: SPOUSE_B_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["rights-request:create", "rights-request:read:self"],
        purpose: "privacy_rights",
        requestId: "req-sb-rr",
      },
      {
        requestId: "rr_pg_b20_sb_restrict",
        participantId: "p_pg_spouse_b",
        requestType: "restrict_processing",
        requestedProcessingPurpose: "family_scene",
        idempotencyKey: "pg_rr_b20_sb",
      },
    );
    const redoBlockedByRr = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_couple_1/redo-slot",
      {
        token: TOKENS.spouseA,
        idem: "idem_pg_couple_redo_rr_block",
        body: { targetSlotId: "slot_sa", updatedTargetAges: [35, 80] },
      },
    );
    assert.equal(redoBlockedByRr.status, 409);
    assert.equal(redoBlockedByRr.json.error.code, "CONSENT_WITHDRAWN");

    // -------------------------------------------------------------------------
    // 6. Pass-1 Adversarial Audit Regressions (P0-1, P0-2, P0-3, P0-5, P1-1)
    // -------------------------------------------------------------------------
    // Seed a fresh 2-adult scene (mom + grandma) to test P0-1 B17 open_tripped & lifecycleStatus takedown,
    // P0-2 cross-user workId hijacking protection, P0-5 && showcase scope + non-template private showcase block,
    // and P1-1 durable quarantine on direct B04 consent withdrawal + tamper-evident audit chain!
    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "shr_victim_spouse_a_1",
        processingPurpose: "sharing",
        ownerActorId: SPOUSE_A_ID,
        participantIds: [],
        data: {
          shareId: "shr_victim_spouse_a_1",
          ownerActorId: SPOUSE_A_ID,
          participantIds: ["p_pg_spouse_a"],
          workId: "wrk_victim_protected_01",
          status: "active",
        },
        idempotencyKey: "seed-victim-b10-shr",
      },
    );

    // P0-2: Mom attempting to hijack Spouse A's workId 'wrk_victim_protected_01' is blocked with 403 AUTH_FORBIDDEN!
    const hijackWorkFail = await callAuth("POST", "/v1/family-scenes/b20/scenes", {
      idem: "idem_pg_hijack_work_fail",
      body: {
        familyGraphId: "fg_pg_3gen",
        archetype: "parents_rejuvenated",
        title: "尝试劫持他人作品ID",
        workId: "wrk_victim_protected_01",
        participantSlots: make3GenSlots().slice(0, 2),
        declaredRelationships: [valid3GenRels[0]],
      },
    });
    assert.equal(hijackWorkFail.status, 403);
    assert.equal(hijackWorkFail.json.error.details.reasonCode, "CROSS_USER_WORK_ID_HIJACK_FORBIDDEN");

    // Create private (non-template) adult mother-daughter scene
    const privAdultScn = await callAuth("POST", "/v1/family-scenes/b20/scenes", {
      idem: "idem_pg_priv_adult_scn",
      body: {
        sceneId: "scn_pg_priv_adults",
        familyGraphId: "fg_pg_3gen",
        archetype: "parents_rejuvenated",
        title: "母女青春合影私密作品",
        workId: "wrk_pg_priv_adults_1",
        participantSlots: make3GenSlots().slice(0, 2),
        declaredRelationships: [valid3GenRels[0]],
      },
    });
    assert.equal(privAdultScn.status, 201);

    // P0-3: Omitting required boolean flag on quality-evaluate fails closed (422)
    const omitBoolFail = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_priv_adults/quality-evaluate",
      {
        idem: "idem_pg_qr_omit_bool",
        body: {
          detectedPersonCount: 2,
          slotMeasurements: [
            {
              slotId: "slot_gm",
              selfAnchorSimilarity: 0.93,
              crossAnchorSimilarities: { p_pg_mom: 0.45 },
              faceBlendRatio: 0.04,
              targetAgeYears: 70,
              estimatedAgeYears: 70,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
            {
              slotId: "slot_mom",
              selfAnchorSimilarity: 0.94,
              crossAnchorSimilarities: { p_pg_grandma: 0.44 },
              faceBlendRatio: 0.04,
              targetAgeYears: 60,
              estimatedAgeYears: 60,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
          ],
          handInteractionScore: 0.92,
          anatomicalHandFusionDetected: false,
          heightProportionScore: 0.91,
          // relativeHeightOrderConsistent omitted!
          relationshipPoseScore: 0.93,
          poseMatchesDeclaredRelationship: true,
          b15ClarityScore: 0.91,
          b15ArtifactsScore: 0.92,
          b15AestheticScore: 0.9,
        },
      },
    );
    assert.equal(omitBoolFail.status, 422);

    const privQrPass = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_priv_adults/quality-evaluate",
      {
        idem: "idem_pg_priv_qr_pass",
        body: {
          detectedPersonCount: 2,
          slotMeasurements: [
            {
              slotId: "slot_gm",
              detectedParticipantAnchorId: "anc_pg_gm",
              selfAnchorSimilarity: 0.93,
              crossAnchorSimilarities: { p_pg_mom: 0.45 },
              faceBlendRatio: 0.04,
              targetAgeYears: 70,
              estimatedAgeYears: 70,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
            {
              slotId: "slot_mom",
              detectedParticipantAnchorId: "anc_pg_mom",
              selfAnchorSimilarity: 0.94,
              crossAnchorSimilarities: { p_pg_grandma: 0.44 },
              faceBlendRatio: 0.04,
              targetAgeYears: 60,
              estimatedAgeYears: 60,
              faceOcclusionRatio: 0.03,
              bodyOcclusionRatio: 0.1,
            },
          ],
          handInteractionScore: 0.92,
          anatomicalHandFusionDetected: false,
          heightProportionScore: 0.91,
          relativeHeightOrderConsistent: true,
          relationshipPoseScore: 0.93,
          poseMatchesDeclaredRelationship: true,
          b15ClarityScore: 0.91,
          b15ArtifactsScore: 0.92,
          b15AestheticScore: 0.9,
        },
      },
    );
    assert.equal(privQrPass.status, 200);
    assert.equal(privQrPass.json.data.report.evaluation.passed, true);

    // P0-5.2: Generic newsletter marketing consent (without public-showcase:* scope) MUST fail closed!
    const genericNewsletterConsent = await runtime.grantConsent(
      {
        actorId: MOM_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "marketing",
        requestId: "req-mom-newsletter",
      },
      {
        participantId: "p_pg_mom",
        purpose: "marketing",
        scope: { resource: "newsletter:email", actions: ["process"] },
        policyVersion: "2026-12",
        grantorCapacity: "self",
        evidenceHash: sha256Of("mom-newsletter"),
        expiresAt: consentExp,
        idempotencyKey: "pg_mom_newsletter",
      },
    );
    const genericMktFail = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_priv_adults/showcase-consents",
      {
        purpose: "marketing",
        idem: "idem_pg_generic_mkt_fail",
        body: {
          participantId: "p_pg_mom",
          channelId: "ch_pg_flagship",
          upstreamB04ConsentId: genericNewsletterConsent.value.id,
        },
      },
    );
    assert.equal(genericMktFail.status, 403);

    // P0-5.3: Studio operator attempting to publish private non-template scene as channel showcase fails closed!
    const hijackPrivateShowcase = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_priv_adults/showcase-samples",
      {
        token: TOKENS.studioOp,
        purpose: "marketing",
        idem: "idem_pg_hijack_priv_showcase",
        body: { templateId: "tpl_pg_3gen_corridor" },
      },
    );
    assert.equal(hijackPrivateShowcase.status, 403);
    assert.equal(
      hijackPrivateShowcase.json.error.details.reasonCode,
      "PRIVATE_SCENE_SHOWCASE_FORBIDDEN",
    );

    // P0-1 & P1-1: Submit print order, enter physical production, then trip B17 certificate takedown (lifecycleStatus: temporarily_taken_down)
    // and verify shipPrintProductionOrder durably quarantines the print order in PostgreSQL!
    const privPrt = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_priv_adults/print-orders",
      {
        idem: "idem_pg_priv_prt_1",
        body: { orderId: "prt_pg_b17_quar_1", skuCode: "FRAME_PRIV_ADULT", quantity: 1 },
      },
    );
    assert.equal(privPrt.status, 201);
    const privEnter = await callAuth(
      "POST",
      "/v1/family-scenes/b20/print-orders/prt_pg_b17_quar_1/enter-production",
      { token: TOKENS.studioOp, idem: "idem_pg_priv_enter_1" },
    );
    assert.equal(privEnter.status, 200);

    // P0-1.1: Tripped B17 risk circuit (`status: "open_tripped"`) blocks scene operations with 503
    await runtime.createRecord(
      { ...svcSeeder, purpose: "safety_moderation" },
      {
        collection: B17_RISK_CIRCUITS_COLLECTION,
        id: "model:v1_test_circuit",
        processingPurpose: "safety_moderation",
        ownerActorId: null,
        participantIds: [],
        data: { circuitId: "model:v1_test_circuit", status: "open_tripped" },
        idempotencyKey: "seed-b17-tripped-circuit",
      },
    );
    const circuitBlockedShare = await callAuth(
      "POST",
      "/v1/family-scenes/b20/scenes/scn_pg_priv_adults/shares",
      {
        idem: "idem_pg_circuit_block_shr",
        body: { visibility: "public_link" },
      },
    );
    assert.equal(circuitBlockedShare.status, 503);
    assert.equal(circuitBlockedShare.json.error.details.reasonCode, "B17_RISK_CIRCUIT_OPEN");

    // Close circuit, then mark B17 certificate lifecycleStatus = "temporarily_taken_down" (P0-1.2 + P1-1.1)
    await runtime.updateRecord(
      { ...svcSeeder, purpose: "safety_moderation" },
      {
        collection: B17_RISK_CIRCUITS_COLLECTION,
        id: "model:v1_test_circuit",
        expectedVersion: 1,
        data: { circuitId: "model:v1_test_circuit", status: "closed" },
        idempotencyKey: "close-b17-tripped-circuit",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "safety_moderation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "wrk_pg_priv_adults_1",
        processingPurpose: "safety_moderation",
        ownerActorId: MOM_ID,
        participantIds: [],
        data: {
          workId: "wrk_pg_priv_adults_1",
          ownerActorId: MOM_ID,
          lifecycleStatus: "temporarily_taken_down",
        },
        idempotencyKey: "seed-b17-takedown-cert",
      },
    );

    const shipQuarantinedOnTakedown = await callAuth(
      "POST",
      "/v1/family-scenes/b20/print-orders/prt_pg_b17_quar_1/ship",
      { token: TOKENS.studioOp, idem: "idem_pg_priv_ship_b17_takedown" },
    );
    assert.equal(shipQuarantinedOnTakedown.status, 409);
    assert.equal(
      shipQuarantinedOnTakedown.json.error.details.reasonCode,
      "PRINT_PRODUCTION_INTERCEPTED_SHIPMENT_BLOCKED",
    );

    // Confirm order is durably persisted as production_intercept_quarantined in PostgreSQL!
    const storedQuarOrder = await runtime.getRecord(
      svcSeeder,
      B20_PRODUCTION_ORDERS_COLLECTION,
      "prt_pg_b17_quar_1",
    );
    assert.equal(storedQuarOrder.data.status, "production_intercept_quarantined");
    assert.equal(storedQuarOrder.data.shipmentBlocked, true);
    assert.equal(storedQuarOrder.data.destructionRequired, true);

    // P1-1.2: Verify tamper-evident audit chain contains B20 write events and passes hash-chain verification!
    const auditChain = await runtime.verifyAuditChain(svcSeeder);
    assert.equal(auditChain.valid, true);
    const auditEntries = await runtime.listAudit(svcSeeder, 200);
    assert.equal(
      auditEntries.some((a) => String(a.action).startsWith("family-scenes.b20.")),
      true,
    );

    // -------------------------------------------------------------------------
    // 7. Legacy POST /v1/capabilities/B20 Compatibility + Pool Restart Durability
    // -------------------------------------------------------------------------
    for (const [aid, pid] of [
      [MOM_ID, "p_pg_mom"],
      [GRANDMA_ID, "p_pg_grandma"],
    ]) {
      await runtime.grantConsent(
        {
          actorId: aid,
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["consent:grant", "consent:grant:self"],
          purpose: "family_scene",
          requestId: `req-leg-b20-${pid}`,
        },
        {
          participantId: pid,
          grantorCapacity: "self",
          purpose: "family_scene",
          scope: { resource: "family.scenes:scn_legacy_b20_01", actions: ["process"] },
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`leg-b20-${pid}`),
          expiresAt: consentExp,
          idempotencyKey: `leg_b20_${pid}`,
        },
      );
    }

    const legacyB20 = await callAuth("POST", "/v1/capabilities/B20", {
      idem: "idem_pg_legacy_b20",
      body: {
        sceneId: "scn_legacy_b20_01",
        participantIds: ["p_pg_mom", "p_pg_grandma"],
        templateId: "tpl_legacy_01",
        qualityDecision: "passed",
        illustrativeLabel: true,
      },
    });
    assert.equal(legacyB20.status, 200);
    assert.equal(legacyB20.json.data.batchId, "B20");
    assert.equal(legacyB20.json.data.recordId, "scn_legacy_b20_01");

    // Restart HTTP server and reconnect fresh PG17 pool -> verify durable state survives!
    await closeServer(server);
    await runtime.close();
    runtime = await connectRuntime("ltm-b20-pg17-restarted");
    ({ server, baseUrl } = await startHttpServer(runtime));

    const getAfterRestart = await callAuth(
      "GET",
      "/v1/family-scenes/b20/scenes/scn_pg_3gen_main",
    );
    assert.equal(getAfterRestart.status, 200);
    assert.equal(getAfterRestart.json.data.status, "member_withdrawn_halted");
    assert.deepEqual(getAfterRestart.json.data.withdrawnParticipantIds, ["p_pg_grandma"]);
  },
);
