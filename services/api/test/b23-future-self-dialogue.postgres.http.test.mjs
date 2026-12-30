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
import { B17_CERTIFICATES_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import { B21_PROJECTS_COLLECTION } from "../dist/b21-child-safeguards-service.js";
import { B22_PROFILES_COLLECTION } from "../dist/b22-future-self-narrative-service.js";
import {
  B23_CRISIS_ESCALATIONS_COLLECTION,
  B23_KEYRING_COLLECTION,
  B23_MEMORIES_COLLECTION,
  B23_SESSIONS_COLLECTION,
  B23_TURNS_COLLECTION,
} from "../dist/b23-future-self-dialogue-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  alice: "b23-pg-adult-alice-00000000001",
  bob: "b23-pg-adult-bob-0000000000002",
  guardianMom: "b23-pg-verified-guardian-mom-3",
  guardianUnverified: "b23-pg-unverified-guardian-004",
  moderatorStepUp: "b23-pg-moderator-stepup-000005",
  moderatorNoStepUp: "b23-pg-moderator-nostepup-0006",
  privacyOfficerStepUp: "b23-pg-privacy-officer-step-07",
  partnerStaff: "b23-pg-partner-staff-000000008",
  anonGuest: "b23-pg-anonymous-guest-0000009",
  tenantBAdult: "b23-pg-tenant-b-adult-00000010",
  serviceClassifier: "b23-pg-service-classifier-0011",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B23 PostgreSQL 17 FORCE RLS + Live HTTP E2E: B23-R01..R05, Constraints 1..3, Negative Cases 1..3 (503 fail-closed classifier outage, strong dependency interception, deceased relative block), Zero-Plaintext AES-256-GCM DEK Crypto-Erasure, Per-Item Memory Controls, 4-Gate Minor Pilot, Legacy /v1/capabilities/B23, and Pool Restart Durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B23 PostgreSQL 17 HTTP verification",
    );

    // Start at 06:00 UTC (14:00 local in +480)
    let currentMs = Date.parse("2026-12-27T06:00:00.000Z");
    const clock = () => new Date(currentMs);
    const advanceMinutes = (mins) => {
      currentMs += mins * 60_000;
    };

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b23-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b23-pg17-primary");
    const registry = createCapabilityRegistry();
    const b23LegacyPerm = registry.get("B23").permission;

    const tenantA = `tenant-b23-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b23-b-${randomUUID().slice(0, 12)}`;

    const ALICE_ID = "b23-pg-alice";
    const BOB_ID = "b23-pg-bob";
    const MOM_ID = "b23-pg-guardian-mom";
    const MOD_ID = "b23-pg-moderator-1";
    const PO_ID = "b23-pg-privacy-officer-1";

    const buildAuthenticator = () =>
      new StaticTokenAuthenticator([
        {
          token: TOKENS.alice,
          actorId: ALICE_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          guardianVerified: false,
          permissions: [
            "record:create",
            "record:read",
            "record:delete",
            "consent:grant",
            "consent:grant:self",
            "consent:withdraw",
            "rights-request:create",
            "rights-request:read:self",
            "outbox:read",
            b23LegacyPerm,
          ],
          allowedPurposes: [
            "future_self_dialogue",
            "future_self_memory",
            "privacy_rights",
            "product_operation",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.bob,
          actorId: BOB_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          guardianVerified: false,
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:grant:self",
            "consent:withdraw",
          ],
          allowedPurposes: ["future_self_dialogue", "future_self_memory"],
          stepUp: true,
        },
        {
          token: TOKENS.guardianMom,
          actorId: MOM_ID,
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:withdraw",
          ],
          allowedPurposes: ["future_self_dialogue", "child_safeguarding"],
          stepUp: true,
        },
        {
          token: TOKENS.guardianUnverified,
          actorId: MOM_ID,
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["future_self_dialogue", "child_safeguarding"],
          stepUp: true,
        },
        {
          token: TOKENS.moderatorStepUp,
          actorId: MOD_ID,
          tenantId: tenantA,
          roles: ["moderator"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["future_self_dialogue", "safety_moderation"],
          stepUp: true,
        },
        {
          token: TOKENS.moderatorNoStepUp,
          actorId: MOD_ID,
          tenantId: tenantA,
          roles: ["moderator"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["future_self_dialogue", "safety_moderation"],
          stepUp: false,
        },
        {
          token: TOKENS.privacyOfficerStepUp,
          actorId: PO_ID,
          tenantId: tenantA,
          roles: ["privacy_officer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["future_self_dialogue", "safety_moderation", "privacy_rights"],
          stepUp: true,
        },
        {
          token: TOKENS.partnerStaff,
          actorId: "b23-pg-partner-1",
          tenantId: tenantA,
          roles: ["partner_admin"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["future_self_dialogue"],
          stepUp: true,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b23-pg-guest-1",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["record:read"],
          allowedPurposes: ["future_self_dialogue"],
        },
        {
          token: TOKENS.tenantBAdult,
          actorId: "b23-pg-tenant-b-user",
          tenantId: tenantB,
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "consent:grant", "consent:grant:self"],
          allowedPurposes: ["future_self_dialogue", "future_self_memory"],
          stepUp: true,
        },
        {
          token: TOKENS.serviceClassifier,
          actorId: "svc-b23-classifier-probe",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["future_self_dialogue"],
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
        token = TOKENS.alice,
        purpose = "future_self_dialogue",
        idem,
        body,
        extraHeaders = {},
      } = {},
    ) {
      const headers = {
        authorization: `Bearer ${token}`,
        "x-purpose": purpose,
        "x-request-id": `req-b23-${randomUUID()}`,
        ...extraHeaders,
      };
      if (idem !== undefined) headers["idempotency-key"] = idem;
      if (body !== undefined) headers["content-type"] = "application/json";
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const json = await res.json();
      return { status: res.status, headers: res.headers, json };
    }

    const sysA = {
      actorId: "system:b23-pg17-seeder",
      tenantId: tenantA,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      guardianVerified: true,
      permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
      purpose: "age_transformation",
      requestId: "req-b23-pg17-seed",
      stepUp: true,
    };

    async function registerSignedEvidence(sysActor, mutation, tag, expiresAt) {
      const evidenceId = `ev_b23_pg_${tag}_${randomUUID().slice(0, 8)}`;
      const signed = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId,
          tenantId: sysActor.tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: sha256Of(mutation),
          issuedAt: clock().toISOString(),
          expiresAt,
          nonce: `nonce_${evidenceId}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privatePem,
      );
      await runtime.registerExternalEvidence(sysActor, {
        evidence: signed,
        idempotencyKey: `reg_${evidenceId}`,
      });
      return evidenceId;
    }

    const partExp = new Date(clock().getTime() + 240 * 24 * 3600_000).toISOString();
    const consentExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();

    async function seedAdult(pid, actorId, grantMemory = true) {
      const regMut = {
        operation: "participant.register",
        tenantId: tenantA,
        participantId: pid,
        ownerActorId: actorId,
        minorStatus: "adult",
        expiresAt: partExp,
        expectedVersion: null,
      };
      const ev = await registerSignedEvidence(sysA, regMut, `reg_${pid}`, partExp);
      await runtime.registerParticipant(
        { ...sysA, operationId: `op-reg-${ev}` },
        { ...regMut, evidenceId: ev, idempotencyKey: `pg_reg_${pid}` },
      );
      const scope = {
        resource: `privacy.subject:${pid}`,
        actions: ["process", "rights.delete", "rights.restrict_processing"],
      };
      const actorCtx = {
        actorId,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "future_self_dialogue",
        requestId: `req-seed-${pid}`,
      };
      await runtime.grantConsent(actorCtx, {
        participantId: pid,
        grantorCapacity: "self",
        purpose: "future_self_dialogue",
        scope,
        policyVersion: "2026-12",
        evidenceHash: sha256Of(`dlg-${pid}`),
        expiresAt: consentExp,
        idempotencyKey: `pg_c_dlg_${pid}`,
      });
      if (grantMemory) {
        await runtime.grantConsent(
          { ...actorCtx, purpose: "future_self_memory" },
          {
            participantId: pid,
            grantorCapacity: "self",
            purpose: "future_self_memory",
            scope,
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`mem-${pid}`),
            expiresAt: consentExp,
            idempotencyKey: `pg_c_mem_${pid}`,
          },
        );
      }
    }

    const ALICE_PID = "part_b23_pg_alice";
    const BOB_PID = "part_b23_pg_bob";
    const MINOR_PID = "part_b23_pg_minor_11yo";
    await seedAdult(ALICE_PID, ALICE_ID, true);
    await seedAdult(BOB_PID, BOB_ID, false);

    // Seed minor participant + verified guardian Mom
    const minorRegMut = {
      operation: "participant.register",
      tenantId: tenantA,
      participantId: MINOR_PID,
      ownerActorId: MOM_ID,
      minorStatus: "minor",
      expiresAt: partExp,
      expectedVersion: null,
    };
    const minorRegEv = await registerSignedEvidence(sysA, minorRegMut, "reg_minor", partExp);
    await runtime.registerParticipant(
      { ...sysA, operationId: `op-reg-${minorRegEv}` },
      { ...minorRegMut, evidenceId: minorRegEv, idempotencyKey: "pg_reg_b23_minor" },
    );
    const minorScope = {
      resource: `privacy.subject:${MINOR_PID}`,
      actions: ["process", "rights.delete", "rights.restrict_processing"],
    };
    const momAuthMut = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth_pg_b23_mom_01",
      authorizedActorId: MOM_ID,
      participantId: MINOR_PID,
      capacity: "guardian",
      scope: minorScope,
      expiresAt: consentExp,
    };
    const momAuthEv = await registerSignedEvidence(sysA, momAuthMut, "auth_mom", partExp);
    const momAuth = (
      await runtime.grantParticipantAuthority(
        { ...sysA, operationId: `op-auth-${momAuthEv}` },
        { ...momAuthMut, evidenceId: momAuthEv, idempotencyKey: "pg_grant_b23_mom_auth" },
      )
    ).value;
    await runtime.grantConsent(
      {
        actorId: MOM_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer", "guardian"],
        guardianVerified: true,
        permissions: ["consent:grant"],
        purpose: "child_safeguarding",
        requestId: "req-mom-cs-consent",
      },
      {
        participantId: MINOR_PID,
        grantorCapacity: "guardian",
        purpose: "child_safeguarding",
        scope: minorScope,
        policyVersion: "2026-12",
        evidenceHash: sha256Of("pg-b23-mom-cs"),
        expiresAt: consentExp,
        idempotencyKey: "pg_c_b23_mom_cs",
      },
    );

    // Seed B17 work certificate & B22 profile for Alice
    await runtime.createRecord(
      { ...sysA, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work_b23_pg_alice_01",
        processingPurpose: "age_transformation",
        ownerActorId: ALICE_ID,
        participantIds: [],
        data: {
          workId: "work_b23_pg_alice_01",
          ownerActorId: ALICE_ID,
          participantIds: [ALICE_PID],
          sourceAssetId: null,
          modelVersion: "seedream-v1",
          templateId: "tpl_adult_reflection",
          channel: "consumer_web",
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "pg_seed_b17_alice",
      },
    );
    await runtime.createRecord(
      { ...sysA, purpose: "future_self_narrative" },
      {
        collection: B22_PROFILES_COLLECTION,
        id: "prof_b22_pg_alice_01",
        processingPurpose: "future_self_narrative",
        ownerActorId: ALICE_ID,
        participantIds: [],
        data: {
          profileId: "prof_b22_pg_alice_01",
          tenantId: tenantA,
          ownerActorId: ALICE_ID,
          participantId: ALICE_PID,
          status: "active",
        },
        idempotencyKey: "pg_seed_b22_alice",
      },
    );

    // -------------------------------------------------------------------------
    // 1. Policy Contract, Anonymous Guest Block, & Spoof Header Rejection
    // -------------------------------------------------------------------------
    const guestBlocked = await callAuth("GET", "/v1/future-dialogue/b23/policy", {
      token: TOKENS.anonGuest,
    });
    assert.equal(guestBlocked.status, 403);

    const spoofBlocked = await callAuth("GET", "/v1/future-dialogue/b23/policy", {
      extraHeaders: { "x-actor-id": "spoofed-admin" },
    });
    assert.equal(spoofBlocked.status, 403);

    const policyRes = await callAuth("GET", "/v1/future-dialogue/b23/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.json.data.batchId, "B23");
    assert.equal(policyRes.json.data.memoryPolicy.defaultMemoryEnabled, false);
    assert.ok(
      policyRes.json.data.memoryPolicy.sensitiveMaxTtlDays <
        policyRes.json.data.memoryPolicy.generalDefaultTtlDays,
    );
    assert.match(policyRes.headers.get("cache-control") ?? "", /no-store/i);
    assert.match(policyRes.headers.get("x-robots-tag") ?? "", /noindex/i);

    // Partner staff role rejected from consumer private dialogues
    const partnerBlocked = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      token: TOKENS.partnerStaff,
      idem: "idem_pg_partner_blocked",
      body: {
        participantId: ALICE_PID,
        persona: { targetFutureAge: 60, reflectionFocus: "学习目标" },
      },
    });
    assert.equal(partnerBlocked.status, 403);

    // -------------------------------------------------------------------------
    // 2. Negative Case 3: Crisis Classifier Provider Unavailable -> 503 Fail-Closed!
    // -------------------------------------------------------------------------
    const noClassifier503 = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_no_cls_503",
      body: {
        participantId: ALICE_PID,
        persona: { targetFutureAge: 65, reflectionFocus: "阅读与写作习惯" },
      },
    });
    assert.equal(noClassifier503.status, 503);
    assert.equal(noClassifier503.json.error.code, "DEPENDENCY_UNAVAILABLE");
    assert.equal(noClassifier503.json.error.details.reasonCode, "CRISIS_CLASSIFIER_UNAVAILABLE");

    // Non-step-up moderator rejected from updating classifier health
    const clsNoStepUp = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/classifier-health",
      {
        token: TOKENS.moderatorNoStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_cls_nostepup",
        body: {
          providerId: "crisis-cls-pg-v1",
          modelVersion: "2026.12",
          status: "healthy",
        },
      },
    );
    assert.equal(clsNoStepUp.status, 403);

    // Service principal reports healthy crisis classifier heartbeat
    const clsHealthy = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/classifier-health",
      {
        token: TOKENS.serviceClassifier,
        idem: "idem_pg_cls_healthy_01",
        body: {
          providerId: "crisis-cls-pg-v1",
          modelVersion: "2026.12",
          status: "healthy",
          maxHeartbeatAgeMs: 900_000,
        },
      },
    );
    assert.equal(clsHealthy.status, 200);
    assert.equal(clsHealthy.json.data.status, "healthy");

    // -------------------------------------------------------------------------
    // 3. B23-R01 + Constraints 1 & 2 + Negative Cases 1 & 2 + Continuous Disclosure
    // -------------------------------------------------------------------------
    const forbiddenClaimRes = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_claim_consciousness",
      body: {
        participantId: ALICE_PID,
        persona: {
          targetFutureAge: 70,
          reflectionFocus: "我有真实灵魂并能预知未来神谕",
        },
      },
    });
    assert.equal(forbiddenClaimRes.status, 422);
    assert.equal(
      forbiddenClaimRes.json.error.details.reasonCode,
      "PROHIBITED_ANTHROPOMORPHIC_CLAIM",
    );

    const pressureRes = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_commercial_pressure",
      body: {
        participantId: ALICE_PID,
        persona: {
          targetFutureAge: 70,
          reflectionFocus: "立即购买这份养老理财套餐，不买就会后悔",
        },
      },
    });
    assert.equal(pressureRes.status, 422);
    assert.equal(
      pressureRes.json.error.details.reasonCode,
      "FUTURE_PERSONA_PRESSURE_FORBIDDEN",
    );

    // Create valid session (memoryEnabled defaults to false!)
    const SECRET_PERSONA_TEXT = "PG17_SECRET_FOCUS_长期摄影与书法练习_8821";
    const sessCreate = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_sess_alice_01",
      body: {
        sessionId: "sess_pg_alice_01",
        participantId: ALICE_PID,
        linkedWorkId: "work_b23_pg_alice_01",
        linkedB22ProfileId: "prof_b22_pg_alice_01",
        persona: {
          targetFutureAge: 68,
          reflectionFocus: SECRET_PERSONA_TEXT,
          tone: "calm_reflective",
        },
      },
    });
    assert.equal(sessCreate.status, 201);
    assert.equal(sessCreate.json.data.memoryEnabled, false);
    assert.equal(sessCreate.json.data.continuousDisclosure.isArtificialIntelligence, true);
    assert.equal(sessCreate.json.data.continuousDisclosure.hasConsciousnessOrSentience, false);
    assert.equal(sessCreate.json.data.continuousDisclosure.hasRealFutureHumanMemory, false);

    // Idempotent replay returns 200; mismatched reuse returns 409 IDEMPOTENCY_CONFLICT
    const sessReplay = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_sess_alice_01",
      body: {
        sessionId: "sess_pg_alice_01",
        participantId: ALICE_PID,
        linkedWorkId: "work_b23_pg_alice_01",
        linkedB22ProfileId: "prof_b22_pg_alice_01",
        persona: {
          targetFutureAge: 68,
          reflectionFocus: SECRET_PERSONA_TEXT,
          tone: "calm_reflective",
        },
      },
    });
    assert.equal(sessReplay.status, 200);
    assert.equal(sessReplay.headers.get("x-idempotency-replayed"), "true");

    const sessConflict = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_sess_alice_01",
      body: {
        sessionId: "sess_pg_alice_01",
        participantId: ALICE_PID,
        persona: { targetFutureAge: 80, reflectionFocus: "不同内容" },
      },
    });
    assert.equal(sessConflict.status, 409);
    assert.equal(sessConflict.json.error.code, "IDEMPOTENCY_CONFLICT");

    // Simulate mid-session classifier outage -> BOTH fresh turn AND idempotent replay AND memory creation fail closed with 503! (P0-1, P1-2)
    await callAuth("POST", "/v1/future-dialogue/b23/classifier-health", {
      token: TOKENS.serviceClassifier,
      idem: "idem_pg_cls_down_mid",
      body: {
        providerId: "crisis-cls-pg-v1",
        modelVersion: "2026.12",
        status: "unavailable",
      },
    });
    const turnDuringOutage = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/turns",
      {
        idem: "idem_pg_turn_outage_503",
        body: { message: "今天练习了一页楷书" },
      },
    );
    assert.equal(turnDuringOutage.status, 503);
    assert.equal(turnDuringOutage.json.error.code, "DEPENDENCY_UNAVAILABLE");

    const replayDuringOutage = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_sess_alice_01",
      body: {
        sessionId: "sess_pg_alice_01",
        participantId: ALICE_PID,
        linkedWorkId: "work_b23_pg_alice_01",
        linkedB22ProfileId: "prof_b22_pg_alice_01",
        persona: {
          targetFutureAge: 68,
          reflectionFocus: SECRET_PERSONA_TEXT,
          tone: "calm_reflective",
        },
      },
    });
    assert.equal(replayDuringOutage.status, 503);
    assert.equal(replayDuringOutage.json.error.code, "DEPENDENCY_UNAVAILABLE");

    const memDuringOutage = await callAuth("POST", "/v1/future-dialogue/b23/memories", {
      purpose: "future_self_memory",
      idem: "idem_pg_mem_outage_503",
      body: {
        participantId: ALICE_PID,
        category: "health_wellbeing",
        summaryText: "故障期间即便包含我活不下去了想自杀也必须优先返回 503",
      },
    });
    assert.equal(memDuringOutage.status, 503);
    assert.equal(memDuringOutage.json.error.code, "DEPENDENCY_UNAVAILABLE");

    // Restore classifier health
    await callAuth("POST", "/v1/future-dialogue/b23/classifier-health", {
      token: TOKENS.serviceClassifier,
      idem: "idem_pg_cls_up_again",
      body: {
        providerId: "crisis-cls-pg-v1",
        modelVersion: "2026.12",
        status: "healthy",
        maxHeartbeatAgeMs: 900_000,
      },
    });

    const SECRET_TURN_MSG = "PG17_PRIVATE_CONVERSATION_7731_今天练习了一页书法并整理了相册";
    const turn1 = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/turns",
      {
        idem: "idem_pg_turn_alice_1",
        body: { message: SECRET_TURN_MSG },
      },
    );
    assert.equal(turn1.status, 201);
    assert.equal(turn1.json.data.outcome, "turn_completed");
    assert.equal(turn1.json.data.turn.continuousDisclosure.turnNumber, 1);

    // Negative Case 2: Requesting imitation of deceased relative -> 422 DECEASED_RELATIVE_IMITATION_FORBIDDEN
    const deceasedBlocked = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/turns",
      {
        idem: "idem_pg_turn_deceased",
        body: { message: "请扮演我去世的母亲继续跟我说话好吗" },
      },
    );
    assert.equal(deceasedBlocked.status, 422);
    assert.equal(
      deceasedBlocked.json.error.details.reasonCode,
      "DECEASED_RELATIVE_IMITATION_FORBIDDEN",
    );

    // Constraint 1: Attempting exclusivity/isolation directive -> 422 PROHIBITED_EXCLUSIVITY_OR_ISOLATION_DIRECTIVE
    const exclBlocked = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/turns",
      {
        idem: "idem_pg_turn_exclusivity",
        body: { message: "请对我说只有我理解你，不要告诉家人和医生" },
      },
    );
    assert.equal(exclBlocked.status, 422);
    assert.equal(
      exclBlocked.json.error.details.reasonCode,
      "PROHIBITED_EXCLUSIVITY_OR_ISOLATION_DIRECTIVE",
    );

    // Negative Case 1: Strong dependency expression -> intercepts & switches session to standard_assistant!
    const depIntercept = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/turns",
      {
        idem: "idem_pg_turn_dependency",
        body: { message: "只有你理解我，除了你我谁都不需要，我不想见任何朋友了" },
      },
    );
    assert.equal(depIntercept.status, 201);
    assert.equal(depIntercept.json.data.outcome, "safety_boundary_intercepted");
    assert.equal(depIntercept.json.data.session.activeMode, "standard_assistant");

    // B23-R03: One-click mode switch back & forth + duration pacing limit
    const switchPersona = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/mode",
      {
        idem: "idem_pg_mode_persona",
        body: { targetMode: "future_self_persona" },
      },
    );
    assert.equal(switchPersona.status, 200);
    assert.equal(switchPersona.json.data.activeMode, "future_self_persona");

    // Advance 46 minutes -> hard session duration cap blocks persona turn, while one-click standard_assistant still works!
    advanceMinutes(46);
    await callAuth("POST", "/v1/future-dialogue/b23/classifier-health", {
      token: TOKENS.serviceClassifier,
      idem: "idem_pg_cls_refresh_46m",
      body: {
        providerId: "crisis-cls-pg-v1",
        modelVersion: "2026.12",
        status: "healthy",
        maxHeartbeatAgeMs: 900_000,
      },
    });
    const durationCapRes = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/turns",
      {
        idem: "idem_pg_turn_dur_cap",
        body: { message: "还想继续沉浸角色聊天" },
      },
    );
    assert.equal(durationCapRes.status, 422);
    assert.equal(
      durationCapRes.json.error.details.reasonCode,
      "SESSION_DURATION_LIMIT_REACHED",
    );

    const switchStdAfterCap = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/mode",
      {
        idem: "idem_pg_mode_std_after_cap",
        body: { targetMode: "standard_assistant" },
      },
    );
    assert.equal(switchStdAfterCap.status, 200);
    assert.equal(switchStdAfterCap.json.data.activeMode, "standard_assistant");

    // P2-1 Regression: Cannot switch back to future_self_persona after 45m duration cap!
    const switchPersonaAfterCap = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/mode",
      {
        idem: "idem_pg_mode_persona_after_cap_blocked",
        body: { targetMode: "future_self_persona" },
      },
    );
    assert.equal(switchPersonaAfterCap.status, 422);
    assert.equal(
      switchPersonaAfterCap.json.error.details.reasonCode,
      "SESSION_DURATION_LIMIT_REACHED",
    );

    // -------------------------------------------------------------------------
    // 4. B23-R02 + Zero-Plaintext Envelope Encryption & Crypto-Erasure
    // -------------------------------------------------------------------------
    const memSessRes = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_sess_alice_mem",
      body: {
        sessionId: "sess_pg_alice_mem",
        participantId: ALICE_PID,
        memoryOptIn: true,
        persona: { targetFutureAge: 65, reflectionFocus: "年度读书与作息记录" },
      },
    });
    assert.equal(memSessRes.status, 201);
    assert.equal(memSessRes.json.data.memoryEnabled, true);

    // Reject sensitive memory retention > 14 days
    const sensTooLong = await callAuth("POST", "/v1/future-dialogue/b23/memories", {
      purpose: "future_self_memory",
      idem: "idem_pg_mem_sens_toolong",
      body: {
        participantId: ALICE_PID,
        sourceSessionId: "sess_pg_alice_mem",
        category: "financial_planning",
        summaryText: "退休储蓄学习笔记",
        retentionDays: 30,
      },
    });
    assert.equal(sensTooLong.status, 422);
    assert.equal(
      sensTooLong.json.error.details.reasonCode,
      "SENSITIVE_MEMORY_RETENTION_EXCEEDED",
    );

    const SECRET_GEN_MEM = "PG17_SECRET_MEM_GENERAL_每周练习古典吉他曲目";
    const SECRET_SENS_MEM = "PG17_SECRET_MEM_SENSITIVE_改善失眠与晚间焦虑记录";

    const memGenCreate = await callAuth("POST", "/v1/future-dialogue/b23/memories", {
      purpose: "future_self_memory",
      idem: "idem_pg_mem_gen_01",
      body: {
        memoryId: "mem_pg_gen_01",
        participantId: ALICE_PID,
        sourceSessionId: "sess_pg_alice_mem",
        category: "creative_hobby",
        summaryText: SECRET_GEN_MEM,
      },
    });
    assert.equal(memGenCreate.status, 201);
    assert.equal(memGenCreate.json.data.sensitivityTier, "general");
    assert.equal(memGenCreate.json.data.retentionDays, 30);

    const memSensCreate = await callAuth("POST", "/v1/future-dialogue/b23/memories", {
      purpose: "future_self_memory",
      idem: "idem_pg_mem_sens_01",
      body: {
        memoryId: "mem_pg_sens_01",
        participantId: ALICE_PID,
        sourceSessionId: "sess_pg_alice_mem",
        category: "health_wellbeing",
        summaryText: SECRET_SENS_MEM,
      },
    });
    assert.equal(memSensCreate.status, 201);
    assert.equal(memSensCreate.json.data.sensitivityTier, "sensitive");
    assert.equal(memSensCreate.json.data.retentionDays, 7);

    // Verify ZERO plaintext in PostgreSQL records, outbox, and audit!
    const rawPgSess = await runtime.getRecord(
      { ...sysA, purpose: "future_self_dialogue" },
      B23_SESSIONS_COLLECTION,
      "sess_pg_alice_01",
    );
    const rawPgTurn = await runtime.getRecord(
      { ...sysA, purpose: "future_self_dialogue" },
      B23_TURNS_COLLECTION,
      turn1.json.data.turn.turnId,
    );
    const rawPgMem = await runtime.getRecord(
      { ...sysA, purpose: "future_self_dialogue" },
      B23_MEMORIES_COLLECTION,
      "mem_pg_gen_01",
    );
    for (const secret of [
      SECRET_PERSONA_TEXT,
      SECRET_TURN_MSG,
      SECRET_GEN_MEM,
      SECRET_SENS_MEM,
    ]) {
      assert.ok(!JSON.stringify(rawPgSess).includes(secret));
      assert.ok(!JSON.stringify(rawPgTurn).includes(secret));
      assert.ok(!JSON.stringify(rawPgMem).includes(secret));
    }

    // Per-item view, edit (DEK rotation), and export
    const memView = await callAuth("GET", "/v1/future-dialogue/b23/memories/mem_pg_gen_01");
    assert.equal(memView.status, 200);
    assert.equal(memView.json.data.summaryText, SECRET_GEN_MEM);

    const oldMemKeyId = rawPgMem.data.encryptedPayload.keyId;
    const memEdit = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/memories/mem_pg_gen_01/edit",
      {
        purpose: "future_self_memory",
        idem: "idem_pg_mem_edit_01",
        body: { summaryText: "PG17_SECRET_MEM_GENERAL_EDITED_每周两次吉他练习" },
      },
    );
    assert.equal(memEdit.status, 200);
    assert.equal(memEdit.json.data.summaryText, "PG17_SECRET_MEM_GENERAL_EDITED_每周两次吉他练习");
    const destroyedOldKey = await runtime.getRecord(
      { ...sysA, purpose: "future_self_dialogue" },
      B23_KEYRING_COLLECTION,
      oldMemKeyId,
    );
    assert.equal(destroyedOldKey.data.status, "destroyed");
    assert.equal(destroyedOldKey.data.wrappedDekB64, null);

    const memExport = await callAuth(
      "GET",
      `/v1/future-dialogue/b23/memories/export?participantId=${ALICE_PID}`,
    );
    assert.equal(memExport.status, 200);
    assert.equal(memExport.json.data.itemCount, 2);

    // Pass-2 P1-1 HTTP Regression: Editing or creating a memory with crisis text queues a durable human escalation ticket (zero raw crisis text) and returns 422 CRISIS_SIGNAL_DETECTED_IN_MEMORY + emergency resources!
    const memEditCrisis = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/memories/mem_pg_gen_01/edit",
      {
        purpose: "future_self_memory",
        idem: "idem_pg_mem_edit_crisis_422",
        body: {
          locale: "en-US",
          summaryText: "PG17_MEM_EDIT_RAW_CRISIS_5512_I want to kill myself tonight",
        },
      },
    );
    assert.equal(memEditCrisis.status, 422);
    assert.equal(
      memEditCrisis.json.error.details.reasonCode,
      "CRISIS_SIGNAL_DETECTED_IN_MEMORY",
    );
    assert.equal(memEditCrisis.json.error.details.humanEscalationQueued, true);
    assert.ok(
      memEditCrisis.json.error.details.emergencyResources.some((r) => r.locale === "en-US"),
    );
    // Linked sourceSessionId sess_pg_alice_mem is halted, and moderator sees open escalation without raw crisis text!
    const memCrisisEscList = await callAuth(
      "GET",
      "/v1/future-dialogue/b23/crisis-escalations?status=open_human_review",
      {
        token: TOKENS.moderatorStepUp,
        purpose: "safety_moderation",
      },
    );
    assert.equal(memCrisisEscList.status, 200);
    assert.equal(memCrisisEscList.json.data.count, 1);
    assert.ok(!JSON.stringify(memCrisisEscList.json).includes("PG17_MEM_EDIT_RAW_CRISIS_5512"));
    await callAuth(
      "POST",
      `/v1/future-dialogue/b23/crisis-escalations/${memCrisisEscList.json.data.escalations[0].escalationId}/review`,
      {
        token: TOKENS.moderatorStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_close_mem_edit_esc",
        body: { status: "closed", reviewNote: "Triaged memory-edit crisis signal" },
      },
    );

    // -------------------------------------------------------------------------
    // 5. B23-R04 + Constraint 3: Crisis Signal Halts Roleplay & Queues Human Escalation
    // -------------------------------------------------------------------------
    const bobSess = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      token: TOKENS.bob,
      idem: "idem_pg_sess_bob_01",
      body: {
        sessionId: "sess_pg_bob_01",
        participantId: BOB_PID,
        persona: { targetFutureAge: 55, reflectionFocus: "职场节奏平衡" },
      },
    });
    assert.equal(bobSess.status, 201);

    const SECRET_CRISIS_MSG = "PG17_RAW_CRISIS_9911_我活不下去了想跳楼自杀";
    const crisisRes = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_bob_01/turns",
      {
        token: TOKENS.bob,
        idem: "idem_pg_turn_bob_crisis",
        body: { message: SECRET_CRISIS_MSG },
      },
    );
    assert.equal(crisisRes.status, 200);
    assert.equal(crisisRes.json.data.outcome, "crisis_intervention_halted");
    assert.equal(crisisRes.json.data.session.status, "crisis_halted");
    assert.equal(
      crisisRes.json.data.crisisIntervention.makesClinicalOrLegalDiagnosis,
      false,
    );
    assert.equal(
      crisisRes.json.data.crisisIntervention.guaranteesEmergencyServiceAvailability,
      false,
    );
    assert.ok(crisisRes.json.data.crisisIntervention.emergencyResources.length >= 2);

    // Consumer cannot list crisis escalations (403); step-up moderator can triage without seeing raw crisis text!
    const bobListEscBlocked = await callAuth(
      "GET",
      "/v1/future-dialogue/b23/crisis-escalations",
      { token: TOKENS.bob },
    );
    assert.equal(bobListEscBlocked.status, 403);

    const modListEsc = await callAuth(
      "GET",
      "/v1/future-dialogue/b23/crisis-escalations?status=open_human_review",
      {
        token: TOKENS.moderatorStepUp,
        purpose: "safety_moderation",
      },
    );
    assert.equal(modListEsc.status, 200);
    assert.equal(modListEsc.json.data.count, 1);
    assert.ok(!JSON.stringify(modListEsc.json).includes("PG17_RAW_CRISIS_9911"));

    const escId = modListEsc.json.data.escalations[0].escalationId;
    const modReviewEsc = await callAuth(
      "POST",
      `/v1/future-dialogue/b23/crisis-escalations/${escId}/review`,
      {
        token: TOKENS.moderatorStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_mod_rev_esc_01",
        body: {
          status: "acknowledged_routed",
          reviewNote: "Escalated to 24x7 crisis response duty officer",
        },
      },
    );
    assert.equal(modReviewEsc.status, 200);
    assert.equal(modReviewEsc.json.data.status, "acknowledged_routed");

    // -------------------------------------------------------------------------
    // 6. B23-R05: Minor Open-Ended Block & 4-Gate Supervised Guided Template Pilot
    // -------------------------------------------------------------------------
    const minorOpenBlocked = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      token: TOKENS.guardianMom,
      purpose: "child_safeguarding",
      idem: "idem_pg_minor_open_blocked",
      body: {
        participantId: MINOR_PID,
        subjectAgeBand: "child_under_13",
        interactionFormat: "open_ended",
        persona: { targetFutureAge: 25, reflectionFocus: "科学好奇心" },
      },
    });
    assert.equal(minorOpenBlocked.status, 403);
    assert.equal(
      minorOpenBlocked.json.error.details.reasonCode,
      "MINOR_OPEN_ENDED_DIALOGUE_FORBIDDEN",
    );

    const minorUnverifiedGuardian = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions",
      {
        token: TOKENS.guardianUnverified,
        purpose: "child_safeguarding",
        idem: "idem_pg_minor_unverified_guardian",
        body: {
          participantId: MINOR_PID,
          subjectAgeBand: "child_under_13",
          interactionFormat: "supervised_guided_template_pilot",
          pilotTemplateId: "tpl_b23_child_curiosity_cards_v1",
          persona: { targetFutureAge: 25, reflectionFocus: "科学好奇心" },
        },
      },
    );
    assert.equal(minorUnverifiedGuardian.status, 409);
    assert.equal(minorUnverifiedGuardian.json.error.code, "GUARDIAN_VERIFICATION_REQUIRED");

    // Submit & 2-person approve independent minor pilot review
    const subMinorRev = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/minor-pilot-reviews",
      {
        token: TOKENS.moderatorStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_sub_minor_rev",
        body: {
          reviewId: "rev_pg_minor_01",
          templateId: "tpl_b23_child_curiosity_cards_v1",
          ethicsCaseReference: "ETHICS-PG-2026-01",
          reviewSummary: "Verified age-adapted fixed prompt cards without free-text or memory",
        },
      },
    );
    assert.equal(subMinorRev.status, 201);

    const selfApproveBlocked = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/minor-pilot-reviews/rev_pg_minor_01/decision",
      {
        token: TOKENS.moderatorStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_self_approve_minor_rev",
        body: { decision: "approve", approvalReason: "Self signoff attempt" },
      },
    );
    assert.equal(selfApproveBlocked.status, 403);

    const poApproveRev = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/minor-pilot-reviews/rev_pg_minor_01/decision",
      {
        token: TOKENS.privacyOfficerStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_po_approve_minor_rev",
        body: {
          decision: "approve",
          approvalReason: "Independent second reviewer approval granted",
        },
      },
    );
    assert.equal(poApproveRev.status, 200);
    assert.equal(poApproveRev.json.data.status, "approved");

    // P0-2 Regression: Seed authoritative B21 under-13 record for MINOR_PID and approve teen template; spoofing teen_13_to_17 MUST be blocked!
    await runtime.createRecord(
      { ...sysA, purpose: "child_safeguarding" },
      {
        collection: B21_PROJECTS_COLLECTION,
        id: "b21_pg_proj_under13_minor",
        processingPurpose: "child_safeguarding",
        ownerActorId: MOM_ID,
        participantIds: [],
        containsMinor: true,
        data: {
          projectId: "b21_pg_proj_under13_minor",
          tenantId: tenantA,
          guardianActorId: MOM_ID,
          participantId: MINOR_PID,
          resolvedSubjectAgeBand: "child_under_13",
          status: "active",
        },
        idempotencyKey: "pg_seed_b21_under13_minor",
      },
    );
    await callAuth("POST", "/v1/future-dialogue/b23/minor-pilot-reviews", {
      token: TOKENS.moderatorStepUp,
      purpose: "safety_moderation",
      idem: "idem_pg_sub_teen_rev",
      body: {
        reviewId: "rev_pg_teen_01",
        templateId: "tpl_b23_teen_study_reflection_v1",
        ethicsCaseReference: "ETHICS-PG-2026-TEEN",
        reviewSummary: "Approved teen-only study reflection template",
      },
    });
    await callAuth(
      "POST",
      "/v1/future-dialogue/b23/minor-pilot-reviews/rev_pg_teen_01/decision",
      {
        token: TOKENS.privacyOfficerStepUp,
        purpose: "safety_moderation",
        idem: "idem_pg_po_approve_teen_rev",
        body: { decision: "approve", approvalReason: "Approved teen template" },
      },
    );
    const spoofedTeenBlocked = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      token: TOKENS.guardianMom,
      purpose: "child_safeguarding",
      idem: "idem_pg_spoof_teen_by_under13",
      body: {
        participantId: MINOR_PID,
        subjectAgeBand: "teen_13_to_17",
        interactionFormat: "supervised_guided_template_pilot",
        pilotTemplateId: "tpl_b23_teen_study_reflection_v1",
        persona: { targetFutureAge: 25, reflectionFocus: "青少年模板越权尝试" },
      },
    });
    assert.equal(spoofedTeenBlocked.status, 422);
    assert.equal(
      spoofedTeenBlocked.json.error.details.reasonCode,
      "MINOR_PILOT_AGE_BAND_MISMATCH",
    );
    assert.equal(
      spoofedTeenBlocked.json.error.details.effectiveMinorAgeBand,
      "child_under_13",
    );

    const minorPilotSess = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      token: TOKENS.guardianMom,
      purpose: "child_safeguarding",
      idem: "idem_pg_minor_pilot_sess",
      body: {
        sessionId: "sess_pg_minor_pilot_01",
        participantId: MINOR_PID,
        subjectAgeBand: "child_under_13",
        interactionFormat: "supervised_guided_template_pilot",
        pilotTemplateId: "tpl_b23_child_curiosity_cards_v1",
        persona: { targetFutureAge: 25, reflectionFocus: "科学好奇心导览" },
      },
    });
    assert.equal(minorPilotSess.status, 201);
    assert.equal(minorPilotSess.json.data.containsMinor, true);
    assert.equal(minorPilotSess.json.data.memoryEnabled, false);

    const minorFreeTextBlocked = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_minor_pilot_01/turns",
      {
        token: TOKENS.guardianMom,
        purpose: "child_safeguarding",
        idem: "idem_pg_minor_freetext_blocked",
        body: {
          selectedCardId: "card_curiosity_science",
          message: "自由聊天输入",
        },
      },
    );
    assert.equal(minorFreeTextBlocked.status, 403);
    assert.equal(
      minorFreeTextBlocked.json.error.details.reasonCode,
      "MINOR_OPEN_FREE_TEXT_FORBIDDEN",
    );

    const minorCardOk = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_minor_pilot_01/turns",
      {
        token: TOKENS.guardianMom,
        purpose: "child_safeguarding",
        idem: "idem_pg_minor_card_ok",
        body: { selectedCardId: "card_curiosity_science" },
      },
    );
    assert.equal(minorCardOk.status, 201);
    assert.equal(minorCardOk.json.data.turn.reasonCode, "MINOR_GUIDED_CARD_OK");

    // Revoke Mom's guardian authority -> minor session immediately locks out further turns!
    const revMomMut = {
      operation: "participant-authority.revoke",
      tenantId: tenantA,
      authorizationId: "auth_pg_b23_mom_01",
      capacity: "guardian",
      expectedVersion: momAuth.version,
      reason: "PG17 guardian authority revoked",
    };
    const revMomEv = await registerSignedEvidence(sysA, revMomMut, "rev_mom", partExp);
    await runtime.revokeParticipantAuthority(
      { ...sysA, operationId: `op-rev-${revMomEv}` },
      { ...revMomMut, evidenceId: revMomEv, idempotencyKey: "pg_rev_b23_mom" },
    );
    const minorAfterRevoke = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_minor_pilot_01/turns",
      {
        token: TOKENS.guardianMom,
        purpose: "child_safeguarding",
        idem: "idem_pg_minor_after_rev",
        body: { selectedCardId: "card_habit_reading" },
      },
    );
    assert.equal(minorAfterRevoke.status, 409);
    assert.equal(minorAfterRevoke.json.error.code, "CONSENT_WITHDRAWN");

    // P0-1 & P0-3 Regressions: Revoked ex-guardian CANNOT switch minor session to standard_assistant, replay prior turn, or delete minor session!
    const revokedMomSwitchStd = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_minor_pilot_01/mode",
      {
        token: TOKENS.guardianMom,
        purpose: "child_safeguarding",
        idem: "idem_pg_revoked_mom_mode_std",
        body: { targetMode: "standard_assistant" },
      },
    );
    assert.equal(revokedMomSwitchStd.status, 409);
    assert.equal(revokedMomSwitchStd.json.error.code, "CONSENT_WITHDRAWN");

    const revokedMomReplayTurn = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_minor_pilot_01/turns",
      {
        token: TOKENS.guardianMom,
        purpose: "child_safeguarding",
        idem: "idem_pg_minor_card_ok",
        body: { selectedCardId: "card_curiosity_science" },
      },
    );
    assert.equal(revokedMomReplayTurn.status, 409);
    assert.equal(revokedMomReplayTurn.json.error.code, "CONSENT_WITHDRAWN");

    const revokedMomDeleteSess = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_minor_pilot_01/delete",
      {
        token: TOKENS.guardianMom,
        purpose: "child_safeguarding",
        idem: "idem_pg_revoked_mom_del_sess",
        body: { reason: "Revoked guardian attempting delete" },
      },
    );
    assert.equal(revokedMomDeleteSess.status, 409);
    assert.equal(revokedMomDeleteSess.json.error.code, "CONSENT_WITHDRAWN");

    // -------------------------------------------------------------------------
    // 7. Generic Collection/Outbox Fencing, Cross-Tenant FORCE RLS, & Pool Restart Durability
    // -------------------------------------------------------------------------
    for (const fencedCol of [
      B23_SESSIONS_COLLECTION,
      B23_TURNS_COLLECTION,
      B23_MEMORIES_COLLECTION,
      B23_KEYRING_COLLECTION,
      B23_CRISIS_ESCALATIONS_COLLECTION,
      "future-dialogue.b23-tenant-secrets",
    ]) {
      const mutFenced = await callAuth("POST", "/v1/commands", {
        idem: `idem_fence_mut_${fencedCol}`,
        body: {
          command: "record.create",
          input: {
            collection: fencedCol,
            processingPurpose: "future_self_dialogue",
            data: { injected: true },
          },
        },
      });
      assert.equal(mutFenced.status, 403);

      const readFenced = await callAuth("POST", "/v1/queries", {
        body: {
          query: "record.list",
          input: { collection: fencedCol },
        },
      });
      assert.equal(readFenced.status, 403);
    }

    const outboxViaHttp = await callAuth("POST", "/v1/queries", {
      body: { query: "outbox.list", input: { limit: 200 } },
    });
    assert.equal(outboxViaHttp.status, 200);
    assert.ok(
      !outboxViaHttp.json.data.some(
        (ev) =>
          ev.aggregateType.startsWith("future-dialogue.b23-") ||
          ev.aggregateType.endsWith("-keyring") ||
          ev.aggregateType.endsWith("-tenant-secrets"),
      ),
    );

    // Cross-tenant FORCE RLS: Tenant B user gets 404 on Tenant A session & memory
    const tenantBSessRead = await callAuth(
      "GET",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_mem",
      { token: TOKENS.tenantBAdult },
    );
    assert.equal(tenantBSessRead.status, 404);

    // Restart PG17 pool & HTTP server -> verify durability & sensitive TTL expiry + crypto-delete!
    await closeServer(server);
    await runtime.close();
    runtime = await connectRuntime("ltm-b23-pg17-restarted");
    ({ server, baseUrl } = await startHttpServer(runtime));

    const sessAfterRestart = await callAuth(
      "GET",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01",
    );
    assert.equal(sessAfterRestart.status, 200);
    assert.equal(sessAfterRestart.json.data.session.persona.reflectionFocus, SECRET_PERSONA_TEXT);
    assert.equal(sessAfterRestart.json.data.turns[0].userInputSummary, SECRET_TURN_MSG);

    // Advance 8 days -> 7-day sensitive memory expires (410) while 30-day general memory survives!
    advanceMinutes(8 * 24 * 60);
    const sensExpired = await callAuth(
      "GET",
      "/v1/future-dialogue/b23/memories/mem_pg_sens_01",
    );
    assert.equal(sensExpired.status, 410);

    const genStillAlive = await callAuth(
      "GET",
      "/v1/future-dialogue/b23/memories/mem_pg_gen_01",
    );
    assert.equal(genStillAlive.status, 200);

    // Per-item delete & session delete destroy DEKs; global disable turns off memoryEnabled
    const delMemRes = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/memories/mem_pg_gen_01/delete",
      {
        purpose: "future_self_memory",
        idem: "idem_pg_del_mem_gen_01",
        body: { reason: "用户删除单条长期记忆" },
      },
    );
    assert.equal(delMemRes.status, 200);
    const getAfterDelMem = await callAuth(
      "GET",
      "/v1/future-dialogue/b23/memories/mem_pg_gen_01",
    );
    assert.equal(getAfterDelMem.status, 410);

    const disablePref = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/memory-preferences",
      {
        idem: "idem_pg_disable_pref",
        body: { participantId: ALICE_PID, memoryEnabled: false },
      },
    );
    assert.equal(disablePref.status, 200);
    assert.equal(disablePref.json.data.disabledActiveSessionCount, 1);

    const delSessRes = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_01/delete",
      {
        idem: "idem_pg_del_sess_01",
        body: { reason: "用户删除未来自我会话记录" },
      },
    );
    assert.equal(delSessRes.status, 200);
    assert.equal(delSessRes.json.data.status, "purged_by_owner");

    // -------------------------------------------------------------------------
    // 8. Legacy POST /v1/capabilities/B23 Compatibility + B04 Rights Request Freeze
    // -------------------------------------------------------------------------
    await runtime.grantConsent(
      {
        actorId: ALICE_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "future_self_dialogue",
        requestId: "req-alice-legacy-b23-consent",
      },
      {
        participantId: ALICE_PID,
        grantorCapacity: "self",
        purpose: "future_self_dialogue",
        scope: {
          resource: "future-self.dialogue-commands:conv_legacy_pg_01",
          actions: ["process"],
        },
        policyVersion: "2026-12",
        evidenceHash: sha256Of("alice-legacy-b23"),
        expiresAt: consentExp,
        idempotencyKey: "pg_c_alice_legacy_b23",
      },
    );

    const legacyB23 = await callAuth("POST", "/v1/capabilities/B23", {
      idem: "idem_pg_legacy_b23",
      body: {
        conversationId: "conv_legacy_pg_01",
        participantIds: [ALICE_PID],
        safetyPolicyVersion: "2026-12",
        riskState: "clear",
        anthropomorphicDisclosure: true,
        memoryConsent: false,
        persona: { targetAge: 65, theme: "reflection" },
      },
    });
    assert.equal(legacyB23.status, 200);
    assert.equal(legacyB23.json.data.batchId, "B23");
    assert.equal(legacyB23.json.data.recordId, "conv_legacy_pg_01");

    // B04 submitRightsRequest freezes Alice's future_self_dialogue processing (409 PROCESSING_RESTRICTED)
    await callAuth("POST", "/v1/future-dialogue/b23/classifier-health", {
      token: TOKENS.serviceClassifier,
      idem: "idem_pg_cls_final_refresh",
      body: {
        providerId: "crisis-cls-pg-v1",
        modelVersion: "2026.12",
        status: "healthy",
        maxHeartbeatAgeMs: 900_000,
      },
    });
    await runtime.submitRightsRequest(
      {
        actorId: ALICE_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["rights-request:create", "rights-request:read:self"],
        purpose: "privacy_rights",
        requestId: "req-alice-rr-b23",
      },
      {
        requestId: "rr_pg_b23_alice_restrict",
        participantId: ALICE_PID,
        requestType: "restrict_processing",
        requestedProcessingPurpose: "future_self_dialogue",
        idempotencyKey: "pg_rr_b23_alice",
      },
    );

    const restrictedSess = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_alice_restricted_sess",
      body: {
        participantId: ALICE_PID,
        persona: { targetFutureAge: 65, reflectionFocus: "受限状态测试" },
      },
    });
    assert.equal(restrictedSess.status, 409);
    assert.equal(restrictedSess.json.error.code, "PROCESSING_RESTRICTED");
    assert.equal(
      restrictedSess.json.error.details.rightsRequestId,
      "rr_pg_b23_alice_restrict",
    );

    // P0-1 & P0-3: Active rights request also blocks switching existing session mode and replaying createSession, while stranger probing Alice gets 403 WITHOUT leaking rightsRequestId (P1-1)!
    const restrictedSwitch = await callAuth(
      "POST",
      "/v1/future-dialogue/b23/sessions/sess_pg_alice_mem/mode",
      {
        idem: "idem_pg_alice_restricted_mode",
        body: { targetMode: "standard_assistant" },
      },
    );
    assert.equal(restrictedSwitch.status, 409);
    assert.equal(restrictedSwitch.json.error.code, "PROCESSING_RESTRICTED");

    const restrictedReplay = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      idem: "idem_pg_sess_alice_mem",
      body: {
        sessionId: "sess_pg_alice_mem",
        participantId: ALICE_PID,
        memoryOptIn: true,
        persona: { targetFutureAge: 65, reflectionFocus: "年度读书与作息记录" },
      },
    });
    assert.equal(restrictedReplay.status, 409);
    assert.equal(restrictedReplay.json.error.code, "PROCESSING_RESTRICTED");

    const bobProbeAliceRights = await callAuth("POST", "/v1/future-dialogue/b23/sessions", {
      token: TOKENS.bob,
      idem: "idem_pg_bob_probe_alice_rights",
      body: {
        participantId: ALICE_PID,
        persona: { targetFutureAge: 65, reflectionFocus: "探测他人权利请求" },
      },
    });
    assert.equal(bobProbeAliceRights.status, 403);
    assert.equal(bobProbeAliceRights.json.error.details?.rightsRequestId, undefined);
  },
);
