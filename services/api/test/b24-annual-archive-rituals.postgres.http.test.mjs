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
import { B11_ASSETS_COLLECTION } from "../dist/b11-family-library-service.js";
import { B19_FREEZES_COLLECTION } from "../dist/b19-family-graph-service.js";
import {
  B20_SCENES_COLLECTION,
  B20_WITHDRAWALS_COLLECTION,
} from "../dist/b20-multi-person-scenes-service.js";
import { B21_ESCALATIONS_COLLECTION } from "../dist/b21-child-safeguards-service.js";
import { B22_NARRATIVES_COLLECTION } from "../dist/b22-future-self-narrative-service.js";
import {
  B23_SESSIONS_COLLECTION,
  B23_TURNS_COLLECTION,
} from "../dist/b23-future-self-dialogue-service.js";
import { B24_DELIVERABLES_COLLECTION } from "../dist/b24-annual-archive-rituals-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  familyOwner: "b24-pg-family-owner-000000001",
  spouseAdult: "b24-pg-spouse-adult-000000002",
  childTurned18: "b24-pg-child-turned18-0000003",
  legacySteward: "b24-pg-legacy-steward-0000004",
  auditorReadOnly: "b24-pg-auditor-readonly-00005",
  anonGuest: "b24-pg-anonymous-guest-000006",
  tenantBOwner: "b24-pg-tenant-b-owner-0000007",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B24 PostgreSQL 17 FORCE RLS + Live HTTP E2E: B24-R01..R05, Constraints 1..3, Negative Cases 1..3 (Bereavement Anniversary Cutoff, Withdrawn Photo/Scene Block, Concurrent Single-Charge Dedup), Adult Majority Reconfirmation, Paid Permanent Work Preservation, Open-Format Export Without B23 Dialogues, Collection/Outbox Fencing, Cross-Tenant RLS, Legacy /v1/capabilities/B24, and Pool Restart Durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B24 PostgreSQL 17 HTTP verification",
    );

    let currentMs = Date.parse("2027-01-03T06:00:00.000Z"); // 14:00 UTC+8 daytime
    const clock = () => new Date(currentMs);

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b24-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b24-pg17-primary");
    const registry = createCapabilityRegistry();
    const b24LegacyPerm = registry.get("B24").permission;

    const tenantA = `tenant-b24-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b24-b-${randomUUID().slice(0, 12)}`;

    const OWNER_ID = "b24-pg-owner";
    const SPOUSE_ID = "b24-pg-spouse";
    const CHILD18_ID = "b24-pg-child18";
    const STEWARD_ID = "b24-pg-steward";
    const AUDITOR_ID = "b24-pg-auditor";
    const TENANT_B_OWNER_ID = "b24-pg-tb-owner";

    const buildAuthenticator = () =>
      new StaticTokenAuthenticator([
        {
          token: TOKENS.familyOwner,
          actorId: OWNER_ID,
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
            b24LegacyPerm,
          ],
          allowedPurposes: [
            "annual_archive",
            "family_library",
            "family_scene",
            "future_self_narrative",
            "age_transformation",
            "product_operation",
            "privacy_rights",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.spouseAdult,
          actorId: SPOUSE_ID,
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
            "annual_archive",
            "family_library",
            "family_scene",
            "age_transformation",
            "privacy_rights",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.childTurned18,
          actorId: CHILD18_ID,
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
          allowedPurposes: ["annual_archive", "family_library", "age_transformation"],
          stepUp: true,
        },
        {
          token: TOKENS.legacySteward,
          actorId: STEWARD_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["annual_archive"],
          stepUp: true,
        },
        {
          token: TOKENS.auditorReadOnly,
          actorId: AUDITOR_ID,
          tenantId: tenantA,
          roles: ["auditor"],
          guardianVerified: false,
          permissions: ["record:read", "outbox:read"],
          allowedPurposes: ["annual_archive", "compliance_audit"],
          stepUp: true,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b24-pg-anon-guest",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["record:read", "record:create"],
          allowedPurposes: ["annual_archive"],
        },
        {
          token: TOKENS.tenantBOwner,
          actorId: TENANT_B_OWNER_ID,
          tenantId: tenantB,
          roles: ["consumer", "guardian", "household_admin"],
          guardianVerified: true,
          permissions: ["record:create", "record:read", "record:write"],
          allowedPurposes: ["annual_archive"],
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

    async function callHttp(
      method,
      path,
      {
        token = TOKENS.familyOwner,
        purpose = "annual_archive",
        idem,
        body,
        omitAuth = false,
      } = {},
    ) {
      const headers = {
        ...(omitAuth ? {} : { authorization: `Bearer ${token}`, "x-purpose": purpose }),
        ...(idem === undefined ? {} : { "idempotency-key": idem }),
        ...(body === undefined ? {} : { "content-type": "application/json" }),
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

    // 1. Verify PostgreSQL 17 FORCE ROW LEVEL SECURITY on underlying tables
    const pgPool = new pg.Pool({ connectionString, max: 2 });
    t.after(async () => {
      await pgPool.end().catch(() => {});
    });
    const rlsRes = await pgPool.query(
      `SELECT relname, relrowsecurity, relforcerowsecurity
       FROM pg_class
       WHERE relname IN ('records', 'consents', 'outbox')`,
    );
    assert.ok(rlsRes.rows.length >= 2);
    for (const row of rlsRes.rows) {
      assert.equal(row.relrowsecurity, true, `${row.relname} must enable RLS`);
      assert.equal(row.relforcerowsecurity, true, `${row.relname} must enable FORCE RLS`);
    }

    // Seed B04 participants & consents in tenantA
    const svcSeeder = {
      actorId: "svc-b24-pg-seeder",
      tenantId: tenantA,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      guardianVerified: true,
      permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
      purpose: "annual_archive",
      requestId: "req-b24-pg-seed",
      stepUp: true,
    };
    const consentExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();

    async function registerEvidence(mutation, tag) {
      const evidenceId = `ev_b24pg_${tag}_${randomUUID().slice(0, 8)}`;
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

    async function seedAdult(pid, actorId, purposes = ["annual_archive", "family_library", "age_transformation"]) {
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
      const mut = {
        operation: "participant.register",
        tenantId: tenantA,
        participantId: pid,
        ownerActorId: guardianActorId,
        minorStatus: "minor",
        expiresAt: consentExp,
        expectedVersion: null,
      };
      const ev = await registerEvidence(mut, `mn_${pid}`);
      await runtime.registerParticipant(
        { ...svcSeeder, purpose: "age_transformation", operationId: `op-${ev}` },
        { ...mut, evidenceId: ev, idempotencyKey: `reg_${pid}` },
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
        { ...authMut, evidenceId: authEv, idempotencyKey: `grant_${authId}` },
      );
      for (const purpose of ["annual_archive", "family_library", "age_transformation"]) {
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

    await seedAdult("p_pg_owner", OWNER_ID);
    await seedAdult("p_pg_spouse", SPOUSE_ID);
    await seedMinor("p_pg_child", OWNER_ID, "auth_pg_child_1");

    // 2. Pre-route Auth / Auditor / Anonymous Guest Rejection (403 before 409/422 idempotency check!)
    const anonRes = await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      token: TOKENS.anonGuest,
      body: {},
    });
    assert.equal(anonRes.status, 403);

    const auditorWriteRes = await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      token: TOKENS.auditorReadOnly,
      body: {},
    });
    assert.equal(auditorWriteRes.status, 403);

    const policyRes = await callHttp("GET", "/v1/rituals/b24/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.headers.get("cache-control"), "private, no-store, must-revalidate");
    assert.equal(
      policyRes.json.data.invariants.userSelectedScheduleOnlyZeroDateInference,
      true,
    );

    // 3. B24-R01: User-selected schedule succeeds; inferred schedule & client bypass keys fail closed
    const inferReject = await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      idem: "idem_pg_b24_infer_rej",
      body: {
        title: "推断生日",
        theme: "birthday",
        scheduleSource: "face_age_inferred",
        selectedMonth: 5,
        selectedDay: 20,
        participantIds: ["p_pg_owner"],
        reminderChannels: ["in_app"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
      },
    });
    assert.equal(inferReject.status, 422);

    const bypassReject = await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      idem: "idem_pg_b24_bypass_rej",
      body: {
        title: "Bypass",
        inferredDeathAnniversary: "2020-01-01",
      },
    });
    assert.equal(bypassReject.status, 403);

    const createRitual = await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      idem: "idem_pg_b24_create_main",
      body: {
        ritualId: "rit_pg_family_main",
        title: "家庭年度回顾与孩子毕业纪念",
        theme: "graduation",
        scheduleSource: "user_selected",
        selectedMonth: 7,
        selectedDay: 15,
        utcOffsetMinutes: 480,
        participantIds: ["p_pg_owner", "p_pg_spouse", "p_pg_child"],
        reminderChannels: ["in_app", "email"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
        frequency: "annual_once",
      },
    });
    assert.equal(createRitual.status, 201);
    assert.equal(createRitual.json.data.scheduleSource, "user_selected");
    assert.equal(createRitual.json.data.dateInferenceApplied, false);
    assert.equal(createRitual.json.data.containsMinor, true);
    const unsubTokenMain = createRitual.json.data.oneClickUnsubscribeToken;
    assert.ok(typeof unsubTokenMain === "string" && unsubTokenMain.startsWith("b24unsub."));

    // Auditor read view must NOT leak owner's oneClickUnsubscribeToken
    const auditorGet = await callHttp("GET", "/v1/rituals/b24/subscriptions/rit_pg_family_main", {
      token: TOKENS.auditorReadOnly,
    });
    assert.equal(auditorGet.status, 200);
    assert.equal(auditorGet.json.data.oneClickUnsubscribeToken, undefined);

    // Cross-tenant PG17 FORCE RLS isolation: Tenant B cannot read Tenant A's ritual
    const crossTenantGet = await callHttp(
      "GET",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main",
      { token: TOKENS.tenantBOwner },
    );
    assert.equal(crossTenantGet.status, 404);

    // 4. B24-R02 + Negative Cases 2 & 3: Non-medical comparison, concurrent single-charge dedup, withdrawn photo block
    const medReject = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/refresh-jobs",
      {
        idem: "idem_pg_b24_med_rej",
        body: {
          cycleYear: 2027,
          previousAssetId: "pg_asset_2026",
          currentAssetId: "pg_asset_2027",
          userReflectionNote: "Medical diagnosis: biological age is 5 years older with skin pathology",
          unitCostCredits: 20,
        },
      },
    );
    assert.equal(medReject.status, 422);

    const [refresh1, refresh2] = await Promise.all([
      callHttp("POST", "/v1/rituals/b24/subscriptions/rit_pg_family_main/refresh-jobs", {
        idem: "idem_pg_b24_ref_conc_1",
        body: {
          cycleYear: 2027,
          previousAssetId: "pg_asset_2026_valid",
          currentAssetId: "pg_asset_2027_valid",
          previousArtisticWorkId: "pg_work_2026_art",
          userReflectionNote: "2027 全家毕业旅行合影与去年艺术时间轴的温暖回顾",
          observedVisualHighlights: ["孩子身高长高了许多"],
          unitCostCredits: 20,
        },
      }),
      callHttp("POST", "/v1/rituals/b24/subscriptions/rit_pg_family_main/refresh-jobs", {
        idem: "idem_pg_b24_ref_conc_2",
        body: {
          cycleYear: 2027,
          previousAssetId: "pg_asset_2026_valid",
          currentAssetId: "pg_asset_2027_valid",
          previousArtisticWorkId: "pg_work_2026_art",
          userReflectionNote: "并发重试同年度生成",
          unitCostCredits: 20,
        },
      }),
    ]);
    assert.equal(refresh1.status, 201);
    assert.equal(refresh2.status, 201);
    assert.equal(
      refresh1.json.data.chargedCredits + refresh2.json.data.chargedCredits,
      20,
      "Concurrent annual refresh in same cycle must charge credits at most once",
    );

    // P1-2: Replay of the deduplicated HTTP request preserves chargedCredits === 0
    const dedupWasFirst =
      refresh1.json.data.billingStatus === "deduplicated_zero_additional_charge";
    const replayDedupRes = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/refresh-jobs",
      {
        idem: dedupWasFirst ? "idem_pg_b24_ref_conc_1" : "idem_pg_b24_ref_conc_2",
        body: dedupWasFirst
          ? {
              cycleYear: 2027,
              previousAssetId: "pg_asset_2026_valid",
              currentAssetId: "pg_asset_2027_valid",
              previousArtisticWorkId: "pg_work_2026_art",
              userReflectionNote: "2027 全家毕业旅行合影与去年艺术时间轴的温暖回顾",
              observedVisualHighlights: ["孩子身高长高了许多"],
              unitCostCredits: 20,
            }
          : {
              cycleYear: 2027,
              previousAssetId: "pg_asset_2026_valid",
              currentAssetId: "pg_asset_2027_valid",
              previousArtisticWorkId: "pg_work_2026_art",
              userReflectionNote: "并发重试同年度生成",
              unitCostCredits: 20,
            },
      },
    );
    assert.equal(replayDedupRes.status, 200);
    assert.equal(replayDedupRes.headers.get("x-idempotency-replayed"), "true");
    assert.equal(replayDedupRes.json.data.chargedCredits, 0);
    assert.equal(
      replayDedupRes.json.data.billingStatus,
      "deduplicated_zero_additional_charge",
    );

    // Seed withdrawn media deletion receipt -> refresh referencing it fails closed (403/422)
    await runtime.createRecord(svcSeeder, {
      collection: "media.deletion-receipts",
      id: "del_pg_withdrawn_photo",
      processingPurpose: "annual_archive",
      ownerActorId: OWNER_ID,
      participantIds: [],
      data: { assetId: "pg_asset_withdrawn_photo", deletedAt: clock().toISOString() },
      idempotencyKey: "seed_pg_del_photo",
    });
    const withdrawnPhotoRefresh = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/refresh-jobs",
      {
        idem: "idem_pg_b24_withdrawn_photo",
        body: {
          cycleYear: 2028,
          previousAssetId: "pg_asset_withdrawn_photo",
          currentAssetId: "pg_asset_2027_valid",
          userReflectionNote: "引用已撤回照片",
          unitCostCredits: 10,
        },
      },
    );
    assert.equal(withdrawnPhotoRefresh.json.error.code, "CONSENT_WITHDRAWN");

    // 5. B24-R03: All 5 deliverable/reorder types with version & participant consent inheritance
    const yearbookRes = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/deliverables",
      {
        idem: "idem_pg_b24_deliv_yearbook",
        body: {
          deliverableId: "pg_deliv_yearbook_1",
          deliverableKind: "family_yearbook",
          title: "2027 家庭年鉴永久珍藏版",
          referencedAssetIds: ["pg_asset_2026_valid", "pg_asset_2027_valid"],
          sourceArtifactVersion: "yearbook.v3.1",
          sourceTemplateVersion: "tpl.heritage.v2",
          paidPermanentEntitlement: true,
        },
      },
    );
    assert.equal(yearbookRes.status, 201);
    assert.equal(yearbookRes.json.data.versionAndAuthorizationInherited, true);

    const growthRes = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/deliverables",
      {
        idem: "idem_pg_b24_deliv_growth",
        body: {
          deliverableId: "pg_deliv_growth_1",
          deliverableKind: "growth_album",
          title: "孩子十八岁成长册",
          paidPermanentEntitlement: true,
        },
      },
    );
    assert.equal(growthRes.status, 201);

    const memVideoRes = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/deliverables",
      {
        idem: "idem_pg_b24_deliv_memvideo",
        body: {
          deliverableId: "pg_deliv_memvideo_1",
          deliverableKind: "memorial_video",
          title: "家族纪念艺术影像",
          containsMemorialDeceasedSubject: true,
          paidPermanentEntitlement: true,
        },
      },
    );
    assert.equal(memVideoRes.status, 201);
    assert.ok(memVideoRes.json.data.visibleAiLabel.startsWith("AI 重构｜AI 生成合成"));

    const retireLetterRes = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/deliverables",
      {
        idem: "idem_pg_b24_deliv_retire",
        body: {
          deliverableId: "pg_deliv_retire_1",
          deliverableKind: "retirement_letter",
          title: "退休纪念信",
          dedicationNote: "感谢多年付出，开启自在生活",
          paidPermanentEntitlement: true,
        },
      },
    );
    assert.equal(retireLetterRes.status, 201);

    const giftReorderRes = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/deliverables",
      {
        idem: "idem_pg_b24_deliv_reorder",
        body: {
          deliverableId: "pg_deliv_reorder_1",
          parentDeliverableId: "pg_deliv_yearbook_1",
          deliverableKind: "physical_gift_reorder",
        },
      },
    );
    assert.equal(giftReorderRes.status, 201);
    assert.equal(giftReorderRes.json.data.reorderGenerationNumber, 2);
    assert.equal(giftReorderRes.json.data.inheritedArtifactVersion, "yearbook.v3.1");

    // Seed halted B20 scene & purged B22 narrative -> deliverable referencing either fails closed
    await runtime.createRecord(
      { ...svcSeeder, purpose: "family_scene" },
      {
        collection: B20_SCENES_COLLECTION,
        id: "pg_b20_withdrawn_scene",
        processingPurpose: "family_scene",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: {
          sceneId: "pg_b20_withdrawn_scene",
          rootSceneId: "pg_b20_withdrawn_scene",
          participantIds: ["p_pg_owner", "p_pg_spouse"],
          withdrawnParticipantIds: ["p_pg_spouse"],
          status: "member_withdrawn_halted",
        },
        idempotencyKey: "seed_pg_b20_halted",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "family_scene" },
      {
        collection: B20_WITHDRAWALS_COLLECTION,
        id: "pg_b20_w_rec",
        processingPurpose: "family_scene",
        ownerActorId: SPOUSE_ID,
        participantIds: [],
        data: { rootSceneId: "pg_b20_withdrawn_scene", targetSceneId: "pg_b20_withdrawn_scene" },
        idempotencyKey: "seed_pg_b20_w",
      },
    );
    const haltedSceneDeliv = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/deliverables",
      {
        idem: "idem_pg_b24_halted_b20",
        body: {
          deliverableKind: "family_yearbook",
          title: "引用撤回场景",
          referencedB20SceneId: "pg_b20_withdrawn_scene",
        },
      },
    );
    assert.equal(haltedSceneDeliv.status, 422);

    await runtime.createRecord(
      { ...svcSeeder, purpose: "future_self_narrative" },
      {
        collection: B22_NARRATIVES_COLLECTION,
        id: "pg_b22_purged_nar",
        processingPurpose: "future_self_narrative",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: {
          narrativeId: "pg_b22_purged_nar",
          participantId: "p_pg_owner",
          status: "purged_by_owner",
        },
        idempotencyKey: "seed_pg_b22_purged",
      },
    );
    const purgedNarDeliv = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/deliverables",
      {
        idem: "idem_pg_b24_purged_b22",
        body: {
          deliverableKind: "retirement_letter",
          title: "引用已清除叙事",
          referencedB22NarrativeId: "pg_b22_purged_nar",
        },
      },
    );
    assert.equal(purgedNarDeliv.status, 422);

    // 6. B24-R04 + Constraint 1 + Negative Case 1: Shame/FOMO block, bereavement cutoff & public 1-click unsubscribe
    const fomoCtrl = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/reminder-controls",
      {
        idem: "idem_pg_b24_fomo_rej",
        body: { customReminderMessage: "Don't miss their future before it's too late!" },
      },
    );
    assert.equal(fomoCtrl.status, 422);

    const bereavementRes = await callHttp("POST", "/v1/rituals/b24/member-sensitivity", {
      idem: "idem_pg_b24_bereavement",
      body: {
        participantId: "p_pg_spouse",
        sensitivityMode: "deceased_immediate_cutoff",
        reasonNote: "立即关闭纪念日推送并开启敏感关怀静默模式",
      },
    });
    assert.equal(bereavementRes.status, 200);
    assert.equal(bereavementRes.json.data.immediatePushCutoffApplied, true);

    const evalAfterBereavement = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/evaluate-reminder",
      { idem: "idem_pg_b24_eval_bereaved", body: {} },
    );
    assert.equal(evalAfterBereavement.status, 200);
    assert.equal(evalAfterBereavement.json.data.dispatched, false);
    assert.equal(evalAfterBereavement.json.data.decision.harmfulAnniversaryPushBlocked, true);

    // P1-1: Attempting to re-enable reminderOptIn or unpause while bereavement cutoff is active fails closed (422)
    const reenableDuringBereavement = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/reminder-controls",
      {
        idem: "idem_pg_b24_reenable_bereaved_rej",
        body: { paused: false, reminderOptIn: true },
      },
    );
    assert.equal(reenableDuringBereavement.status, 422);
    assert.equal(
      reenableDuringBereavement.json.error.details?.reasonCode,
      "SENSITIVE_MEMBER_REMINDER_CUTOFF_ACTIVE",
    );

    // Create solo ritual and unsubscribe via unauthenticated public 1-click token endpoint
    const soloRit = await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      idem: "idem_pg_b24_solo_rit",
      body: {
        ritualId: "rit_pg_solo_unsub",
        title: "个人年度回顾",
        theme: "annual_review",
        scheduleSource: "user_selected",
        selectedMonth: 11,
        selectedDay: 11,
        participantIds: ["p_pg_owner"],
        reminderChannels: ["email"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
      },
    });
    assert.equal(soloRit.status, 201);
    const soloUnsubToken = soloRit.json.data.oneClickUnsubscribeToken;

    const badUnsub = await callHttp(
      "POST",
      "/v1/public/rituals/b24/unsubscribe?token=b24unsub.forged.0000",
      { omitAuth: true },
    );
    assert.equal(badUnsub.status, 403);

    const okUnsub = await callHttp(
      "GET",
      `/v1/public/rituals/b24/unsubscribe?token=${encodeURIComponent(soloUnsubToken)}`,
      { omitAuth: true },
    );
    assert.equal(okUnsub.status, 200);
    assert.equal(okUnsub.json.data.unsubscribed, true);
    assert.equal(okUnsub.json.data.reminderOptIn, false);

    // 7. Constraint 2: Minor reaches legal majority -> guardian blocked until adult child self-reconfirms
    const majRec = await callHttp("POST", "/v1/rituals/b24/majority-transitions", {
      idem: "idem_pg_b24_maj_rec",
      body: { participantId: "p_pg_child", reachedMajorityAt: clock().toISOString() },
    });
    assert.equal(majRec.status, 201);
    assert.equal(majRec.json.data.status, "awaiting_adult_self_reconfirmation");

    const blockedByMajority = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/deliverables",
      {
        idem: "idem_pg_b24_blocked_maj",
        body: {
          parentDeliverableId: "pg_deliv_growth_1",
          deliverableKind: "physical_gift_reorder",
        },
      },
    );
    assert.equal(blockedByMajority.status, 422);
    assert.ok(
      blockedByMajority.json.error.details?.blockingReasonCodes?.includes(
        "ADULT_MAJORITY_RECONFIRMATION_REQUIRED",
      ),
    );

    // Promote p_pg_child to adult owned by CHILD18_ID in B04
    const promMut = {
      operation: "participant.register",
      tenantId: tenantA,
      participantId: "p_pg_child",
      ownerActorId: CHILD18_ID,
      minorStatus: "adult",
      expiresAt: consentExp,
      expectedVersion: 1,
    };
    const promEv = await registerEvidence(promMut, "prom_child18");
    await runtime.registerParticipant(
      { ...svcSeeder, purpose: "age_transformation", operationId: `op-${promEv}` },
      { ...promMut, evidenceId: promEv, idempotencyKey: "prom_pg_child18" },
    );

    // Former guardian trying to reconfirm is rejected (403)
    const guardianProxyRej = await callHttp(
      "POST",
      "/v1/rituals/b24/majority-transitions/reconfirm",
      {
        idem: "idem_pg_b24_guard_reconf_rej",
        body: { participantId: "p_pg_child", reconfirmDataAndWorks: true },
      },
    );
    assert.equal(guardianProxyRej.status, 403);

    // Adult child grants direct self B04 consent and reconfirms!
    await runtime.grantConsent(
      {
        actorId: CHILD18_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "annual_archive",
        requestId: "req-c-adult-child18",
      },
      {
        participantId: "p_pg_child",
        grantorCapacity: "self",
        purpose: "annual_archive",
        scope: { resource: "privacy.subject:p_pg_child", actions: ["process", "share"] },
        policyVersion: "2026-12",
        evidenceHash: sha256Of("adult-self-pg-child18"),
        expiresAt: consentExp,
        idempotencyKey: "c_adult_self_pg_child18",
      },
    );

    const adultReconfOk = await callHttp(
      "POST",
      "/v1/rituals/b24/majority-transitions/reconfirm",
      {
        token: TOKENS.childTurned18,
        idem: "idem_pg_b24_adult_reconf_ok",
        body: { participantId: "p_pg_child", reconfirmDataAndWorks: true },
      },
    );
    assert.equal(adultReconfOk.status, 200);
    assert.equal(adultReconfOk.json.data.status, "adult_self_reconfirmed");

    // P0-1: Unrelated actor cannot call majority-transitions, pure adult is rejected, and re-freezing post-reconfirmation fails (409)
    const unrelatedMajRej = await callHttp("POST", "/v1/rituals/b24/majority-transitions", {
      token: TOKENS.legacySteward,
      idem: "idem_pg_b24_unrel_maj_rej",
      body: { participantId: "p_pg_child", reachedMajorityAt: clock().toISOString() },
    });
    assert.equal(unrelatedMajRej.status, 403);
    assert.equal(
      unrelatedMajRej.json.error.details?.reasonCode,
      "UNAUTHORIZED_MAJORITY_TRANSITION_ACTOR",
    );

    const pureAdultMajRej = await callHttp("POST", "/v1/rituals/b24/majority-transitions", {
      idem: "idem_pg_b24_pure_adult_maj_rej",
      body: { participantId: "p_pg_owner", reachedMajorityAt: clock().toISOString() },
    });
    assert.equal(pureAdultMajRej.status, 422);
    assert.equal(
      pureAdultMajRej.json.error.details?.reasonCode,
      "PARTICIPANT_NOT_ELIGIBLE_FOR_MAJORITY_TRANSITION",
    );

    const refreezeRej = await callHttp("POST", "/v1/rituals/b24/majority-transitions", {
      token: TOKENS.childTurned18,
      idem: "idem_pg_b24_refreeze_rej",
      body: { participantId: "p_pg_child", reachedMajorityAt: clock().toISOString() },
    });
    assert.equal(refreezeRej.status, 409);
    assert.equal(
      refreezeRej.json.error.details?.reasonCode,
      "ADULT_MAJORITY_ALREADY_RECONFIRMED",
    );

    // P0-3 & P1-3: Direct B04 minor->adult promotion without prior majority-transitions call + colon-containing ritualId 1-click unsubscribe
    await seedMinor("p_pg_child_auto", OWNER_ID, "auth_pg_child_auto_1");
    const colonRitRes = await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      idem: "idem_pg_b24_colon_rit",
      body: {
        ritualId: "ritual:pg:colon:1",
        title: "冒号标识符成长仪式",
        theme: "birthday",
        scheduleSource: "user_selected",
        selectedMonth: 4,
        selectedDay: 12,
        participantIds: ["p_pg_owner", "p_pg_child_auto"],
        reminderChannels: ["email"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
      },
    });
    assert.equal(colonRitRes.status, 201);
    const colonUnsubToken = colonRitRes.json.data.oneClickUnsubscribeToken;

    const autoPromMut = {
      operation: "participant.register",
      tenantId: tenantA,
      participantId: "p_pg_child_auto",
      ownerActorId: CHILD18_ID,
      minorStatus: "adult",
      expiresAt: consentExp,
      expectedVersion: 1,
    };
    const autoPromEv = await registerEvidence(autoPromMut, "prom_child_auto");
    await runtime.registerParticipant(
      { ...svcSeeder, purpose: "age_transformation", operationId: `op-${autoPromEv}` },
      { ...autoPromMut, evidenceId: autoPromEv, idempotencyKey: "prom_pg_child_auto" },
    );

    const autoBlockedRefresh = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/ritual:pg:colon:1/refresh-jobs",
      {
        idem: "idem_pg_b24_auto_maj_block",
        body: {
          cycleYear: 2027,
          previousAssetId: "pg_auto_2026",
          currentAssetId: "pg_auto_2027",
          userReflectionNote: "温馨家庭回顾",
        },
      },
    );
    assert.equal(autoBlockedRefresh.status, 403);
    assert.equal(
      autoBlockedRefresh.json.error.details?.reasonCode,
      "ADULT_MAJORITY_RECONFIRMATION_REQUIRED",
    );

    await runtime.grantConsent(
      {
        actorId: CHILD18_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "annual_archive",
        requestId: "req-c-adult-child-auto",
      },
      {
        participantId: "p_pg_child_auto",
        grantorCapacity: "self",
        purpose: "annual_archive",
        scope: { resource: "privacy.subject:p_pg_child_auto", actions: ["process", "share"] },
        policyVersion: "2026-12",
        evidenceHash: sha256Of("adult-self-pg-child-auto"),
        expiresAt: consentExp,
        idempotencyKey: "c_adult_self_pg_child_auto",
      },
    );
    const directAutoReconf = await callHttp(
      "POST",
      "/v1/rituals/b24/majority-transitions/reconfirm",
      {
        token: TOKENS.childTurned18,
        idem: "idem_pg_b24_auto_reconf_ok",
        body: { participantId: "p_pg_child_auto", reconfirmDataAndWorks: true },
      },
    );
    assert.equal(directAutoReconf.status, 200);
    assert.equal(directAutoReconf.json.data.status, "adult_self_reconfirmed");

    const colonUnsubOk = await callHttp(
      "GET",
      `/v1/public/rituals/b24/unsubscribe?token=${encodeURIComponent(colonUnsubToken)}`,
      { omitAuth: true },
    );
    assert.equal(colonUnsubOk.status, 200);
    assert.equal(colonUnsubOk.json.data.ritualId, "ritual:pg:colon:1");

    // P0-2, P1-5 & P2-2: Cross-actor private B22/B11 hijack, group-photo consent smuggling, and manipulative deliverable title
    await runtime.createRecord(
      { ...svcSeeder, purpose: "future_self_narrative" },
      {
        collection: B22_NARRATIVES_COLLECTION,
        id: "pg_b22_spouse_private",
        processingPurpose: "future_self_narrative",
        ownerActorId: SPOUSE_ID,
        participantIds: [],
        data: {
          narrativeId: "pg_b22_spouse_private",
          ownerActorId: SPOUSE_ID,
          participantId: "p_pg_spouse",
          visibility: "private_owner_only",
          status: "active",
        },
        idempotencyKey: "seed_pg_b22_spouse_priv",
      },
    );
    const hijackB22Res = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_solo_unsub/deliverables",
      {
        idem: "idem_pg_b24_hijack_b22",
        body: {
          deliverableKind: "retirement_letter",
          title: "引用配偶私密叙事",
          referencedB22NarrativeId: "pg_b22_spouse_private",
        },
      },
    );
    assert.equal(hijackB22Res.status, 403);
    assert.equal(
      hijackB22Res.json.error.details?.reasonCode,
      "CROSS_USER_PRIVATE_B22_NARRATIVE_FORBIDDEN",
    );

    await runtime.createRecord(
      { ...svcSeeder, purpose: "family_library" },
      {
        collection: B11_ASSETS_COLLECTION,
        id: "pg_b11_spouse_only",
        processingPurpose: "family_library",
        ownerActorId: SPOUSE_ID,
        participantIds: [],
        data: {
          ownerActorId: SPOUSE_ID,
          participantIds: ["p_pg_spouse"],
          lifecycleState: "active",
        },
        idempotencyKey: "seed_pg_b11_spouse_only",
      },
    );
    const hijackB11Res = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_solo_unsub/refresh-jobs",
      {
        idem: "idem_pg_b24_hijack_b11",
        body: {
          cycleYear: 2027,
          previousAssetId: "pg_b11_spouse_only",
          currentAssetId: "pg_own_2027",
          userReflectionNote: "跨账号引用照片",
        },
      },
    );
    assert.equal(hijackB11Res.status, 403);
    assert.equal(
      hijackB11Res.json.error.details?.reasonCode,
      "CROSS_ACTOR_RESOURCE_REFERENCE_FORBIDDEN",
    );

    await runtime.createRecord(
      { ...svcSeeder, purpose: "family_library" },
      {
        collection: B11_ASSETS_COLLECTION,
        id: "pg_b11_group_with_unconsented",
        processingPurpose: "family_library",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: {
          ownerActorId: OWNER_ID,
          participantIds: ["p_pg_owner", "p_pg_unconsented_friend"],
          lifecycleState: "active",
        },
        idempotencyKey: "seed_pg_b11_group_unconsented",
      },
    );
    const groupSmuggleRes = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_solo_unsub/refresh-jobs",
      {
        idem: "idem_pg_b24_group_smuggle",
        body: {
          cycleYear: 2027,
          previousAssetId: "pg_b11_group_with_unconsented",
          currentAssetId: "pg_own_2027",
          userReflectionNote: "尝试夹带未授权合影朋友",
        },
      },
    );
    assert.equal(groupSmuggleRes.status, 403);

    const badTitleDeliv = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_solo_unsub/deliverables",
      {
        idem: "idem_pg_b24_bad_deliv_title",
        body: {
          deliverableKind: "family_yearbook",
          title: "Don't miss the future Family Yearbook",
        },
      },
    );
    assert.equal(badTitleDeliv.status, 422);

    // P2-3 & P1-1: Archive-only ritual, snooze, member shield, frequency cap, and subject-initiated estranged cutoff across tenant
    const archiveOnlyRit = await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      idem: "idem_pg_b24_archive_only_rit",
      body: {
        ritualId: "rit_pg_archive_only",
        title: "仅长期归档无提醒仪式",
        theme: "annual_review",
        scheduleSource: "user_selected",
        selectedMonth: 12,
        selectedDay: 31,
        participantIds: ["p_pg_owner"],
        reminderChannels: [],
        longTermArchiveOptIn: true,
        reminderOptIn: false,
      },
    });
    assert.equal(archiveOnlyRit.status, 201);
    const evalArchiveOnly = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_archive_only/evaluate-reminder",
      { idem: "idem_pg_b24_eval_arch_only", body: {} },
    );
    assert.equal(evalArchiveOnly.json.data.dispatched, false);

    await seedAdult("p_pg_friend_ctrl", SPOUSE_ID);
    await callHttp("POST", "/v1/rituals/b24/subscriptions", {
      idem: "idem_pg_b24_ctrl_matrix_rit",
      body: {
        ritualId: "rit_pg_ctrl_matrix",
        title: "提醒控制矩阵仪式",
        theme: "anniversary",
        scheduleSource: "user_selected",
        selectedMonth: 9,
        selectedDay: 9,
        utcOffsetMinutes: 480,
        participantIds: ["p_pg_owner", "p_pg_friend_ctrl"],
        reminderChannels: ["in_app"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
        frequency: "annual_once",
      },
    });
    await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_ctrl_matrix/reminder-controls",
      {
        idem: "idem_pg_b24_ctrl_snooze",
        body: { pausedUntilIso: new Date(clock().getTime() + 5 * 86_400_000).toISOString() },
      },
    );
    const pgSnoozeEval = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_ctrl_matrix/evaluate-reminder",
      { idem: "idem_pg_b24_eval_snooze", body: {} },
    );
    assert.ok(
      pgSnoozeEval.json.data.decision.suppressionReasons.includes(
        "REMINDER_SNOOZED_UNTIL_FUTURE_TIMESTAMP",
      ),
    );

    await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_ctrl_matrix/reminder-controls",
      {
        idem: "idem_pg_b24_ctrl_shield",
        body: { pausedUntilIso: null, mutedParticipantIds: ["p_pg_friend_ctrl"] },
      },
    );
    const pgShieldEval = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_ctrl_matrix/evaluate-reminder",
      { idem: "idem_pg_b24_eval_shield", body: {} },
    );
    assert.ok(
      pgShieldEval.json.data.decision.suppressionReasons.includes("MEMBER_LEVEL_SHIELD_ACTIVE"),
    );

    await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_ctrl_matrix/reminder-controls",
      {
        idem: "idem_pg_b24_ctrl_unshield",
        body: { mutedParticipantIds: [] },
      },
    );
    const pgFirstDisp = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_ctrl_matrix/evaluate-reminder",
      { idem: "idem_pg_b24_eval_disp_ok", body: {} },
    );
    assert.equal(pgFirstDisp.json.data.dispatched, true);
    currentMs += 60_000;
    const pgFreqCap = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_ctrl_matrix/evaluate-reminder",
      { idem: "idem_pg_b24_eval_freq_cap", body: {} },
    );
    assert.ok(
      pgFreqCap.json.data.decision.suppressionReasons.includes(
        "REMINDER_FREQUENCY_CAP_NOT_ELAPSED",
      ),
    );

    // Subject (SPOUSE_ID owning p_pg_friend_ctrl) sets estranged_immediate_cutoff -> halts OWNER_ID's ritual!
    const subjCutoffRes = await callHttp("POST", "/v1/rituals/b24/member-sensitivity", {
      token: TOKENS.spouseAdult,
      idem: "idem_pg_b24_subj_cutoff",
      body: {
        participantId: "p_pg_friend_ctrl",
        sensitivityMode: "estranged_immediate_cutoff",
      },
    });
    assert.equal(subjCutoffRes.status, 200);
    assert.equal(subjCutoffRes.json.data.subjectScopedPropagation, true);
    assert.ok(subjCutoffRes.json.data.affectedRitualIds.includes("rit_pg_ctrl_matrix"));

    // 8. Constraint 3 & B24-R05: Subscription expiry retains 100% of paid permanent works + Open-format archive export
    await runtime.createRecord(
      { ...svcSeeder, purpose: "family_library" },
      {
        collection: B11_ASSETS_COLLECTION,
        id: "pg_b11_paid_perm_book",
        processingPurpose: "family_library",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: {
          ownerActorId: OWNER_ID,
          participantIds: ["p_pg_owner"],
          displayTitle: "已购家庭实体相册永久数字母版",
          paidOrderStatus: "completed",
          lifecycleState: "active",
          contentSha256: sha256Of("pg-b11-paid-book"),
        },
        idempotencyKey: "seed_pg_b11_paid",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "family_library" },
      {
        collection: B11_ASSETS_COLLECTION,
        id: "pg_b11_paid_frozen_conflict",
        processingPurpose: "family_library",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: {
          ownerActorId: OWNER_ID,
          participantIds: ["p_pg_owner"],
          displayTitle: "存在删除冲突冻结的已购作品",
          paidOrderStatus: "paid",
          lifecycleState: "deletion_conflict_frozen",
          contentSha256: sha256Of("pg-b11-paid-frozen"),
        },
        idempotencyKey: "seed_pg_b11_paid_frozen",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "future_self_dialogue" },
      {
        collection: B23_SESSIONS_COLLECTION,
        id: "pg_b23_private_sess",
        processingPurpose: "future_self_dialogue",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: { sessionId: "pg_b23_private_sess", privateMarker: "NEVER_LEAK_B23_SESSION" },
        idempotencyKey: "seed_pg_b23_sess",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "future_self_dialogue" },
      {
        collection: B23_TURNS_COLLECTION,
        id: "pg_b23_private_turn",
        processingPurpose: "future_self_dialogue",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: { turnId: "pg_b23_private_turn", privateMarker: "NEVER_LEAK_B23_TURN" },
        idempotencyKey: "seed_pg_b23_turn",
      },
    );

    const expireDeleteRej = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/subscription-expiry",
      {
        idem: "idem_pg_b24_exp_del_rej",
        body: {
          subscriptionStatus: "expired",
          requestedDeletePaidPermanentIds: ["pg_deliv_yearbook_1"],
        },
      },
    );
    assert.equal(expireDeleteRej.status, 422);

    const expireOk = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main/subscription-expiry",
      {
        idem: "idem_pg_b24_exp_ok",
        body: { subscriptionStatus: "expired" },
      },
    );
    assert.equal(expireOk.status, 200);
    assert.equal(expireOk.json.data.paidPermanentWorksDeletedCount, 0);
    assert.ok(
      expireOk.json.data.paidPermanentDeliverablesRetainedIds.includes("pg_deliv_yearbook_1"),
    );
    assert.ok(
      expireOk.json.data.paidPermanentDeliverablesRetainedIds.includes("pg_b11_paid_perm_book"),
    );

    const preservedDeliv = await runtime.getRecord(
      svcSeeder,
      B24_DELIVERABLES_COLLECTION,
      "pg_deliv_yearbook_1",
    );
    assert.equal(preservedDeliv.deletedAt, null);

    // Configure legacy steward & export open-format BagIt + JSON-LD archive
    const legPlan = await callHttp("POST", "/v1/rituals/b24/legacy-closure-plan", {
      idem: "idem_pg_b24_legacy_plan",
      body: {
        legacyStewardActorId: STEWARD_ID,
        stewardDisplayName: "家庭长期档案继承联系人",
        stewardScope: "download_consented_open_archive_only",
        waitingPeriodDays: 30,
        closureDirective: "transfer_consented_works_to_steward_then_erase",
        consentedTransferableDeliverableIds: ["pg_deliv_yearbook_1"],
      },
    });
    assert.equal(legPlan.status, 201);

    const ownerArchive = await callHttp("POST", "/v1/rituals/b24/archive-exports", {
      idem: "idem_pg_b24_owner_archive",
      body: {},
    });
    assert.equal(ownerArchive.status, 201);
    assert.equal(
      ownerArchive.json.data.archivePackage.archiveFormatStandard,
      "ltm.open-family-archive.bagit-jsonld.v1",
    );
    assert.equal(ownerArchive.json.data.archivePackage.platformLockIn, false);
    assert.equal(
      ownerArchive.json.data.archivePackage.privateB23DialogueTranscriptsExcluded,
      true,
    );
    const archiveRaw = JSON.stringify(ownerArchive.json.data);
    assert.ok(!archiveRaw.includes("NEVER_LEAK_B23_SESSION"));
    assert.ok(!archiveRaw.includes("NEVER_LEAK_B23_TURN"));
    assert.ok(
      ownerArchive.json.data.archivePackage.excludedRevokedOrUnconfirmedItemIds.includes(
        "pg_b11_paid_frozen_conflict",
      ),
    );
    assert.ok(
      !ownerArchive.json.data.archivePackage.includedItems.some(
        (i) => i.itemId === "pg_b11_paid_frozen_conflict",
      ),
    );

    // P1-4: Upstream B21 open safety escalation / B19 dispute freeze blocks B24 annual refresh (422)
    await runtime.createRecord(
      { ...svcSeeder, purpose: "child_safeguarding" },
      {
        collection: B21_ESCALATIONS_COLLECTION,
        id: "pg_b21_esc_open_1",
        processingPurpose: "child_safeguarding",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: {
          escalationId: "pg_b21_esc_open_1",
          participantId: "p_pg_child_auto",
          status: "open",
        },
        idempotencyKey: "seed_pg_b21_esc_open",
      },
    );
    const b21FrozenRefresh = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/ritual:pg:colon:1/refresh-jobs",
      {
        idem: "idem_pg_b24_b21_frozen_ref",
        body: {
          cycleYear: 2028,
          previousAssetId: "pg_auto_2027",
          currentAssetId: "pg_auto_2028",
          userReflectionNote: "温馨家庭回顾",
        },
      },
    );
    assert.equal(b21FrozenRefresh.status, 422);
    assert.equal(
      b21FrozenRefresh.json.error.details?.reasonCode,
      "UPSTREAM_B21_OR_B19_SAFETY_FREEZE_ACTIVE",
    );

    await runtime.createRecord(
      { ...svcSeeder, purpose: "family_graph" },
      {
        collection: B19_FREEZES_COLLECTION,
        id: "pg_b19_freeze_open_1",
        processingPurpose: "family_graph",
        ownerActorId: OWNER_ID,
        participantIds: [],
        data: {
          freezeId: "pg_b19_freeze_open_1",
          targetParticipantId: "p_pg_friend_ctrl",
          status: "active_frozen",
          resolution: null,
        },
        idempotencyKey: "seed_pg_b19_freeze_open",
      },
    );
    const b19FrozenRefresh = await callHttp(
      "POST",
      "/v1/rituals/b24/subscriptions/rit_pg_ctrl_matrix/refresh-jobs",
      {
        idem: "idem_pg_b24_b19_frozen_ref",
        body: {
          cycleYear: 2028,
          previousAssetId: "pg_ctrl_2027",
          currentAssetId: "pg_ctrl_2028",
          userReflectionNote: "温馨家庭回顾",
        },
      },
    );
    assert.equal(b19FrozenRefresh.status, 422);
    assert.equal(
      b19FrozenRefresh.json.error.details?.reasonCode,
      "UPSTREAM_B21_OR_B19_SAFETY_FREEZE_ACTIVE",
    );

    const stewardArchive = await callHttp("POST", "/v1/rituals/b24/archive-exports", {
      token: TOKENS.legacySteward,
      idem: "idem_pg_b24_steward_archive",
      body: { ownerActorId: OWNER_ID },
    });
    assert.equal(stewardArchive.status, 201);
    assert.equal(stewardArchive.json.data.exportedByRole, "designated_legacy_steward");
    assert.deepEqual(
      stewardArchive.json.data.archivePackage.includedItems.map((i) => i.itemId),
      ["pg_deliv_yearbook_1"],
    );

    // 9. Collection & Outbox Fencing via /v1/commands & /v1/queries
    const cmdBypass1 = await callHttp("POST", "/v1/commands", {
      idem: "idem_pg_b24_fence_cmd_1",
      body: {
        command: "record.create",
        input: {
          collection: "rituals.b24-subscriptions",
          id: "forged_rit",
          data: {},
        },
      },
    });
    assert.equal(cmdBypass1.status, 403);

    const cmdBypass2 = await callHttp("POST", "/v1/commands", {
      idem: "idem_pg_b24_fence_cmd_2",
      body: {
        command: "record.create",
        input: {
          collection: "family.annual-rituals",
          id: "forged_legacy_rit",
          data: {},
        },
      },
    });
    assert.equal(cmdBypass2.status, 403);

    const queryBypass = await callHttp("POST", "/v1/queries", {
      body: {
        query: "record.list",
        input: { collection: "rituals.b24-tenant-secrets" },
      },
    });
    assert.equal(queryBypass.status, 403);

    const outboxList = await callHttp("POST", "/v1/queries", {
      body: { query: "outbox.list", input: { limit: 200 } },
    });
    assert.equal(outboxList.status, 200);
    assert.equal(
      outboxList.json.data.some((ev) => String(ev.aggregateType).startsWith("rituals.b24-")),
      false,
      "outbox.list must filter all server-managed rituals.b24-* events (including HMAC secrets and tokens)",
    );

    // 10. Tamper-evident Audit Chain Verification
    const auditChain = await runtime.verifyAuditChain(svcSeeder);
    assert.equal(auditChain.valid, true);
    const auditEntries = await runtime.listAudit(svcSeeder, 200);
    assert.equal(
      auditEntries.some((a) => String(a.action).startsWith("b24.")),
      true,
    );

    // 11. Legacy POST /v1/capabilities/B24 Compatibility + PG17 Pool Restart Durability
    await runtime.grantConsent(
      {
        actorId: OWNER_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "annual_archive",
        requestId: "req-leg-b24-owner",
      },
      {
        participantId: "p_pg_owner",
        grantorCapacity: "self",
        purpose: "annual_archive",
        scope: { resource: "family.annual-rituals:rit_legacy_b24_01", actions: ["process"] },
        policyVersion: "2026-12",
        evidenceHash: sha256Of("leg-b24-owner"),
        expiresAt: consentExp,
        idempotencyKey: "leg_b24_owner_consent",
      },
    );

    const futureDate = new Date(Date.now() + 90 * 86_400_000).toISOString();
    const legacyB24 = await callHttp("POST", "/v1/capabilities/B24", {
      idem: "idem_pg_legacy_b24",
      body: {
        ritualId: "rit_legacy_b24_01",
        participantIds: ["p_pg_owner"],
        scheduledAt: futureDate,
        scheduleSource: "user_selected",
        archivePolicyVersion: "ltm.archive.v1",
        longTermMemoryConsent: true,
        reminderConsent: true,
      },
    });
    assert.equal(legacyB24.status, 200);
    assert.equal(legacyB24.json.data.batchId, "B24");
    assert.equal(legacyB24.json.data.recordId, "rit_legacy_b24_01");

    // Restart HTTP server and reconnect fresh PG17 pool -> verify durable state survives!
    await closeServer(server);
    await runtime.close();
    runtime = await connectRuntime("ltm-b24-pg17-restarted");
    ({ server, baseUrl } = await startHttpServer(runtime));

    const getAfterRestart = await callHttp(
      "GET",
      "/v1/rituals/b24/subscriptions/rit_pg_family_main",
    );
    assert.equal(getAfterRestart.status, 200);
    assert.equal(getAfterRestart.json.data.subscriptionStatus, "expired");
    assert.equal(getAfterRestart.json.data.paused, true);
  },
);
