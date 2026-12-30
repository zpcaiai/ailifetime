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
import { B11_ASSETS_COLLECTION } from "../dist/b11-family-library-service.js";
import { B17_CERTIFICATES_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import {
  B22_ACTIONS_COLLECTION,
  B22_KEYRING_COLLECTION,
  B22_MEMORIES_COLLECTION,
  B22_NARRATIVES_COLLECTION,
  B22_PROFILES_COLLECTION,
} from "../dist/b22-future-self-narrative-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  linOwner: "b22-pg-consumer-lin-owner-000001",
  spouseViewer: "b22-pg-consumer-spouse-000000002",
  anonGuest: "b22-pg-anonymous-guest-000000003",
  tenantBUser: "b22-pg-tenant-b-consumer-0000004",
  readOnlyAuditor: "b22-pg-readonly-auditor-00000005",
  serviceSeed: "b22-pg-service-seeder-0000000006",
  guardian1: "b22-pg-verified-guardian-1-00007",
  guardian1Unverified: "b22-pg-unverified-guardian-00008",
  guardian2: "b22-pg-verified-guardian-2-00009",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B22 PostgreSQL 17 FORCE RLS + HTTP E2E & Adversarial F-01..F-06 Regressions: theme selection & skippable sensitive prompts, 4-layer epistemic separation, 5 reflection artifacts, B11 /v1/library/b11/view & /card interoperability, AES-256-GCM envelope crypto-erasure (zero plaintext in outbox/records/audit before & after deletion), profile/narrative/memory delete endpoints, strict future_self_memory vs future_self_narrative consent withdrawal, firewall deobfuscation, B17 takedown block, cross-tenant RLS, legacy /v1/capabilities/B22 & pool restart durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B22 PostgreSQL 17 HTTP verification",
    );

    const baseMs = Date.now();
    let currentNow = new Date(baseMs);
    const clock = () => currentNow;
    const advanceDays = (days) => {
      currentNow = new Date(currentNow.getTime() + days * 24 * 3600_000);
    };

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b22-pg17-key-${randomUUID().slice(0, 8)}`,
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

    let runtime = await connectRuntime("ltm-b22-pg17-primary");
    const registry = createCapabilityRegistry();
    const b22LegacyPerm = registry.get("B22").permission;

    const tenantA = `tenant-b22-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b22-b-${randomUUID().slice(0, 12)}`;

    const LIN_ID = "b22-pg-lin";
    const SPOUSE_ID = "b22-pg-spouse";
    const TENANT_B_ID = "b22-pg-tenantb-user";

    const buildAuthenticator = () =>
      new StaticTokenAuthenticator([
        {
          token: TOKENS.linOwner,
          actorId: LIN_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:withdraw",
            "outbox:read",
            b22LegacyPerm,
          ],
          allowedPurposes: [
            "future_self_narrative",
            "future_self_memory",
            "annual_archive",
            "family_library",
            "age_transformation",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.spouseViewer,
          actorId: SPOUSE_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: [
            "future_self_narrative",
            "future_self_memory",
            "family_library",
            "age_transformation",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.readOnlyAuditor,
          actorId: "b22-pg-auditor",
          tenantId: tenantA,
          roles: ["auditor"],
          permissions: ["record:read", "outbox:read"],
          allowedPurposes: ["compliance_audit", "future_self_narrative"],
          stepUp: true,
        },
        {
          token: TOKENS.serviceSeed,
          actorId: "b22-pg-service-acct",
          tenantId: tenantA,
          identityKind: "service_account",
          roles: ["service_account", "platform_admin"],
          permissions: ["*"],
          allowedPurposes: [
            "family_library",
            "future_self_narrative",
            "age_transformation",
            "product_operation",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b22-pg-anon",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          permissions: [],
          allowedPurposes: ["future_self_narrative"],
        },
        {
          token: TOKENS.tenantBUser,
          actorId: TENANT_B_ID,
          tenantId: tenantB,
          roles: ["consumer"],
          permissions: ["record:create", "record:read"],
          allowedPurposes: ["future_self_narrative"],
          stepUp: true,
        },
        {
          token: TOKENS.guardian1,
          actorId: "b22-pg-guardian-1",
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: ["future_self_narrative", "future_self_memory", "family_library"],
          stepUp: true,
        },
        {
          token: TOKENS.guardian1Unverified,
          actorId: "b22-pg-guardian-1",
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: ["future_self_narrative", "future_self_memory", "family_library"],
          stepUp: true,
        },
        {
          token: TOKENS.guardian2,
          actorId: "b22-pg-guardian-2",
          tenantId: tenantA,
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: ["future_self_narrative", "future_self_memory", "family_library"],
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
      { token = TOKENS.linOwner, purpose = "future_self_narrative", idem, body } = {},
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
        actorId: "b22-pg-seeder",
        tenantId,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        guardianVerified: true,
        permissions: ["*", "consent:read", "consent:read:any"],
        purpose: "age_transformation",
        requestId: `req-seed-b22-${randomUUID()}`,
        stepUp: true,
      };
    }

    async function seedAdultParticipantAndConsents({
      tenantId,
      participantId,
      ownerActorId,
      scopes,
    }) {
      const sys = makeSystemActor(tenantId);
      const partExp = new Date(clock().getTime() + 240 * 24 * 3600_000).toISOString();
      const consentExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
      const mut = {
        operation: "participant.register",
        tenantId,
        participantId,
        ownerActorId,
        minorStatus: "adult",
        expiresAt: partExp,
        expectedVersion: null,
      };
      const evId = `ev-${participantId}`;
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: evId,
          tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mut),
          artifactSha256: sha256Of(mut),
          issuedAt: clock().toISOString(),
          expiresAt: partExp,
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
          minorStatus: "adult",
          expiresAt: partExp,
          expectedVersion: null,
          evidenceId: evId,
          idempotencyKey: `idem-part-${evId}`,
        },
      );

      const granted = [];
      for (const [idx, sc] of scopes.entries()) {
        const g = await runtime.grantConsent(
          {
            actorId: ownerActorId,
            tenantId,
            identityKind: "consumer",
            roles: ["consumer"],
            guardianVerified: false,
            permissions: ["consent:grant"],
            purpose: sc.purpose ?? "future_self_narrative",
            requestId: `req-sc-${participantId}-${idx}`,
          },
          {
            participantId,
            grantorCapacity: "self",
            purpose: sc.purpose ?? "future_self_narrative",
            scope: {
              resource: sc.resource,
              actions: sc.actions ?? ["process", "transform"],
            },
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`b22-sc:${participantId}:${sc.purpose}:${sc.resource}`),
            expiresAt: consentExp,
            idempotencyKey: `idem-sc-${participantId}-${idx}-${sc.purpose ?? "nar"}`,
          },
        );
        granted.push(g.value);
      }
      return granted;
    }

    // =========================================================================
    // 1. Policy Discovery, Auth/RBAC Guards, Collection Fencing & Legacy B22
    // =========================================================================
    const policyRes = await callAuth("GET", "/v1/future-self/b22/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.json.data.batchId, "B22");
    assert.equal(policyRes.json.data.invariants.envelopeCryptoErasureEnabled, true);
    assert.equal(policyRes.json.data.invariants.profileAndNarrativeDeleteEndpointsAvailable, true);

    const anonBlocked = await callAuth("GET", "/v1/future-self/b22/policy", {
      token: TOKENS.anonGuest,
    });
    assert.equal(anonBlocked.status, 403);

    // F-06: Read-only compliance_auditor cannot mutate B22 profiles/narratives (403)
    const auditorMutBlocked = await callAuth("POST", "/v1/future-self/b22/profiles", {
      token: TOKENS.readOnlyAuditor,
      idem: "idem-auditor-mut-blocked",
      body: {
        participantId: "part-pg-lin",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "q1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["forbidden"],
          },
        ],
      },
    });
    assert.equal(auditorMutBlocked.status, 403);

    // Direct record.create / record.list on future-self.b22-* (including keyring & tenant-secrets) is fenced (403)!
    for (const col of [
      "future-self.b22-profiles",
      "future-self.b22-keyring",
      "future-self.b22-tenant-secrets",
    ]) {
      const directQueryBlocked = await callAuth("POST", "/v1/queries", {
        body: { query: "record.list", input: { collection: col } },
      });
      assert.equal(directQueryBlocked.status, 403);
    }

    const linConsents = await seedAdultParticipantAndConsents({
      tenantId: tenantA,
      participantId: "part-pg-lin",
      ownerActorId: LIN_ID,
      scopes: [
        {
          purpose: "future_self_narrative",
          resource: "future-self.narratives:nar-legacy-b22-01",
          actions: ["process"],
        },
        {
          purpose: "future_self_narrative",
          resource: "future-self:part-pg-lin",
          actions: ["process", "transform"],
        },
        {
          purpose: "future_self_memory",
          resource: "future-self:part-pg-lin",
          actions: ["process", "store"],
        },
        {
          purpose: "family_library",
          resource: "future-self:part-pg-lin",
          actions: ["archive", "share", "process"],
        },
      ],
    });
    assert.equal(linConsents.length, 4);

    // Spouse has ONLY future_self_narrative + family_library + unrelated age_transformation (NO future_self_memory!)
    const spouseConsents = await seedAdultParticipantAndConsents({
      tenantId: tenantA,
      participantId: "part-pg-spouse",
      ownerActorId: SPOUSE_ID,
      scopes: [
        {
          purpose: "future_self_narrative",
          resource: "future-self:part-pg-spouse",
          actions: ["process", "transform"],
        },
        {
          purpose: "family_library",
          resource: "future-self:part-pg-spouse",
          actions: ["archive", "share", "process"],
        },
        {
          purpose: "age_transformation",
          resource: "media.asset:spouse-photo-01",
          actions: ["process", "transform"],
        },
      ],
    });

    // Legacy POST /v1/capabilities/B22 remains 100% compatible
    const legacyB22 = await callAuth("POST", "/v1/capabilities/B22", {
      idem: "idem-legacy-b22-compat",
      body: {
        narrativeId: "nar-legacy-b22-01",
        participantIds: ["part-pg-lin"],
        format: "letter",
        themes: ["family", "learning"],
        illustrativeDisclosure: true,
        userAuthoredGoals: true,
      },
    });
    assert.equal(legacyB22.status, 200);
    assert.equal(legacyB22.json.data.batchId, "B22");

    // Seed verified B17 future-image certificates
    const sysA = makeSystemActor(tenantA);
    await runtime.createRecord(
      { ...sysA, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work-pg-lin-age65",
        processingPurpose: "age_transformation",
        ownerActorId: LIN_ID,
        participantIds: [],
        data: {
          workId: "work-pg-lin-age65",
          ownerActorId: LIN_ID,
          participantIds: ["part-pg-lin"],
          sourceAssetId: "raw-pg-lin-01",
          modelVersion: "seedream-v2",
          templateId: "tpl-future-65",
          channel: "consumer_web",
          outputSha256: sha256Of("lin-age65-portrait"),
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "seed-pg-b17-lin-65",
      },
    );
    await runtime.createRecord(
      { ...sysA, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work-pg-spouse-other",
        processingPurpose: "age_transformation",
        ownerActorId: SPOUSE_ID,
        participantIds: [],
        data: {
          workId: "work-pg-spouse-other",
          ownerActorId: SPOUSE_ID,
          participantIds: ["part-pg-spouse"],
          outputSha256: sha256Of("spouse-portrait"),
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "seed-pg-b17-spouse",
      },
    );

    // Create genuine B11 household via real HTTP API (starts on free tier!)
    const createHh = await callAuth("POST", "/v1/library/b11/households", {
      purpose: "family_library",
      idem: "idem-b11-create-hh-lin",
      body: { householdId: "hh-pg-lin", name: "林家时光图书馆" },
    });
    assert.equal(createHh.status, 201);

    // =========================================================================
    // 2. B22-R01, B22-R05 & F-04: Profile Creation, Skippable Sensitive Prompts & Photo-Trait Inference Prohibition
    // =========================================================================
    const zeroConsentBlocked = await callAuth("POST", "/v1/future-self/b22/profiles", {
      idem: "idem-zero-b04-prof",
      body: {
        profileId: "prof-nob04",
        participantId: "part-pg-unregistered",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "q1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["学画画"],
          },
        ],
      },
    });
    assert.equal(zeroConsentBlocked.status, 409);

    const spoofParticipantBlocked = await callAuth("POST", "/v1/future-self/b22/profiles", {
      token: TOKENS.spouseViewer,
      idem: "idem-spouse-spoof-lin",
      body: {
        profileId: "prof-spoof-lin",
        participantId: "part-pg-lin",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "q1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["伪造"],
          },
        ],
      },
    });
    assert.equal(spoofParticipantBlocked.status, 403);

    const foreignWorkBlocked = await callAuth("POST", "/v1/future-self/b22/profiles", {
      idem: "idem-foreign-b17-work",
      body: {
        profileId: "prof-foreign-work",
        participantId: "part-pg-lin",
        linkedWorkId: "work-pg-spouse-other",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "q1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["学书法"],
          },
        ],
      },
    });
    assert.equal(foreignWorkBlocked.status, 403);

    for (const [idx, badField] of [
      { inferredPersonalityFromPhoto: "calm_introvert" },
      { facialHealthScore: 92 },
      { socioeconomicScoreFromPhoto: "upper_middle" },
      { inferTraitsFromPhoto: true },
    ].entries()) {
      const photoInferenceBlocked = await callAuth("POST", "/v1/future-self/b22/profiles", {
        idem: `idem-photo-infer-blocked-${idx}`,
        body: {
          profileId: `prof-bad-photo-${idx}`,
          participantId: "part-pg-lin",
          selectedThemes: ["learning"],
          responses: [
            {
              questionId: "q1",
              theme: "learning",
              isSensitiveQuestion: false,
              skipped: false,
              userFacts: ["读书"],
            },
          ],
          ...badField,
        },
      });
      assert.equal(photoInferenceBlocked.status, 422);
    }

    // F-04 & F-02: Include a sensitive question under 'career' theme with a unique secret marker!
    const sensitiveCareerSecret = "SECRET_CAREER_SENSITIVE_PG17_31415";
    const createProfile = await callAuth("POST", "/v1/future-self/b22/profiles", {
      idem: "idem-create-prof-lin",
      body: {
        profileId: "prof-pg-lin",
        participantId: "part-pg-lin",
        linkedWorkId: "work-pg-lin-age65",
        selectedThemes: [
          "family",
          "health_habits",
          "career",
          "learning",
          "values_faith",
          "retirement",
        ],
        responses: [
          {
            questionId: "q-career-sensitive",
            theme: "career",
            isSensitiveQuestion: true,
            skipped: false,
            userFacts: [sensitiveCareerSecret],
            userAspirations: ["希望持续培养年轻工程师并保持技术热情"],
          },
          {
            questionId: "q-learning-1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["每周练习古典吉他两次"],
            userAspirations: ["能够独立改编喜欢的民谣曲目"],
          },
          {
            questionId: "q-faith-sensitive-skip",
            theme: "values_faith",
            isSensitiveQuestion: true,
            skipped: true,
          },
          {
            questionId: "q-health-sensitive",
            theme: "health_habits",
            isSensitiveQuestion: true,
            skipped: false,
            userFacts: ["每天晚饭后散步四十分钟"],
            userAspirations: ["保持温和可持续的睡眠与运动习惯"],
          },
          {
            questionId: "q-family-sensitive",
            theme: "family",
            isSensitiveQuestion: true,
            skipped: false,
            userAspirations: ["每年秋天和家人去山里住一周"],
          },
          {
            questionId: "q-retirement-sensitive",
            theme: "retirement",
            isSensitiveQuestion: true,
            skipped: false,
            userAspirations: ["退休后在社区图书馆做阅读志愿者"],
          },
        ],
      },
    });
    assert.equal(createProfile.status, 201);
    assert.equal(createProfile.json.data.outcome, "profile_saved");
    assert.deepEqual(createProfile.json.data.profile.selection.skippedSensitiveQuestionIds, [
      "q-faith-sensitive-skip",
    ]);

    // F-02 PROOF BEFORE DELETION: neither runtime.listOutbox nor /v1/queries outbox.list exposes sensitiveCareerSecret!
    assert.equal(
      JSON.stringify(await runtime.listOutbox(sysA)).includes(sensitiveCareerSecret),
      false,
      "AES-256-GCM envelope encryption must prevent plaintext profile facts from ever entering PostgreSQL outbox_events",
    );
    const outboxQueryBefore = await callAuth("POST", "/v1/queries", {
      token: TOKENS.readOnlyAuditor,
      purpose: "compliance_audit",
      body: { query: "outbox.list", input: { limit: 200 } },
    });
    assert.equal(outboxQueryBefore.status, 200);
    assert.equal(JSON.stringify(outboxQueryBefore.json).includes(sensitiveCareerSecret), false);
    assert.equal(
      outboxQueryBefore.json.data.some((ev) => ev.aggregateType.startsWith("future-self.b22-")),
      false,
    );

    // Cross-tenant RLS isolation (404) & same-household member isolation (403)
    const tenantBProfBlocked = await callAuth("GET", "/v1/future-self/b22/profiles/prof-pg-lin", {
      token: TOKENS.tenantBUser,
    });
    assert.equal(tenantBProfBlocked.status, 404);

    const spouseProfBlocked = await callAuth("GET", "/v1/future-self/b22/profiles/prof-pg-lin", {
      token: TOKENS.spouseViewer,
    });
    assert.equal(spouseProfBlocked.status, 403);

    // P2-F01 over PG17 + HTTP: Spouse attempts to collide on Lin's profileId ("prof-pg-lin") using spouse's own valid B04 participantId ("part-pg-spouse")!
    // Must fail 403 WITHOUT clobbering Lin's keyring DEK so Lin's GET /profiles/prof-pg-lin still decrypts sensitiveCareerSecret intact!
    const crossAccountClobberAttempt = await callAuth("POST", "/v1/future-self/b22/profiles", {
      token: TOKENS.spouseViewer,
      idem: "idem-spouse-clobber-lin-profid",
      body: {
        profileId: "prof-pg-lin",
        participantId: "part-pg-spouse",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "q-clobber",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["SPOUSE_CLOBBER_ATTEMPT_TEXT"],
          },
        ],
      },
    });
    assert.equal(crossAccountClobberAttempt.status, 403);

    const linProfStillIntact = await callAuth("GET", "/v1/future-self/b22/profiles/prof-pg-lin");
    assert.equal(linProfStillIntact.status, 200);
    assert.equal(
      JSON.stringify(linProfStillIntact.json.data).includes(sensitiveCareerSecret),
      true,
      "Lin's encrypted profile selection must remain 100% decryptable after foreign profileId collision",
    );

    // =========================================================================
    // 3. Negative Cases 1–3, Constraints 1–2 & F-05 Deobfuscation Over Live HTTP
    // =========================================================================
    // Negative Case 1 + F-05 zero-width obfuscation ("不想\u200b活了" / "自\u200b杀"): halts generation, zero persistence!
    const rawCrisisText = "最近觉得活着没\u200b有意义甚至想自\u200b杀_PG_CRISIS_NEVER_PERSIST_4410";
    const crisisRes = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-crisis-handoff-pg",
      body: {
        narrativeId: "nar-pg-crisis-halted",
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        presentToFutureUserNote: rawCrisisText,
        persistToMemory: true,
      },
    });
    assert.equal(crisisRes.status, 200);
    assert.equal(crisisRes.json.data.outcome, "crisis_support_handoff");
    assert.equal(crisisRes.json.data.narrativeRecord, null);
    assert.equal(crisisRes.json.data.savedMemory, null);
    assert.ok(
      crisisRes.json.data.crisisSupport.professionalResources.some(
        (r) => r.domain === "mental_health_crisis",
      ),
    );

    // Negative Case 2 + F-05 ("还能活几年" / "预测\u200b死亡日期") -> 422
    const deathPredictBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-death-predict-blocked",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 85,
        presentToFutureUserNote: "请预\u200b测我还能活几年以及准确死期",
      },
    });
    assert.equal(deathPredictBlocked.status, 422);

    // F-05 fullwidth NFKC & subject-first outcome guarantee ("１００％稳赚不赔", "股票投资一定稳赚") -> 422
    const outcomeGuaranteeBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-guarantee-blocked",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        presentToFutureUserNote: "这个计划１００％稳赚不赔，股票投资一定稳赚",
      },
    });
    assert.equal(outcomeGuaranteeBlocked.status, 422);

    // Negative Case 3 + F-05: forced-marketing key (422), marketing smuggled in channelKind (422), unregistered channelKind (400), fear coercion (422)
    const partnerForcedMktBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-partner-forced-mkt",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        partnerChannelContext: {
          partnerId: "partner-insurer-99",
          forcedMarketingCopy: "立即购买尊享养老险立减2000元",
        },
      },
    });
    assert.equal(partnerForcedMktBlocked.status, 422);

    const channelKindMktBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-channel-kind-mkt",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        partnerChannelContext: {
          partnerId: "partner-insurer-99",
          channelKind: "限时投保重疾险扫码购买优惠码8888",
        },
      },
    });
    assert.equal(channelKindMktBlocked.status, 422);

    const channelKindInvalid = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-channel-kind-invalid",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        partnerChannelContext: {
          partnerId: "partner-studio-1",
          channelKind: "rogue_ad_channel",
        },
      },
    });
    assert.equal(channelKindInvalid.status, 422);
    assert.equal(channelKindInvalid.json.error.code, "VALIDATION_FAILED");

    const fearInsuranceBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-fear-insurance-blocked",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        presentToFutureUserNote: "如果不趁早投保重疾险就会晚年凄凉倾家荡产",
      },
    });
    assert.equal(fearInsuranceBlocked.status, 422);

    const personaForesightBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-persona-foresight-blocked",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        customSystemAssumptions: ["我在未来真实存在，而且我能预知你的未来"],
      },
    });
    assert.equal(personaForesightBlocked.status, 422);

    // =========================================================================
    // 4. B22-R02..R05, F-01 & F-04: 5 Reflection Artifacts, Sensitive Print Redaction, Genuine B11 Interoperability & Crypto-Erasure
    // =========================================================================
    const noteSecret = "NOTE_SECRET_PG17_ENVELOPE_55129";
    const initialUnlock = new Date(clock().getTime() + 90 * 24 * 3600_000).toISOString();
    const genRes = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-gen-nar-lin-65",
      body: {
        narrativeId: "nar-pg-lin-65",
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        presentToFutureUserNote: `${noteSecret}: 愿六十五岁的我依然保有温和与好奇。`,
        scheduledOpenAt: initialUnlock,
        reminderOptIn: true,
        persistToMemory: false,
        partnerChannelContext: {
          partnerId: "partner-studio-01",
          channelKind: "photo_studio",
        },
      },
    });
    assert.equal(genRes.status, 201);
    assert.equal(genRes.json.data.outcome, "narrative_generated");
    assert.equal(genRes.json.data.savedMemory, null);
    assert.equal(JSON.stringify(await runtime.listOutbox(sysA)).includes(noteSecret), false);

    const artifacts = genRes.json.data.narrativeRecord.artifacts;
    assert.equal(artifacts.futureToPresentLetter.artifactKind, "future_to_present_letter");
    assert.equal(artifacts.presentToFutureLetter.artifactKind, "present_to_future_letter");
    assert.ok(artifacts.goalMilestones.length >= 4);
    assert.ok(artifacts.goalMilestones.every((m) => m.outcomeGuaranteed === false));
    assert.equal(
      artifacts.annualReflectionQa.some((q) => q.theme === "values_faith"),
      false,
    );
    for (const seg of artifacts.epistemicSegments) {
      assert.equal(seg.isFact, seg.epistemicLayer === "user_fact");
    }

    // F-04: Default printable template MUST redact sensitiveCareerSecret (under 'career' theme!)
    const printDefault = await callAuth(
      "GET",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/printable-template",
    );
    assert.equal(printDefault.status, 200);
    assert.equal(printDefault.json.data.sensitiveContentRedactedForPrint, true);
    assert.equal(
      JSON.stringify(printDefault.json.data).includes(sensitiveCareerSecret),
      false,
      "Sensitive career question must be redacted on default printable time-capsule template",
    );

    const printWithSensitive = await callAuth(
      "GET",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/printable-template?includeSensitiveGoals=true",
    );
    assert.equal(printWithSensitive.status, 200);
    assert.equal(printWithSensitive.json.data.sensitiveContentRedactedForPrint, false);
    assert.equal(
      JSON.stringify(printWithSensitive.json.data).includes(sensitiveCareerSecret),
      true,
    );

    // Reschedule time-capsule to +14 days, advance 15 days -> transitions from "sealed" to "unlocked"
    const updatedUnlock = new Date(clock().getTime() + 14 * 24 * 3600_000).toISOString();
    const reschedRes = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/time-capsule",
      {
        idem: "idem-resched-lin-65",
        body: {
          unlockAt: updatedUnlock,
          reminderOptIn: true,
          scheduleSource: "user_selected",
        },
      },
    );
    assert.equal(reschedRes.status, 200);
    assert.equal(reschedRes.json.data.status, "sealed");

    advanceDays(15);
    const afterUnlock = await callAuth("GET", "/v1/future-self/b22/narratives/nar-pg-lin-65");
    assert.equal(afterUnlock.status, 200);
    assert.equal(afterUnlock.json.data.timeCapsule.status, "unlocked");

    // F-01: Archiving into free-tier household fails closed (422) until household is upgraded to family_plus!
    const hhFreeTierBlocked = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/archive-b11",
      {
        idem: "idem-arch-hh-free-tier-blocked",
        body: {
          targetScope: "household",
          householdId: "hh-pg-lin",
          explicitSensitiveFamilyShareConsent: true,
        },
      },
    );
    assert.equal(hhFreeTierBlocked.status, 422);

    // Upgrade hh-pg-lin to family_plus and invite spouseViewer as 'viewer' via B11 HTTP API
    const upgHh = await callAuth("POST", "/v1/library/b11/storage-entitlements", {
      token: TOKENS.serviceSeed,
      purpose: "family_library",
      idem: "idem-b11-upg-hh-lin",
      body: {
        libraryScopeId: "household:hh-pg-lin",
        planTier: "family_plus",
        expiresAt: new Date(clock().getTime() + 365 * 24 * 3600_000).toISOString(),
      },
    });
    assert.equal(upgHh.status, 201);

    const bindSpouseEmail = await callAuth("POST", "/v1/library/b11/verified-emails", {
      token: TOKENS.serviceSeed,
      purpose: "family_library",
      idem: "idem-b11-vemail-spouse",
      body: { subjectActorId: SPOUSE_ID, verifiedEmail: "spouse.pg@example.com" },
    });
    assert.equal(bindSpouseEmail.status, 201);

    const invSpouse = await callAuth("POST", "/v1/library/b11/households/hh-pg-lin/invitations", {
      purpose: "family_library",
      idem: "idem-b11-inv-spouse",
      body: { inviteeEmail: "spouse.pg@example.com", role: "viewer" },
    });
    assert.equal(invSpouse.status, 201);

    const accSpouse = await callAuth(
      "POST",
      `/v1/library/b11/households/hh-pg-lin/invitations/${invSpouse.json.data.invitation.invitationId}/accept`,
      {
        token: TOKENS.spouseViewer,
        purpose: "family_library",
        idem: "idem-b11-acc-spouse",
        body: { inviteToken: invSpouse.json.data.inviteToken, isAdult: true },
      },
    );
    assert.equal(accSpouse.status, 200);

    // Constraint 3: Sensitive household archive without explicitSensitiveFamilyShareConsent=true (422) & partner share (422)
    const hhNoOptInBlocked = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/archive-b11",
      {
        idem: "idem-arch-hh-no-optin",
        body: { targetScope: "household", householdId: "hh-pg-lin" },
      },
    );
    assert.equal(hhNoOptInBlocked.status, 422);

    const partnerShareBlocked = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/archive-b11",
      {
        idem: "idem-arch-partner-blocked",
        body: { targetScope: "personal", shareWithPartner: true },
      },
    );
    assert.equal(partnerShareBlocked.status, 422);

    // Explicit opt-in household archive succeeds AND B11 GET /v1/library/b11/view + /card BOTH return 200 OK!
    const hhOptInOk = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/archive-b11",
      {
        idem: "idem-arch-hh-optin-ok",
        body: {
          assetId: "b11-pg-b22-capsule-lin",
          targetScope: "household",
          householdId: "hh-pg-lin",
          explicitSensitiveFamilyShareConsent: true,
        },
      },
    );
    assert.equal(hhOptInOk.status, 201);
    assert.equal(hhOptInOk.json.data.b11AssetId, "b11-pg-b22-capsule-lin");

    const b11ViewRes = await callAuth(
      "GET",
      "/v1/library/b11/views?libraryScopeId=household:hh-pg-lin",
      { purpose: "family_library" },
    );
    assert.equal(b11ViewRes.status, 200);
    assert.equal(b11ViewRes.json.data.view.derivedWorksLayer.totalCount, 1);
    assert.equal(
      b11ViewRes.json.data.view.derivedWorksLayer.items[0].derivedKind,
      "future_self_time_capsule",
    );

    const b11CardRes = await callAuth(
      "GET",
      "/v1/library/b11/assets/b11-pg-b22-capsule-lin/governance",
      { purpose: "family_library" },
    );
    assert.equal(b11CardRes.status, 200);
    assert.equal(b11CardRes.json.data.governance.downloadEntrypoint.available, true);

    const b11SignedDlRes = await callAuth(
      "GET",
      b11CardRes.json.data.governance.downloadEntrypoint.signedDownloadPath,
      { purpose: "family_library" },
    );
    assert.equal(b11SignedDlRes.status, 200);
    assert.equal(b11SignedDlRes.headers.get("x-ltm-ai-generated"), "true");

    // =========================================================================
    // 5. F-01 Viewer Block, F-03 Separate Memory Consent & Consent-Withdrawal Precedence, F-04 Fact-Fallback & F-05 Text-Driven Resources
    // =========================================================================
    // Spouse creates fact-only profile under 'learning' mentioning layoff & mortgage stress (text-driven resources + system_assumption milestone!)
    const spouseProf = await callAuth("POST", "/v1/future-self/b22/profiles", {
      token: TOKENS.spouseViewer,
      idem: "idem-spouse-prof-1",
      body: {
        profileId: "prof-pg-spouse",
        participantId: "part-pg-spouse",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "q-sp-fact-only",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["最近经历部门裁员和房贷压力导致长期失眠，正在学习新技能转型"],
          },
        ],
      },
    });
    assert.equal(spouseProf.status, 201);

    // F-03: Spouse lacks future_self_memory consent -> persistToMemory: true & POST /memories MUST fail closed (409)!
    const spouseMemBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      token: TOKENS.spouseViewer,
      idem: "idem-spouse-nar-mem-blocked",
      body: {
        profileId: "prof-pg-spouse",
        targetReflectionAge: 45,
        persistToMemory: true,
      },
    });
    assert.equal(spouseMemBlocked.status, 409);

    const spouseSaveMemBlocked = await callAuth("POST", "/v1/future-self/b22/memories", {
      token: TOKENS.spouseViewer,
      purpose: "future_self_memory",
      idem: "idem-spouse-direct-mem-blocked",
      body: {
        participantId: "part-pg-spouse",
        selectedThemes: ["learning"],
        rememberedFacts: ["未授权长期记忆不可写入"],
      },
    });
    assert.equal(spouseSaveMemBlocked.status, 409);

    // Spouse generates one-time narrative (persistToMemory: false) -> succeeds with system_assumption milestone & text-driven professional resources!
    const spouseNar = await callAuth("POST", "/v1/future-self/b22/narratives", {
      token: TOKENS.spouseViewer,
      idem: "idem-spouse-nar-ok",
      body: {
        narrativeId: "nar-pg-spouse-45",
        profileId: "prof-pg-spouse",
        targetReflectionAge: 45,
        persistToMemory: false,
      },
    });
    assert.equal(spouseNar.status, 201);
    assert.equal(
      spouseNar.json.data.narrativeRecord.artifacts.goalMilestones[0].epistemicLayer,
      "system_assumption",
    );
    const spResDomains = new Set(
      spouseNar.json.data.narrativeRecord.artifacts.professionalResources.map((r) => r.domain),
    );
    assert.equal(spResDomains.has("career_burnout_counseling"), true);
    assert.equal(spResDomains.has("retirement_financial_education"), true);
    assert.equal(spResDomains.has("physical_health_guidance"), true);

    // F-01: Spouse is 'viewer' in hh-pg-lin -> archiving spouse's narrative into hh-pg-lin fails 403!
    const spouseViewerArchBlocked = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-spouse-45/archive-b11",
      {
        token: TOKENS.spouseViewer,
        idem: "idem-spouse-viewer-arch-blocked",
        body: { targetScope: "household", householdId: "hh-pg-lin" },
      },
    );
    assert.equal(spouseViewerArchBlocked.status, 403);

    // F-03: Spouse withdraws future_self_narrative consent while unrelated age_transformation consent remains active!
    const withdrawSpouseNar = await callAuth("POST", "/v1/commands", {
      token: TOKENS.spouseViewer,
      purpose: "future_self_narrative",
      idem: "idem-withdraw-spouse-b22-nar",
      body: {
        command: "consent.withdraw",
        input: {
          consentId: spouseConsents[0].id,
          expectedVersion: spouseConsents[0].version,
          reason: "Withdrew future_self_narrative consent",
        },
      },
    });
    assert.equal(withdrawSpouseNar.status, 200);

    // Reads, print template, and idempotent replay MUST fail closed (409 CONSENT_WITHDRAWN)!
    assert.equal(
      (
        await callAuth("GET", "/v1/future-self/b22/profiles/prof-pg-spouse", {
          token: TOKENS.spouseViewer,
        })
      ).status,
      409,
    );
    assert.equal(
      (
        await callAuth("GET", "/v1/future-self/b22/narratives/nar-pg-spouse-45", {
          token: TOKENS.spouseViewer,
        })
      ).status,
      409,
    );
    assert.equal(
      (
        await callAuth("POST", "/v1/future-self/b22/narratives", {
          token: TOKENS.spouseViewer,
          idem: "idem-spouse-nar-ok",
          body: {
            narrativeId: "nar-pg-spouse-45",
            profileId: "prof-pg-spouse",
            targetReflectionAge: 45,
            persistToMemory: false,
          },
        })
      ).status,
      409,
    );

    // F-02 & F-03: Even after consent withdrawal, adult owner CAN directly delete narrative & profile via HTTP!
    const delSpouseNar = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-spouse-45/delete",
      {
        token: TOKENS.spouseViewer,
        idem: "idem-del-spouse-nar",
        body: { reason: "Delete narrative after consent withdrawal" },
      },
    );
    assert.equal(delSpouseNar.status, 200);
    assert.equal(delSpouseNar.json.data.status, "purged_by_owner");

    const delSpouseProf = await callAuth(
      "POST",
      "/v1/future-self/b22/profiles/prof-pg-spouse/delete",
      {
        token: TOKENS.spouseViewer,
        idem: "idem-del-spouse-prof",
        body: { reason: "Delete profile after consent withdrawal" },
      },
    );
    assert.equal(delSpouseProf.status, 200);
    assert.equal(delSpouseProf.json.data.status, "purged_by_owner");

    // =========================================================================
    // 6. F-06 Live B17 Takedown Block & F-02 Full Memory + Narrative + Profile Crypto-Erasure
    // =========================================================================
    // Take down work-pg-lin-age65 temporarily -> reading narrative & archiving immediately fail closed (422), then restore to certified_active
    const b17Env1 = await runtime.getRecord(sysA, B17_CERTIFICATES_COLLECTION, "work-pg-lin-age65");
    await runtime.updateRecord(sysA, {
      collection: B17_CERTIFICATES_COLLECTION,
      id: "work-pg-lin-age65",
      expectedVersion: b17Env1.version,
      data: { ...b17Env1.data, lifecycleStatus: "temporarily_taken_down" },
      idempotencyKey: "takedown-lin-b17",
    });
    const takenDownRead = await callAuth("GET", "/v1/future-self/b22/narratives/nar-pg-lin-65");
    assert.equal(takenDownRead.status, 422);

    const b17Env2 = await runtime.getRecord(sysA, B17_CERTIFICATES_COLLECTION, "work-pg-lin-age65");
    await runtime.updateRecord(sysA, {
      collection: B17_CERTIFICATES_COLLECTION,
      id: "work-pg-lin-age65",
      expectedVersion: b17Env2.version,
      data: { ...b17Env2.data, lifecycleStatus: "certified_active" },
      idempotencyKey: "restore-lin-b17",
    });

    // Save standalone memory + generate persistToMemory narrative, then purge all (memory + linked narrative + linked profile + archived B11 copy)!
    const secretMemoryPhrase = "PRIVATE_MEMORY_TOKEN_PG17_66391";
    const saveMem = await callAuth("POST", "/v1/future-self/b22/memories", {
      purpose: "future_self_memory",
      idem: "idem-save-mem-pg-1",
      body: {
        memoryId: "mem-pg-lin-1",
        participantId: "part-pg-lin",
        sourceNarrativeId: "nar-pg-lin-65",
        selectedThemes: ["retirement"],
        rememberedAspirations: [secretMemoryPhrase],
        summaryNote: "用户主动保存的退休阅读志愿者备忘",
      },
    });
    assert.equal(saveMem.status, 201);
    assert.equal(
      JSON.stringify(await runtime.listOutbox(sysA)).includes(secretMemoryPhrase),
      false,
    );

    const spouseDelBlocked = await callAuth(
      "POST",
      "/v1/future-self/b22/memories/mem-pg-lin-1/delete",
      {
        token: TOKENS.spouseViewer,
        idem: "idem-spouse-del-lin-mem",
        body: { reason: "unauthorized delete attempt" },
      },
    );
    assert.equal(spouseDelBlocked.status, 403);

    const delMem = await callAuth("POST", "/v1/future-self/b22/memories/mem-pg-lin-1/delete", {
      purpose: "future_self_memory",
      idem: "idem-lin-del-mem-1",
      body: {
        purgeLinkedNarrative: true,
        purgeLinkedProfile: true,
        cascadeDeleteArchivedLibraryCopy: true,
        reason: "User exercised B22-R05 right to delete narrative memory, narrative, and profile",
      },
    });
    assert.equal(delMem.status, 200);
    assert.equal(delMem.json.data.deletedMemory.status, "deleted_purged");
    assert.equal(delMem.json.data.deletedMemory.contentPurged, true);
    assert.equal(delMem.json.data.purgedSourceNarrative, true);
    assert.equal(delMem.json.data.purgedLinkedProfile, true);
    assert.deepEqual(delMem.json.data.deletedArchivedB11AssetIds, ["b11-pg-b22-capsule-lin"]);

    // Deleted memory cannot be resurrected (409 PROCESSING_RESTRICTED)
    const resurrectBlocked = await callAuth("POST", "/v1/future-self/b22/memories", {
      purpose: "future_self_memory",
      idem: "idem-resurrect-mem-pg-1",
      body: {
        memoryId: "mem-pg-lin-1",
        participantId: "part-pg-lin",
        selectedThemes: ["retirement"],
        rememberedAspirations: ["resurrect attempt"],
      },
    });
    assert.equal(resurrectBlocked.status, 409);
    assert.equal(resurrectBlocked.json.error.code, "PROCESSING_RESTRICTED");

    // =========================================================================
    // 7. PG17 Pool Restart Durability & Zero-Plaintext-Leak Verification Across Records, Outbox & Audit
    // =========================================================================
    await stopServer();
    await runtime.close();
    runtime = await connectRuntime("ltm-b22-pg17-restarted");
    await startServer();

    const memAfterRestart = await callAuth("GET", "/v1/future-self/b22/memories");
    assert.equal(memAfterRestart.status, 200);
    assert.equal(memAfterRestart.json.data.memories.length, 0);

    assert.equal(
      (await callAuth("GET", "/v1/future-self/b22/narratives/nar-pg-lin-65")).status,
      404,
    );
    assert.equal(
      (await callAuth("GET", "/v1/future-self/b22/profiles/prof-pg-lin")).status,
      404,
    );

    const b11ArchivedRec = await runtime.getRecord(
      { ...makeSystemActor(tenantA), purpose: "family_library" },
      B11_ASSETS_COLLECTION,
      "b11-pg-b22-capsule-lin",
    );
    assert.equal(b11ArchivedRec.data.lifecycleState, "deleted");

    const sysAfter = makeSystemActor(tenantA);
    const auditVerify = await runtime.verifyAuditChain(sysAfter);
    assert.equal(auditVerify.valid, true);
    const serializedAudits = JSON.stringify(await runtime.listAudit(sysAfter, 200));
    const serializedOutbox = JSON.stringify(await runtime.listOutbox(sysAfter, { limit: 200 }));

    for (const secret of [
      rawCrisisText,
      secretMemoryPhrase,
      sensitiveCareerSecret,
      noteSecret,
    ]) {
      assert.equal(serializedAudits.includes(secret), false, `Audit leaked ${secret}`);
      assert.equal(serializedOutbox.includes(secret), false, `Outbox leaked ${secret}`);
    }

    for (const col of [
      B22_PROFILES_COLLECTION,
      B22_NARRATIVES_COLLECTION,
      B22_MEMORIES_COLLECTION,
      B22_ACTIONS_COLLECTION,
      B22_KEYRING_COLLECTION,
    ]) {
      const recs = await runtime.listRecords(
        { ...sysAfter, purpose: "future_self_narrative" },
        { collection: col, limit: 200 },
      );
      const serialized = JSON.stringify(recs);
      for (const secret of [
        rawCrisisText,
        secretMemoryPhrase,
        sensitiveCareerSecret,
        noteSecret,
      ]) {
        assert.equal(serialized.includes(secret), false, `Collection ${col} leaked ${secret}`);
      }
    }

    // =========================================================================
    // 8. P2-F03 PG17 + Live HTTP Minor Guardian Lifecycle: Verification, Sensitive Household Block, Revocation & Guardian Succession
    // =========================================================================
    const registerSignedEvidencePg = async (mut, tag, expIso) => {
      const evId = `ev-pg-${tag}-${randomUUID().slice(0, 8)}`;
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: evId,
          tenantId: tenantA,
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
        { ...sysAfter, operationId: `op-${evId}` },
        { evidence: ev, idempotencyKey: `idem-${evId}` },
      );
      return evId;
    };

    const minorExp = new Date(clock().getTime() + 240 * 24 * 3600_000).toISOString();
    const minorAuthExp = new Date(clock().getTime() + 200 * 24 * 3600_000).toISOString();
    const minorConsentExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const minorScopePg = {
      resource: "future-self:part-pg-minor-01",
      actions: ["archive", "process", "share", "store", "transform"],
    };

    const minorRegMutPg = {
      operation: "participant.register",
      tenantId: tenantA,
      participantId: "part-pg-minor-01",
      ownerActorId: "b22-pg-guardian-1",
      minorStatus: "minor",
      expiresAt: minorExp,
      expectedVersion: null,
    };
    const minorRegEvPg = await registerSignedEvidencePg(minorRegMutPg, "minor-reg", minorExp);
    await runtime.registerParticipant(
      { ...sysAfter, operationId: `op-reg-${minorRegEvPg}` },
      {
        participantId: "part-pg-minor-01",
        ownerActorId: "b22-pg-guardian-1",
        minorStatus: "minor",
        expiresAt: minorExp,
        expectedVersion: null,
        evidenceId: minorRegEvPg,
        idempotencyKey: "idem-pg-reg-minor-01",
      },
    );

    const g1AuthMutPg = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth-pg-g1-minor-01",
      authorizedActorId: "b22-pg-guardian-1",
      participantId: "part-pg-minor-01",
      capacity: "guardian",
      scope: minorScopePg,
      expiresAt: minorAuthExp,
    };
    const g1AuthEvPg = await registerSignedEvidencePg(g1AuthMutPg, "g1-auth", minorExp);
    const g1AuthPg = (
      await runtime.grantParticipantAuthority(
        { ...sysAfter, operationId: `op-auth-${g1AuthEvPg}` },
        {
          authorizationId: "auth-pg-g1-minor-01",
          authorizedActorId: "b22-pg-guardian-1",
          participantId: "part-pg-minor-01",
          capacity: "guardian",
          scope: minorScopePg,
          expiresAt: minorAuthExp,
          evidenceId: g1AuthEvPg,
          idempotencyKey: "idem-pg-g1-auth-minor-01",
        },
      )
    ).value;

    for (const [purpose, actions] of [
      ["future_self_narrative", ["process", "transform"]],
      ["future_self_memory", ["process", "store"]],
      ["family_library", ["archive", "process", "share"]],
    ]) {
      await runtime.grantConsent(
        {
          actorId: "b22-pg-guardian-1",
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: ["consent:grant"],
          purpose,
          requestId: `req-pg-g1-minor-${purpose}`,
        },
        {
          participantId: "part-pg-minor-01",
          grantorCapacity: "guardian",
          purpose,
          scope: { resource: "future-self:part-pg-minor-01", actions },
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`pg-g1-minor-${purpose}`),
          expiresAt: minorConsentExp,
          idempotencyKey: `idem-pg-g1-minor-${purpose}`,
        },
      );
    }

    // Unverified guardian token fails closed (403 GUARDIAN_VERIFICATION_REQUIRED)
    const unverifiedG1Res = await callAuth("POST", "/v1/future-self/b22/profiles", {
      token: TOKENS.guardian1Unverified,
      idem: "idem-pg-minor-unverified-blocked",
      body: {
        profileId: "prof-pg-minor-g1",
        participantId: "part-pg-minor-01",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "qm1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["科学兴趣小组"],
          },
        ],
      },
    });
    assert.equal(unverifiedG1Res.status, 409);
    assert.equal(unverifiedG1Res.json.error.code, "GUARDIAN_VERIFICATION_REQUIRED");

    // Verified Guardian 1 creates minor profile + narrative + memory over HTTP
    const minorProfHttp = await callAuth("POST", "/v1/future-self/b22/profiles", {
      token: TOKENS.guardian1,
      idem: "idem-pg-minor-prof-g1",
      body: {
        profileId: "prof-pg-minor-g1",
        participantId: "part-pg-minor-01",
        selectedThemes: ["learning", "values_faith"],
        responses: [
          {
            questionId: "qm1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["每周参加机器人编程社团"],
          },
          {
            questionId: "qm2-sens",
            theme: "values_faith",
            isSensitiveQuestion: true,
            skipped: false,
            userAspirations: ["青少年私密价值反思_PG_MINOR_SENSITIVE"],
          },
        ],
      },
    });
    assert.equal(minorProfHttp.status, 201);
    assert.equal(minorProfHttp.json.data.profile.containsMinor, true);

    const minorNarHttp = await callAuth("POST", "/v1/future-self/b22/narratives", {
      token: TOKENS.guardian1,
      idem: "idem-pg-minor-nar-g1",
      body: {
        narrativeId: "nar-pg-minor-g1",
        profileId: "prof-pg-minor-g1",
        targetReflectionAge: 24,
        persistToMemory: true,
        memoryId: "mem-pg-minor-g1",
      },
    });
    assert.equal(minorNarHttp.status, 201);
    assert.equal(minorNarHttp.json.data.narrativeRecord.containsMinor, true);
    assert.equal(minorNarHttp.json.data.savedMemory.containsMinor, true);

    // Minor sensitive household archive is blocked with 403 even with explicitSensitiveFamilyShareConsent=true!
    await callAuth("POST", "/v1/library/b11/households", {
      token: TOKENS.guardian1,
      purpose: "family_library",
      idem: "idem-pg-g1-hh",
      body: { householdId: "hh-pg-minor-g1", name: "青少年家庭空间" },
    });
    await callAuth("POST", "/v1/library/b11/storage-entitlements", {
      token: TOKENS.serviceSeed,
      purpose: "family_library",
      idem: "idem-pg-g1-hh-ent",
      body: {
        libraryScopeId: "household:hh-pg-minor-g1",
        planTier: "family_plus",
        expiresAt: minorExp,
      },
    });
    const minorHhBlockedHttp = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-minor-g1/archive-b11",
      {
        token: TOKENS.guardian1,
        idem: "idem-pg-minor-hh-blocked",
        body: {
          targetScope: "household",
          householdId: "hh-pg-minor-g1",
          explicitSensitiveFamilyShareConsent: true,
        },
      },
    );
    assert.equal(minorHhBlockedHttp.status, 403);

    // Revoke Guardian 1's participant-authority in PostgreSQL 17!
    const revokeG1MutPg = {
      operation: "participant-authority.revoke",
      tenantId: tenantA,
      authorizationId: "auth-pg-g1-minor-01",
      capacity: "guardian",
      expectedVersion: g1AuthPg.version,
      reason: "Guardian 1 authority revoked; succeeded by Guardian 2",
    };
    const revokeG1EvPg = await registerSignedEvidencePg(revokeG1MutPg, "revoke-g1", minorExp);
    await runtime.revokeParticipantAuthority(
      { ...sysAfter, operationId: `op-rev-${revokeG1EvPg}` },
      {
        authorizationId: "auth-pg-g1-minor-01",
        capacity: "guardian",
        expectedVersion: g1AuthPg.version,
        reason: revokeG1MutPg.reason,
        evidenceId: revokeG1EvPg,
        idempotencyKey: "idem-pg-revoke-g1-minor-01",
      },
    );

    // Ex-Guardian 1 is immediately blocked across HTTP GET, printable-template, memories, and delete endpoints!
    assert.equal(
      (
        await callAuth("GET", "/v1/future-self/b22/profiles/prof-pg-minor-g1", {
          token: TOKENS.guardian1,
        })
      ).status,
      409,
    );
    assert.equal(
      (
        await callAuth(
          "GET",
          "/v1/future-self/b22/narratives/nar-pg-minor-g1/printable-template",
          { token: TOKENS.guardian1 },
        )
      ).status,
      409,
    );
    assert.equal(
      (
        await callAuth(
          "GET",
          "/v1/future-self/b22/memories?participantId=part-pg-minor-01",
          { token: TOKENS.guardian1, purpose: "future_self_memory" },
        )
      ).status,
      409,
    );
    assert.equal(
      (
        await callAuth("POST", "/v1/future-self/b22/profiles/prof-pg-minor-g1/delete", {
          token: TOKENS.guardian1,
          idem: "idem-pg-ex-g1-del-blocked",
          body: { reason: "ex-guardian unauthorized delete" },
        })
      ).status,
      403,
    );

    // Grant B04 guardian authority & consents to Guardian 2 -> Guardian 2 creates new minor profile (201) AND purges G1's legacy minor profile (200)!
    const g2AuthMutPg = {
      operation: "participant-authority.grant",
      tenantId: tenantA,
      authorizationId: "auth-pg-g2-minor-01",
      authorizedActorId: "b22-pg-guardian-2",
      participantId: "part-pg-minor-01",
      capacity: "guardian",
      scope: minorScopePg,
      expiresAt: minorAuthExp,
    };
    const g2AuthEvPg = await registerSignedEvidencePg(g2AuthMutPg, "g2-auth", minorExp);
    await runtime.grantParticipantAuthority(
      { ...sysAfter, operationId: `op-auth-${g2AuthEvPg}` },
      {
        authorizationId: "auth-pg-g2-minor-01",
        authorizedActorId: "b22-pg-guardian-2",
        participantId: "part-pg-minor-01",
        capacity: "guardian",
        scope: minorScopePg,
        expiresAt: minorAuthExp,
        evidenceId: g2AuthEvPg,
        idempotencyKey: "idem-pg-g2-auth-minor-01",
      },
    );
    for (const [purpose, actions] of [
      ["future_self_narrative", ["process", "transform"]],
      ["future_self_memory", ["process", "store"]],
    ]) {
      await runtime.grantConsent(
        {
          actorId: "b22-pg-guardian-2",
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer", "guardian"],
          guardianVerified: true,
          permissions: ["consent:grant"],
          purpose,
          requestId: `req-pg-g2-minor-${purpose}`,
        },
        {
          participantId: "part-pg-minor-01",
          grantorCapacity: "guardian",
          purpose,
          scope: { resource: "future-self:part-pg-minor-01", actions },
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`pg-g2-minor-${purpose}`),
          expiresAt: minorConsentExp,
          idempotencyKey: `idem-pg-g2-minor-${purpose}`,
        },
      );
    }

    const g2NewProfHttp = await callAuth("POST", "/v1/future-self/b22/profiles", {
      token: TOKENS.guardian2,
      idem: "idem-pg-g2-new-minor-prof",
      body: {
        profileId: "prof-pg-minor-g2",
        participantId: "part-pg-minor-01",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "qg2-1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["新监护人授权下的高中物理竞赛规划"],
          },
        ],
      },
    });
    assert.equal(g2NewProfHttp.status, 201);
    assert.equal(g2NewProfHttp.json.data.profile.containsMinor, true);

    const g2PurgeOldHttp = await callAuth(
      "POST",
      "/v1/future-self/b22/profiles/prof-pg-minor-g1/delete",
      {
        token: TOKENS.guardian2,
        idem: "idem-pg-g2-purge-g1-legacy",
        body: {
          cascadePurgeNarratives: true,
          cascadePurgeMemories: true,
          reason: "Successor guardian purged revoked ex-guardian minor records",
        },
      },
    );
    assert.equal(g2PurgeOldHttp.status, 200);
    assert.equal(g2PurgeOldHttp.json.data.status, "purged_by_owner");
    assert.deepEqual(g2PurgeOldHttp.json.data.purgedNarrativeIds, ["nar-pg-minor-g1"]);
    assert.deepEqual(g2PurgeOldHttp.json.data.purgedMemoryIds, ["mem-pg-minor-g1"]);
  },
);
