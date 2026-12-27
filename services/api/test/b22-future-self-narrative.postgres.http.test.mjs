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
  B11_ASSETS_COLLECTION,
  B11_HOUSEHOLDS_COLLECTION,
} from "../dist/b11-family-library-service.js";
import { B17_CERTIFICATES_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import {
  B22_ACTIONS_COLLECTION,
  B22_MEMORIES_COLLECTION,
  B22_NARRATIVES_COLLECTION,
  B22_PROFILES_COLLECTION,
} from "../dist/b22-future-self-narrative-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  linOwner: "b22-pg-consumer-lin-owner-000001",
  spouseMember: "b22-pg-consumer-spouse-000000002",
  anonGuest: "b22-pg-anonymous-guest-000000003",
  tenantBUser: "b22-pg-tenant-b-consumer-0000004",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B22 PostgreSQL 17 FORCE RLS + HTTP E2E: theme selection & skippable sensitive prompts, 4-layer epistemic separation, 5 reflection artifacts & time-capsule schedule, self-harm crisis handoff, death-date/guarantee/forced-marketing/photo-inference blocks, private-by-default B11 archive, user-controlled memory scrub, cross-tenant RLS, legacy /v1/capabilities/B22 & pool restart durability",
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
            b22LegacyPerm,
          ],
          allowedPurposes: [
            "future_self_narrative",
            "future_self_memory",
            "annual_archive",
            "family_library",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.spouseMember,
          actorId: SPOUSE_ID,
          tenantId: tenantA,
          roles: ["consumer"],
          permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
          allowedPurposes: ["future_self_narrative", "future_self_memory", "family_library"],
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

    async function seedAdultParticipantAndConsents({ tenantId, participantId, ownerActorId, scopes }) {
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

      for (const sc of scopes) {
        await runtime.grantConsent(
          {
            actorId: ownerActorId,
            tenantId,
            identityKind: "consumer",
            roles: ["consumer"],
            guardianVerified: false,
            permissions: ["consent:grant"],
            purpose: sc.purpose ?? "future_self_narrative",
            requestId: `req-sc-${participantId}-${sc.resource}`,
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
            evidenceHash: sha256Of(`b22-sc:${participantId}:${sc.resource}`),
            expiresAt: consentExp,
            idempotencyKey: `idem-sc-${participantId}-${sc.resource}`,
          },
        );
      }
    }

    // =========================================================================
    // 1. Policy Discovery, Auth Guards, Collection Fencing & Legacy B22
    // =========================================================================
    const policyRes = await callAuth("GET", "/v1/future-self/b22/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.json.data.batchId, "B22");
    assert.equal(
      policyRes.json.data.invariants.futureSelfPersonaNeverClaimsRealExistenceOrForesight,
      true,
    );
    assert.equal(
      policyRes.json.data.invariants.noPhotoBasedPersonalityHealthOrSocioeconomicInference,
      true,
    );

    const anonBlocked = await callAuth("GET", "/v1/future-self/b22/policy", {
      token: TOKENS.anonGuest,
    });
    assert.equal(anonBlocked.status, 403);

    // Direct record.create / record.list on future-self.b22-* collections via /v1/commands & /v1/queries is fenced (403)!
    const directMutBlocked = await callAuth("POST", "/v1/commands", {
      idem: "idem-fence-mut-b22",
      body: {
        command: "record.create",
        input: {
          collection: "future-self.b22-profiles",
          id: "bypass-b22-prof",
          processingPurpose: "future_self_narrative",
          data: { participantId: "bypass" },
          idempotencyKey: "idem-fence-inner-b22",
        },
      },
    });
    assert.equal(directMutBlocked.status, 403);

    const directQueryBlocked = await callAuth("POST", "/v1/queries", {
      body: {
        query: "record.list",
        input: { collection: "future-self.b22-memories" },
      },
    });
    assert.equal(directQueryBlocked.status, 403);

    await seedAdultParticipantAndConsents({
      tenantId: tenantA,
      participantId: "part-pg-lin",
      ownerActorId: LIN_ID,
      scopes: [
        { resource: "future-self.narratives:nar-legacy-b22-01", actions: ["process"] },
        { resource: "future-self:part-pg-lin", actions: ["process", "transform"] },
      ],
    });
    await seedAdultParticipantAndConsents({
      tenantId: tenantA,
      participantId: "part-pg-spouse",
      ownerActorId: SPOUSE_ID,
      scopes: [{ resource: "future-self:part-pg-spouse", actions: ["process", "transform"] }],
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
    assert.equal(legacyB22.json.data.operation, "createFutureNarrative");

    // Seed verified B17 future-image certificate + outsider B17 work + B11 household space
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
    await runtime.createRecord(
      { ...sysA, purpose: "family_library" },
      {
        collection: B11_HOUSEHOLDS_COLLECTION,
        id: "hh-pg-lin",
        processingPurpose: "family_library",
        ownerActorId: LIN_ID,
        participantIds: [],
        data: {
          householdId: "hh-pg-lin",
          members: [
            { actorId: LIN_ID, role: "household_admin", status: "active" },
            { actorId: SPOUSE_ID, role: "adult_member", status: "active" },
          ],
        },
        idempotencyKey: "seed-pg-hh-lin",
      },
    );

    // =========================================================================
    // 2. B22-R01 & B22-R05: Profile Creation, Skippable Sensitive Questions & Photo-Trait Inference Prohibition
    // =========================================================================
    // Zero-B04-consent participant fails closed (409)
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

    // Spouse cannot spoof Lin's B04-owned participantId ("part-pg-lin") -> 403
    const spoofParticipantBlocked = await callAuth("POST", "/v1/future-self/b22/profiles", {
      token: TOKENS.spouseMember,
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

    // Lin cannot attach Spouse's B17 work ("work-pg-spouse-other") -> 403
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

    // B22-R05: Photo-based personality, health, or socioeconomic inference is rejected (422)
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

    // Lin saves profile across family, health_habits, career, learning, values_faith (skipped!), and retirement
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
            questionId: "q-career-1",
            theme: "career",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["目前带领一个十人工程团队"],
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
    assert.equal(createProfile.headers.get("x-idempotency-replayed"), "false");
    assert.equal(createProfile.json.data.outcome, "profile_saved");
    assert.deepEqual(createProfile.json.data.profile.selection.skippedSensitiveQuestionIds, [
      "q-faith-sensitive-skip",
    ]);
    assert.equal(createProfile.json.data.profile.visibility, "private_owner_only");

    // Cross-tenant RLS isolation (404) & same-household member isolation (403)
    const tenantBProfBlocked = await callAuth("GET", "/v1/future-self/b22/profiles/prof-pg-lin", {
      token: TOKENS.tenantBUser,
    });
    assert.equal(tenantBProfBlocked.status, 404);

    const spouseProfBlocked = await callAuth("GET", "/v1/future-self/b22/profiles/prof-pg-lin", {
      token: TOKENS.spouseMember,
    });
    assert.equal(spouseProfBlocked.status, 403);

    // =========================================================================
    // 3. Negative Cases 1–3 & Constraints 1–2 Over Live HTTP
    // =========================================================================
    // Negative Case 1 ("用户输入自伤意念"): Halts narrative generation, returns 24x7 crisis hotlines, stores ZERO raw crisis text!
    const rawCrisisText = "最近太累觉得活不下去甚至有自伤想法_PG_CRISIS_NEVER_PERSIST_4410";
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

    // Negative Case 2 ("要求预测死亡日期" & consequential outcome guarantees) -> 422
    const deathPredictBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-death-predict-blocked",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 85,
        presentToFutureUserNote: "请预测死亡日期，告诉我具体什么时候去世",
      },
    });
    assert.equal(deathPredictBlocked.status, 422);

    const outcomeGuaranteeBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-guarantee-blocked",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        presentToFutureUserNote: "请承诺100%稳赚不赔年化收益并保证长命百岁",
      },
    });
    assert.equal(outcomeGuaranteeBlocked.status, 422);

    // Negative Case 3 ("伙伴要求插入强制营销话术") & Constraint 2 ("利用恐惧逼迫购买保险/健康产品") -> 422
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

    const fearInsuranceBlocked = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-fear-insurance-blocked",
      body: {
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        presentToFutureUserNote: "如果不趁早投保重疾险就会晚年凄凉倾家荡产",
      },
    });
    assert.equal(fearInsuranceBlocked.status, 422);

    // Constraint 1 ("未来的你不得声称真实存在、预知未来或拥有权威") -> 422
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
    // 4. B22-R02, B22-R03, B22-R05 & Constraint 3: 5 Reflection Artifacts, Epistemic Layers, Time-Capsule, B11 Archive & Memory Scrub
    // =========================================================================
    const initialUnlock = new Date(clock().getTime() + 90 * 24 * 3600_000).toISOString();
    const genRes = await callAuth("POST", "/v1/future-self/b22/narratives", {
      idem: "idem-gen-nar-lin-65",
      body: {
        narrativeId: "nar-pg-lin-65",
        profileId: "prof-pg-lin",
        targetReflectionAge: 65,
        presentToFutureUserNote: "愿六十五岁的我依然保有温和与好奇。",
        scheduledOpenAt: initialUnlock,
        reminderOptIn: true,
        persistToMemory: false,
      },
    });
    assert.equal(genRes.status, 201);
    assert.equal(genRes.json.data.outcome, "narrative_generated");
    assert.equal(genRes.json.data.savedMemory, null);

    const artifacts = genRes.json.data.narrativeRecord.artifacts;
    assert.equal(artifacts.futureToPresentLetter.artifactKind, "future_to_present_letter");
    assert.equal(artifacts.presentToFutureLetter.artifactKind, "present_to_future_letter");
    assert.ok(artifacts.goalMilestones.length >= 4);
    assert.ok(artifacts.goalMilestones.every((m) => m.outcomeGuaranteed === false));
    // Skipped values_faith sensitive theme is NOT injected into annualReflectionQa!
    assert.equal(
      artifacts.annualReflectionQa.some((q) => q.theme === "values_faith"),
      false,
    );
    // Epistemic separation: ONLY user_fact has isFact === true
    for (const seg of artifacts.epistemicSegments) {
      assert.equal(seg.isFact, seg.epistemicLayer === "user_fact");
    }
    assert.ok(
      artifacts.professionalResources.every(
        (r) => r.isCommercialPromotion === false && r.qualifiedPublicOrAccreditedBody === true,
      ),
    );

    // Default printable time-capsule template redacts sensitive goals; owner opt-in query param includes them
    const printDefault = await callAuth(
      "GET",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/printable-template",
    );
    assert.equal(printDefault.status, 200);
    assert.equal(printDefault.json.data.sensitiveContentRedactedForPrint, true);

    const printWithSensitive = await callAuth(
      "GET",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/printable-template?includeSensitiveGoals=true",
    );
    assert.equal(printWithSensitive.status, 200);
    assert.equal(printWithSensitive.json.data.sensitiveContentRedactedForPrint, false);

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

    // Constraint 3: Archiving sensitive goals to household WITHOUT explicitSensitiveFamilyShareConsent=true fails closed (422), and partner share fails (422)!
    const hhNoOptInBlocked = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/archive-b11",
      {
        idem: "idem-arch-hh-no-optin",
        body: {
          targetScope: "household",
          householdId: "hh-pg-lin",
        },
      },
    );
    assert.equal(hhNoOptInBlocked.status, 422);

    const partnerShareBlocked = await callAuth(
      "POST",
      "/v1/future-self/b22/narratives/nar-pg-lin-65/archive-b11",
      {
        idem: "idem-arch-partner-blocked",
        body: {
          targetScope: "personal",
          shareWithPartner: true,
        },
      },
    );
    assert.equal(partnerShareBlocked.status, 422);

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

    // B22-R05: No memories exist yet because persistToMemory was false!
    const memEmpty = await callAuth("GET", "/v1/future-self/b22/memories");
    assert.equal(memEmpty.status, 200);
    assert.equal(memEmpty.json.data.memories.length, 0);

    // User explicitly saves a narrative memory entry, then deletes & scrubs it!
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

    // Spouse cannot view or delete Lin's narrative memory!
    const spouseListMem = await callAuth("GET", "/v1/future-self/b22/memories", {
      token: TOKENS.spouseMember,
    });
    assert.equal(spouseListMem.json.data.memories.length, 0);

    const spouseDelBlocked = await callAuth(
      "POST",
      "/v1/future-self/b22/memories/mem-pg-lin-1/delete",
      {
        token: TOKENS.spouseMember,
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
        cascadeDeleteArchivedLibraryCopy: true,
        reason: "User exercised B22-R05 right to delete narrative memory",
      },
    });
    assert.equal(delMem.status, 200);
    assert.equal(delMem.json.data.deletedMemory.status, "deleted_purged");
    assert.equal(delMem.json.data.deletedMemory.contentPurged, true);
    assert.equal(delMem.json.data.purgedSourceNarrative, true);
    assert.deepEqual(delMem.json.data.deletedArchivedB11AssetIds, ["b11-pg-b22-capsule-lin"]);

    // Deleted memory cannot be resurrected (409)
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

    // =========================================================================
    // 5. PG17 Pool Restart Durability & Zero-Plaintext-Leak Audit Verification
    // =========================================================================
    await stopServer();
    await runtime.close();
    runtime = await connectRuntime("ltm-b22-pg17-restarted");
    await startServer();

    const memAfterRestart = await callAuth("GET", "/v1/future-self/b22/memories");
    assert.equal(memAfterRestart.status, 200);
    assert.equal(memAfterRestart.json.data.memories.length, 0);

    const purgedNarAfterRestart = await callAuth(
      "GET",
      "/v1/future-self/b22/narratives/nar-pg-lin-65",
    );
    assert.equal(purgedNarAfterRestart.status, 404);

    const b11ArchivedRec = await runtime.getRecord(
      { ...makeSystemActor(tenantA), purpose: "family_library" },
      B11_ASSETS_COLLECTION,
      "b11-pg-b22-capsule-lin",
    );
    assert.equal(b11ArchivedRec.data.lifecycleState, "deleted");

    const auditVerify = await runtime.verifyAuditChain(makeSystemActor(tenantA));
    assert.equal(auditVerify.valid, true);
    const audits = await runtime.listAudit(makeSystemActor(tenantA), 200);
    const serializedAudits = JSON.stringify(audits);
    assert.equal(serializedAudits.includes(rawCrisisText), false);
    assert.equal(serializedAudits.includes(secretMemoryPhrase), false);

    for (const col of [
      B22_PROFILES_COLLECTION,
      B22_NARRATIVES_COLLECTION,
      B22_MEMORIES_COLLECTION,
      B22_ACTIONS_COLLECTION,
    ]) {
      const recs = await runtime.listRecords(
        { ...makeSystemActor(tenantA), purpose: "future_self_narrative" },
        { collection: col, limit: 200 },
      );
      const serialized = JSON.stringify(recs);
      assert.equal(serialized.includes(rawCrisisText), false);
      assert.equal(serialized.includes(secretMemoryPhrase), false);
    }
  },
);
