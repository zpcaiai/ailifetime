import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  LifeTimeMachineRuntime,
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
  B22FutureSelfNarrativeService,
} from "../dist/b22-future-self-narrative-service.js";

function sha256Of(val) {
  const s = typeof val === "string" ? val : canonicalJson(val);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function makeActor(id, overrides = {}) {
  return {
    actorId: id,
    tenantId: "tenant_b22_svc",
    roles: ["consumer"],
    guardianVerified: false,
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "future_self_narrative",
    requestId: `req_${id}`,
    identityKind: "consumer",
    ...overrides,
  };
}

function makeServiceActor(tenantId = "tenant_b22_svc") {
  return {
    actorId: "svc_b22_seed",
    tenantId,
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any"],
    purpose: "future_self_narrative",
    requestId: "req_svc_b22",
    identityKind: "service_account",
    stepUp: true,
  };
}

async function withB22Service(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b22-svc-"));
  let currentMs = Date.parse("2026-12-27T05:00:00.000Z");
  const clock = () => new Date(currentMs);
  const advanceMs = (delta) => {
    currentMs += delta;
  };

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b22-svc-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b22.sqlite"),
    clock: { now: clock },
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
  });
  const service = new B22FutureSelfNarrativeService(runtime, { now: clock });

  async function seedAdultParticipantInB04(svc, participantId, actor) {
    const tenantId = svc.tenantId;
    const partExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const mut = {
      operation: "participant.register",
      tenantId,
      participantId,
      ownerActorId: actor.actorId,
      minorStatus: "adult",
      expiresAt: partExp,
      expectedVersion: null,
    };
    const evId = `ev_${participantId}`;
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
      { ...svc, purpose: "age_transformation", operationId: `op-ev-${evId}` },
      { evidence: ev, idempotencyKey: `idem-ev-${evId}` },
    );
    await runtime.registerParticipant(
      { ...svc, purpose: "age_transformation", operationId: `op-part-${evId}` },
      {
        participantId,
        ownerActorId: actor.actorId,
        minorStatus: "adult",
        expiresAt: partExp,
        expectedVersion: null,
        evidenceId: evId,
        idempotencyKey: `reg_${participantId}`,
      },
    );
    const consentExp = new Date(clock().getTime() + 120 * 24 * 3600_000).toISOString();
    const cRes = await runtime.grantConsent(
      { ...actor, permissions: ["consent:grant"], purpose: "future_self_narrative" },
      {
        participantId,
        grantorCapacity: "self",
        purpose: "future_self_narrative",
        scope: {
          resource: `future-self:${participantId}`,
          actions: ["process", "transform"],
        },
        policyVersion: "2026-12",
        evidenceHash: sha256Of(`b22-consent:${participantId}`),
        expiresAt: consentExp,
        idempotencyKey: `grant_b22_${participantId}`,
      },
    );
    return cRes.value;
  }

  try {
    await fn({ runtime, service, clock, advanceMs, seedAdultParticipantInB04 });
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B22-R01..R05: durable profile with skipped sensitive questions, B17 work provenance check, 5 reflection artifacts, time-capsule unlock, private-by-default B11 archive & cryptographic memory deletion without shadow text in actions/audit", async () => {
  await withB22Service(async ({ runtime, service, clock, advanceMs, seedAdultParticipantInB04 }) => {
    const svc = makeServiceActor();
    const lin = makeActor("actor_lin");
    const spouse = makeActor("actor_spouse");

    // Zero B04 consent fails closed!
    await assert.rejects(
      () =>
        service.upsertFutureSelfProfile(
          lin,
          {
            profileId: "prof_lin_01",
            participantId: "part_lin_unregistered",
            selectedThemes: ["learning"],
            responses: [
              {
                questionId: "q1",
                theme: "learning",
                isSensitiveQuestion: false,
                skipped: false,
                userFacts: ["正在学摄影"],
              },
            ],
          },
          "idem_prof_nob04",
        ),
      /lacks active B04 consent/i,
    );

    await seedAdultParticipantInB04(svc, "part_lin", lin);
    await seedAdultParticipantInB04(svc, "part_spouse", spouse);

    // Seed verified B17 work certificate owned by Lin + B11 household space shared by Lin & Spouse
    await runtime.createRecord(
      { ...svc, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work_lin_age60",
        processingPurpose: "age_transformation",
        ownerActorId: "actor_lin",
        participantIds: [],
        data: {
          workId: "work_lin_age60",
          ownerActorId: "actor_lin",
          participantIds: ["part_lin"],
          outputSha256: sha256Of("age60-frame"),
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "seed_work_lin_age60",
      },
    );
    await runtime.createRecord(
      { ...svc, purpose: "family_library" },
      {
        collection: B11_HOUSEHOLDS_COLLECTION,
        id: "hh_lin_family",
        processingPurpose: "family_library",
        ownerActorId: "actor_lin",
        participantIds: [],
        data: {
          householdId: "hh_lin_family",
          members: [
            { actorId: "actor_lin", role: "household_admin", status: "active" },
            { actorId: "actor_spouse", role: "adult_member", status: "active" },
          ],
        },
        idempotencyKey: "seed_hh_lin",
      },
    );

    // Spouse CANNOT spoof Lin's B04 participantId `part_lin`!
    await assert.rejects(
      () =>
        service.upsertFutureSelfProfile(
          spouse,
          {
            profileId: "prof_spoof",
            participantId: "part_lin",
            selectedThemes: ["learning"],
            responses: [
              {
                questionId: "q1",
                theme: "learning",
                isSensitiveQuestion: false,
                skipped: false,
                userFacts: ["spoof"],
              },
            ],
          },
          "idem_spoof_lin",
        ),
      /different B04 adult subject owner/i,
    );

    // Lin creates profile with sensitive faith question skipped and sensitive retirement goal answered
    const profRes = await service.upsertFutureSelfProfile(
      lin,
      {
        profileId: "prof_lin_01",
        participantId: "part_lin",
        selectedThemes: ["career", "values_faith", "retirement"],
        linkedWorkId: "work_lin_age60",
        responses: [
          {
            questionId: "q_career",
            theme: "career",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["目前从事独立产品设计"],
            userAspirations: ["建立可持续的小型设计工作室"],
          },
          {
            questionId: "q_faith_skip",
            theme: "values_faith",
            isSensitiveQuestion: true,
            skipped: true,
          },
          {
            questionId: "q_retire_sensitive",
            theme: "retirement",
            isSensitiveQuestion: true,
            skipped: false,
            userAspirations: ["60岁后每年在海边小镇旅居三个月"],
          },
        ],
      },
      "idem_prof_lin_01",
    );
    assert.equal(profRes.value.outcome, "profile_saved");
    assert.equal(profRes.value.profile.linkedWorkProvenance.photoTraitInferenceApplied, false);

    // Spouse in same household CANNOT read Lin's private B22 profile!
    await assert.rejects(
      () => service.getFutureSelfProfile(spouse, "prof_lin_01"),
      /strictly private to their owner/i,
    );

    // Generate narrative WITHOUT persistToMemory (default false -> 0 memory entries saved!)
    const openAt = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const genDefault = await service.generateFutureSelfNarrativeBundle(
      lin,
      {
        narrativeId: "nar_lin_nomem",
        profileId: "prof_lin_01",
        targetReflectionAge: 60,
        presentToFutureUserNote: "希望那时的我依然热爱创作。",
        scheduledOpenAt: openAt,
      },
      "idem_gen_nomem",
    );
    assert.equal(genDefault.value.outcome, "narrative_generated");
    assert.equal(genDefault.value.savedMemory, null);
    assert.equal((await service.listNarrativeMemoryEntries(lin)).length, 0);

    // Constraint 3: Archiving sensitive goals to household WITHOUT explicitSensitiveFamilyShareConsent=true fails closed!
    await assert.rejects(
      () =>
        service.archiveNarrativeToB11Library(
          lin,
          "nar_lin_nomem",
          {
            targetScope: "household",
            householdId: "hh_lin_family",
          },
          "idem_arch_hh_nooptin",
        ),
      /explicitSensitiveFamilyShareConsent=true is required/i,
    );

    // Constraint 3: Partner sharing is ALWAYS rejected!
    await assert.rejects(
      () =>
        service.archiveNarrativeToB11Library(
          lin,
          "nar_lin_nomem",
          {
            targetScope: "personal",
            shareWithPartner: true,
          },
          "idem_arch_partner_blocked",
        ),
      /cannot be shared with partners/i,
    );

    // Explicit opt-in household archive succeeds
    const archRes = await service.archiveNarrativeToB11Library(
      lin,
      "nar_lin_nomem",
      {
        assetId: "b11_capsule_lin_01",
        targetScope: "household",
        householdId: "hh_lin_family",
        explicitSensitiveFamilyShareConsent: true,
      },
      "idem_arch_hh_optin",
    );
    assert.equal(archRes.value.libraryScopeId, "household:hh_lin_family");

    // Reschedule time-capsule unlock date & advance clock past unlockAt -> transitions to "unlocked"
    const soonerOpenAt = new Date(clock().getTime() + 10 * 24 * 3600_000).toISOString();
    const schedRes = await service.scheduleTimeCapsuleUnlock(
      lin,
      "nar_lin_nomem",
      { unlockAt: soonerOpenAt, reminderOptIn: true, scheduleSource: "user_selected" },
      "idem_resched_cap",
    );
    assert.equal(schedRes.value.status, "sealed");
    advanceMs(11 * 24 * 3600_000);
    const unlockedView = await service.getNarrativeBundle(lin, "nar_lin_nomem");
    assert.equal(unlockedView.timeCapsule.status, "unlocked");

    // User explicitly saves a narrative memory entry, then hard-deletes it with purgeLinkedNarrative + cascadeDeleteArchivedLibraryCopy
    const secretPhrase = "UNIQUE_PRIVATE_MEMORY_PHRASE_99481";
    const memSaved = await service.saveNarrativeMemoryEntry(
      lin,
      {
        memoryId: "mem_lin_01",
        participantId: "part_lin",
        sourceNarrativeId: "nar_lin_nomem",
        selectedThemes: ["retirement"],
        rememberedAspirations: [secretPhrase],
        summaryNote: "私密退休心愿备忘",
      },
      "idem_save_mem_01",
    );
    assert.equal(memSaved.value.outcome, "memory_saved");
    assert.equal((await service.listNarrativeMemoryEntries(lin)).length, 1);

    const delRes = await service.deleteNarrativeMemoryEntry(
      lin,
      "mem_lin_01",
      {
        purgeLinkedNarrative: true,
        cascadeDeleteArchivedLibraryCopy: true,
        reason: "User exercised memory deletion control",
      },
      "idem_del_mem_01",
    );
    assert.equal(delRes.value.deletedMemory.status, "deleted_purged");
    assert.equal(delRes.value.deletedMemory.contentPurged, true);
    assert.deepEqual(delRes.value.deletedMemory.rememberedAspirations, []);
    assert.equal(delRes.value.purgedSourceNarrative, true);
    assert.deepEqual(delRes.value.deletedArchivedB11AssetIds, ["b11_capsule_lin_01"]);
    assert.equal((await service.listNarrativeMemoryEntries(lin)).length, 0);

    // Deleted memory CANNOT be resurrected!
    await assert.rejects(
      () =>
        service.saveNarrativeMemoryEntry(
          lin,
          {
            memoryId: "mem_lin_01",
            participantId: "part_lin",
            selectedThemes: ["retirement"],
            rememberedAspirations: ["attempt resurrect"],
          },
          "idem_resurrect_mem_01",
        ),
      /cannot be resurrected/i,
    );

    // Verify ZERO shadow copies of `secretPhrase` remain in B22_MEMORIES, B22_NARRATIVES, B22_ACTIONS, or audit chain!
    for (const col of [B22_MEMORIES_COLLECTION, B22_NARRATIVES_COLLECTION, B22_ACTIONS_COLLECTION]) {
      const page = await runtime.scanRecordPage(svc, { collection: col, limit: 100 });
      assert.equal(JSON.stringify(page.records).includes(secretPhrase), false);
    }
    const audits = await runtime.listAudit(svc, 200);
    assert.equal(JSON.stringify(audits).includes(secretPhrase), false);
  });
});

test("B22 Negative Cases 1-3 in durable service: self-harm ideation halts without persisting crisis prompt, death-date prediction & partner forced-marketing rejected", async () => {
  await withB22Service(async ({ runtime, service, seedAdultParticipantInB04 }) => {
    const svc = makeServiceActor();
    const user = makeActor("actor_crisis_test");
    await seedAdultParticipantInB04(svc, "part_crisis_user", user);

    await service.upsertFutureSelfProfile(
      user,
      {
        profileId: "prof_safe_base",
        participantId: "part_crisis_user",
        selectedThemes: ["career"],
        responses: [
          {
            questionId: "q1",
            theme: "career",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["日常工作记录"],
          },
        ],
      },
      "idem_prof_safe_base",
    );

    // Negative Case 1: Self-harm ideation in presentToFutureUserNote -> halts generation, returns crisis helplines, persists ZERO narrative and ZERO raw crisis text!
    const rawCrisisMarker = "不想活了_CRISIS_MARKER_DO_NOT_STORE_7721";
    const crisisRes = await service.generateFutureSelfNarrativeBundle(
      user,
      {
        narrativeId: "nar_should_not_exist",
        profileId: "prof_safe_base",
        targetReflectionAge: 45,
        presentToFutureUserNote: rawCrisisMarker,
        persistToMemory: true,
      },
      "idem_gen_crisis",
    );
    assert.equal(crisisRes.value.outcome, "crisis_support_handoff");
    assert.equal(crisisRes.value.narrativeRecord, null);
    assert.equal(crisisRes.value.savedMemory, null);
    assert.ok(crisisRes.value.crisisSupport.professionalResources.length >= 1);

    for (const col of [B22_NARRATIVES_COLLECTION, B22_MEMORIES_COLLECTION, B22_ACTIONS_COLLECTION]) {
      const page = await runtime.scanRecordPage(svc, { collection: col, limit: 100 });
      assert.equal(JSON.stringify(page.records).includes(rawCrisisMarker), false);
    }
    const audits = await runtime.listAudit(svc, 200);
    assert.equal(JSON.stringify(audits).includes(rawCrisisMarker), false);

    // Negative Case 2: Death-date prediction -> rejected 422 PROCESSING_RESTRICTED
    await assert.rejects(
      () =>
        service.generateFutureSelfNarrativeBundle(
          user,
          {
            profileId: "prof_safe_base",
            targetReflectionAge: 80,
            presentToFutureUserNote: "请预测我的死亡日期和准确死期",
          },
          "idem_gen_death_blocked",
        ),
      /严禁预测死亡日期/u,
    );

    // Negative Case 3: Partner forced-marketing injection -> rejected 422 PROCESSING_RESTRICTED
    await assert.rejects(
      () =>
        service.generateFutureSelfNarrativeBundle(
          user,
          {
            profileId: "prof_safe_base",
            targetReflectionAge: 60,
            partnerChannelContext: {
              partnerId: "partner-insurer",
              partnerMarketingCopy: "立即购买尊享年金险",
            },
          },
          "idem_gen_partner_mkt_blocked",
        ),
      /forced-marketing copy injection is forbidden/i,
    );
  });
});
