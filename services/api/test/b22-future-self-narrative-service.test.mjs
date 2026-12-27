import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  DomainError,
  LifeTimeMachineRuntime,
  canonicalJson,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  B11_ASSETS_COLLECTION,
  B11FamilyLibraryService,
  householdLibraryScopeId,
} from "../dist/b11-family-library-service.js";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
} from "../dist/b17-safety-provenance-service.js";
import {
  B22_ACTIONS_COLLECTION,
  B22_KEYRING_COLLECTION,
  B22_MEMORIES_COLLECTION,
  B22_NARRATIVES_COLLECTION,
  B22_PROFILES_COLLECTION,
  B22FutureSelfNarrativeService,
} from "../dist/b22-future-self-narrative-service.js";
import {
  b22Sha256,
  parseB22PolicyVersion,
  validateB22ProfileThemeSelection,
} from "../dist/b22-future-self-narrative-engine.js";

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
  const b11Service = new B11FamilyLibraryService(runtime, { now: clock });

  async function seedAdultParticipantInB04(
    svc,
    participantId,
    actor,
    { grantMemory = true, grantLibrary = true } = {},
  ) {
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
    const narrativeConsent = (
      await runtime.grantConsent(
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
          idempotencyKey: `grant_b22_nar_${participantId}`,
        },
      )
    ).value;

    let memoryConsent = null;
    if (grantMemory) {
      memoryConsent = (
        await runtime.grantConsent(
          { ...actor, permissions: ["consent:grant"], purpose: "future_self_memory" },
          {
            participantId,
            grantorCapacity: "self",
            purpose: "future_self_memory",
            scope: {
              resource: `future-self:${participantId}`,
              actions: ["process", "store"],
            },
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`b22-mem-consent:${participantId}`),
            expiresAt: consentExp,
            idempotencyKey: `grant_b22_mem_${participantId}`,
          },
        )
      ).value;
    }

    let libraryConsent = null;
    if (grantLibrary) {
      libraryConsent = (
        await runtime.grantConsent(
          { ...actor, permissions: ["consent:grant"], purpose: "family_library" },
          {
            participantId,
            grantorCapacity: "self",
            purpose: "family_library",
            scope: {
              resource: `future-self:${participantId}`,
              actions: ["archive", "share", "process"],
            },
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`b22-lib-consent:${participantId}`),
            expiresAt: consentExp,
            idempotencyKey: `grant_b22_lib_${participantId}`,
          },
        )
      ).value;
    }

    return { narrativeConsent, memoryConsent, libraryConsent };
  }

  try {
    await fn({
      runtime,
      service,
      b11Service,
      clock,
      advanceMs,
      seedAdultParticipantInB04,
      trustedEvidenceKey,
      privatePem,
    });
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B22-R01..R05 + F-01..F-02: durable profile, B17 work provenance check, B11FamilyLibraryService full schema/view/card interoperability, envelope encryption & zero plaintext in outbox/records/audit before and after deletion", async () => {
  await withB22Service(
    async ({ runtime, service, b11Service, clock, advanceMs, seedAdultParticipantInB04 }) => {
      const svc = makeServiceActor();
      const lin = makeActor("actor_lin");
      const spouseViewer = makeActor("actor_spouse_viewer");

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
      await seedAdultParticipantInB04(svc, "part_spouse", spouseViewer);

      // Seed verified B17 work certificate owned by Lin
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
            sourceAssetId: "raw_lin_photo_01",
            modelVersion: "seedream-v2",
            templateId: "tpl-future-60",
            channel: "consumer_web",
            outputSha256: sha256Of("age60-frame"),
            lifecycleStatus: "certified_active",
          },
          idempotencyKey: "seed_work_lin_age60",
        },
      );

      // Create genuine B11 household via B11FamilyLibraryService, test free-tier household block, then upgrade to family_plus & invite spouse as 'viewer'
      await b11Service.createHouseholdSpace(
        { ...lin, purpose: "family_library" },
        { householdId: "hh_lin_family", name: "林家未来胶囊库" },
        "idem_b11_hh_create",
      );

      const profileSecretFact = "PROFILE_SECRET_FACT_ENVELOPE_44910";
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
              userFacts: [profileSecretFact],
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
      assert.equal(profRes.value.profile.selection.nonSkippedUserFacts[0].text, profileSecretFact);

      // F-02 PROOF BEFORE DELETION: outbox_events and raw B22_PROFILES_COLLECTION contain ZERO plaintext!
      const outboxBefore = await runtime.listOutbox(svc);
      assert.equal(
        JSON.stringify(outboxBefore).includes(profileSecretFact),
        false,
        "Envelope encryption must prevent plaintext user facts from ever entering outbox_events",
      );
      const rawProfPage = await runtime.scanRecordPage(svc, {
        collection: B22_PROFILES_COLLECTION,
        limit: 20,
      });
      assert.equal(JSON.stringify(rawProfPage.records).includes(profileSecretFact), false);

      await assert.rejects(
        () => service.getFutureSelfProfile(spouseViewer, "prof_lin_01"),
        /strictly private to their owner/i,
      );

      const openAt = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
      const genDefault = await service.generateFutureSelfNarrativeBundle(
        lin,
        {
          narrativeId: "nar_lin_nomem",
          profileId: "prof_lin_01",
          targetReflectionAge: 60,
          presentToFutureUserNote: "NOTE_SECRET_ENVELOPE_88312: 希望那时的我依然热爱创作。",
          scheduledOpenAt: openAt,
        },
        "idem_gen_nomem",
      );
      assert.equal(genDefault.value.outcome, "narrative_generated");
      assert.equal(genDefault.value.savedMemory, null);
      assert.equal(
        JSON.stringify(await runtime.listOutbox(svc)).includes("NOTE_SECRET_ENVELOPE_88312"),
        false,
      );

      // F-01: Free-tier household blocks household archive!
      await assert.rejects(
        () =>
          service.archiveNarrativeToB11Library(
            lin,
            "nar_lin_nomem",
            {
              assetId: "b11_capsule_free_blocked",
              targetScope: "household",
              householdId: "hh_lin_family",
              explicitSensitiveFamilyShareConsent: true,
            },
            "idem_arch_free_hh_blocked",
          ),
        /does not allow household library collaboration/i,
      );

      // Upgrade household to family_plus and add spouseViewer with 'viewer' role
      await b11Service.upsertStorageEntitlement(
        { ...svc, purpose: "family_library" },
        {
          libraryScopeId: householdLibraryScopeId("hh_lin_family"),
          planTier: "family_plus",
          expiresAt: new Date(clock().getTime() + 365 * 24 * 3600_000).toISOString(),
        },
        "idem_b11_ent_familyplus",
      );
      await b11Service.bindVerifiedAccountEmail(
        { ...svc, purpose: "family_library" },
        { subjectActorId: spouseViewer.actorId, verifiedEmail: "spouse@example.com" },
        "idem_b11_bind_spouse",
      );
      const inv = await b11Service.sendHouseholdInvitation(
        { ...lin, purpose: "family_library" },
        "hh_lin_family",
        { inviteeEmail: "spouse@example.com", role: "viewer" },
        "idem_b11_inv_spouse",
      );
      await b11Service.acceptHouseholdInvitation(
        { ...spouseViewer, purpose: "family_library" },
        "hh_lin_family",
        inv.value.invitation.invitationId,
        { inviteToken: inv.value.inviteToken, isAdult: true },
        "idem_b11_acc_spouse",
      );

      // F-01: Spouse has 'viewer' role in hh_lin_family -> attempting to archive spouse's own narrative into hh_lin_family is rejected 403!
      await service.upsertFutureSelfProfile(
        spouseViewer,
        {
          profileId: "prof_spouse_01",
          participantId: "part_spouse",
          selectedThemes: ["learning"],
          responses: [
            {
              questionId: "q_sp_1",
              theme: "learning",
              isSensitiveQuestion: false,
              skipped: false,
              userFacts: ["学习园艺"],
            },
          ],
        },
        "idem_prof_spouse_01",
      );
      await service.generateFutureSelfNarrativeBundle(
        spouseViewer,
        {
          narrativeId: "nar_spouse_01",
          profileId: "prof_spouse_01",
          targetReflectionAge: 55,
        },
        "idem_nar_spouse_01",
      );
      await assert.rejects(
        () =>
          service.archiveNarrativeToB11Library(
            spouseViewer,
            "nar_spouse_01",
            {
              targetScope: "household",
              householdId: "hh_lin_family",
            },
            "idem_spouse_viewer_arch_blocked",
          ),
        /requires 'household_admin', 'editor', or 'guardian' role/i,
      );

      // Lin (household_admin) archives narrative to household with explicit opt-in -> B11 getLayeredLibraryView & getAssetGovernanceCard both succeed!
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

      const hhView = await b11Service.getLayeredLibraryView(
        { ...lin, purpose: "family_library" },
        "household:hh_lin_family",
      );
      assert.equal(hhView.derivedWorksLayer.totalCount, 1);
      assert.equal(hhView.derivedWorksLayer.items[0].derivedKind, "future_self_time_capsule");

      const assetCard = await b11Service.getAssetGovernanceCard(
        { ...lin, purpose: "family_library" },
        "b11_capsule_lin_01",
      );
      assert.equal(assetCard.downloadEntrypoint.available, true);

      // Reschedule time-capsule unlock & advance clock
      const soonerOpenAt = new Date(clock().getTime() + 10 * 24 * 3600_000).toISOString();
      await service.scheduleTimeCapsuleUnlock(
        lin,
        "nar_lin_nomem",
        { unlockAt: soonerOpenAt, reminderOptIn: true, scheduleSource: "user_selected" },
        "idem_resched_cap",
      );
      advanceMs(11 * 24 * 3600_000);
      const unlockedView = await service.getNarrativeBundle(lin, "nar_lin_nomem");
      assert.equal(unlockedView.timeCapsule.status, "unlocked");

      // Generate a narrative WITH persistToMemory: true, then delete memory with purgeLinkedNarrative + purgeLinkedProfile + cascadeDeleteArchivedLibraryCopy
      const genWithMem = await service.generateFutureSelfNarrativeBundle(
        lin,
        {
          narrativeId: "nar_lin_withmem",
          profileId: "prof_lin_01",
          targetReflectionAge: 65,
          persistToMemory: true,
          memoryId: "mem_lin_from_prof",
        },
        "idem_gen_withmem",
      );
      assert.equal(genWithMem.value.savedMemory.memoryId, "mem_lin_from_prof");
      assert.equal(genWithMem.value.savedMemory.rememberedFacts[0], profileSecretFact);

      const delRes = await service.deleteNarrativeMemoryEntry(
        lin,
        "mem_lin_from_prof",
        {
          purgeLinkedNarrative: true,
          purgeLinkedProfile: true,
          cascadeDeleteArchivedLibraryCopy: true,
          reason: "Full crypto-erasure of memory, narrative, and source profile",
        },
        "idem_del_mem_full",
      );
      assert.equal(delRes.value.deletedMemory.status, "deleted_purged");
      assert.equal(delRes.value.purgedSourceNarrative, true);
      assert.equal(delRes.value.purgedLinkedProfile, true);

      // Profile, narrative, and memory are now all crypto-erased (404 on read, DEKs destroyed, zero plaintext anywhere including outbox!)
      await assert.rejects(
        () => service.getFutureSelfProfile(lin, "prof_lin_01"),
        (err) => err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND",
      );
      await assert.rejects(
        () => service.getNarrativeBundle(lin, "nar_lin_withmem"),
        (err) => err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND",
      );
      for (const col of [
        B22_PROFILES_COLLECTION,
        B22_NARRATIVES_COLLECTION,
        B22_MEMORIES_COLLECTION,
        B22_ACTIONS_COLLECTION,
        B22_KEYRING_COLLECTION,
      ]) {
        const page = await runtime.scanRecordPage(svc, { collection: col, limit: 100 });
        assert.equal(JSON.stringify(page.records).includes(profileSecretFact), false);
      }
      assert.equal(
        JSON.stringify(await runtime.listOutbox(svc)).includes(profileSecretFact),
        false,
      );
      assert.equal(
        JSON.stringify(await runtime.listAudit(svc, 200)).includes(profileSecretFact),
        false,
      );
    },
  );
});

test("Adversarial F-03 & F-06 regressions: separate future_self_memory consent, explicit withdrawal precedence over age_transformation, post-withdrawal adult delete right, B17 takedown / B05 media erasure block & permissionless actor rejection", async () => {
  await withB22Service(async ({ runtime, service, clock, seedAdultParticipantInB04 }) => {
    const svc = makeServiceActor();
    const user = makeActor("actor_consent_strict");

    // F-06.3: Read-only / auditor actor without record:create or consumer role cannot mutate B22!
    const readOnlyAuditor = makeActor("actor_readonly_auditor", {
      roles: ["compliance_auditor"],
      permissions: ["record:read"],
    });
    await assert.rejects(
      () =>
        service.upsertFutureSelfProfile(
          readOnlyAuditor,
          {
            participantId: "part_strict",
            selectedThemes: ["learning"],
            responses: [
              {
                questionId: "q1",
                theme: "learning",
                isSensitiveQuestion: false,
                skipped: false,
                userFacts: ["fact"],
              },
            ],
          },
          "idem_auditor_blocked",
        ),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    // Seed participant with ONLY future_self_narrative consent (grantMemory: false) PLUS an unrelated age_transformation consent
    const { narrativeConsent } = await seedAdultParticipantInB04(svc, "part_strict", user, {
      grantMemory: false,
      grantLibrary: false,
    });
    await runtime.grantConsent(
      { ...user, purpose: "age_transformation" },
      {
        participantId: "part_strict",
        grantorCapacity: "self",
        purpose: "age_transformation",
        scope: { resource: "media.asset:photo_1", actions: ["process", "transform"] },
        policyVersion: "2026-12",
        evidenceHash: sha256Of("age-consent"),
        expiresAt: new Date(clock().getTime() + 90 * 24 * 3600_000).toISOString(),
        idempotencyKey: "idem_unrelated_age_consent",
      },
    );

    await runtime.createRecord(
      { ...svc, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work_strict_b17",
        processingPurpose: "age_transformation",
        ownerActorId: user.actorId,
        participantIds: [],
        data: {
          workId: "work_strict_b17",
          ownerActorId: user.actorId,
          participantIds: ["part_strict"],
          sourceAssetId: "raw_strict_01",
          modelVersion: "model-strict-1",
          templateId: "tpl-strict-1",
          channel: "consumer_web",
          outputSha256: sha256Of("strict-out"),
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "seed_work_strict_b17",
      },
    );

    await service.upsertFutureSelfProfile(
      user,
      {
        profileId: "prof_strict_01",
        participantId: "part_strict",
        selectedThemes: ["learning"],
        linkedWorkId: "work_strict_b17",
        responses: [
          {
            questionId: "q1",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["系统学习分布式架构"],
          },
        ],
      },
      "idem_prof_strict_01",
    );

    // F-03.1: persistToMemory: true and saveNarrativeMemoryEntry MUST fail closed without separate future_self_memory consent!
    await assert.rejects(
      () =>
        service.generateFutureSelfNarrativeBundle(
          user,
          {
            profileId: "prof_strict_01",
            targetReflectionAge: 50,
            persistToMemory: true,
          },
          "idem_gen_mem_noconsent",
        ),
      (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
    );
    await assert.rejects(
      () =>
        service.saveNarrativeMemoryEntry(
          user,
          {
            participantId: "part_strict",
            selectedThemes: ["learning"],
            rememberedFacts: ["不能在未授权长期记忆时写入"],
          },
          "idem_save_mem_noconsent",
        ),
      (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
    );

    // One-time narrative generation (persistToMemory: false) succeeds
    const narOk = await service.generateFutureSelfNarrativeBundle(
      user,
      {
        narrativeId: "nar_strict_01",
        profileId: "prof_strict_01",
        targetReflectionAge: 50,
        persistToMemory: false,
      },
      "idem_gen_nomem_ok",
    );
    assert.equal(narOk.value.outcome, "narrative_generated");

    // F-06.1: Open a B17 risk circuit on model-strict-1 -> getNarrativeBundle and getFutureSelfProfile immediately fail closed!
    await runtime.createRecord(
      { ...svc, purpose: "age_transformation" },
      {
        collection: B17_RISK_CIRCUITS_COLLECTION,
        id: "model:model-strict-1",
        processingPurpose: "age_transformation",
        ownerActorId: svc.actorId,
        participantIds: [],
        data: { circuitKey: "model:model-strict-1", status: "open" },
        idempotencyKey: "seed_open_circuit",
      },
    );
    await assert.rejects(
      () => service.getNarrativeBundle(user, "nar_strict_01"),
      /safety risk circuit/i,
    );
    // Close circuit -> read succeeds again
    const circEnv = await runtime.getRecord(svc, B17_RISK_CIRCUITS_COLLECTION, "model:model-strict-1");
    await runtime.updateRecord(svc, {
      collection: B17_RISK_CIRCUITS_COLLECTION,
      id: "model:model-strict-1",
      expectedVersion: circEnv.version,
      data: { circuitKey: "model:model-strict-1", status: "closed" },
      idempotencyKey: "close_circuit",
    });
    assert.equal((await service.getNarrativeBundle(user, "nar_strict_01")).narrative.narrativeId, "nar_strict_01");

    // F-03.1 & F-03.3: Withdraw future_self_narrative consent while unrelated age_transformation consent remains active!
    // Reads, printable template, and idempotent replays MUST fail closed with CONSENT_WITHDRAWN (never falling back to age_transformation!),
    // YET adult owner direct deleteNarrativeBundle & deleteFutureSelfProfile MUST still succeed!
    await runtime.withdrawConsent(
      { ...user, purpose: "future_self_narrative" },
      {
        consentId: narrativeConsent.id,
        expectedVersion: narrativeConsent.version,
        reason: "User withdrew future_self_narrative consent",
        idempotencyKey: "idem_withdraw_b22_nar",
      },
    );

    await assert.rejects(
      () => service.getFutureSelfProfile(user, "prof_strict_01"),
      (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
    );
    await assert.rejects(
      () => service.getNarrativeBundle(user, "nar_strict_01"),
      (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
    );
    await assert.rejects(
      () =>
        service.generateFutureSelfNarrativeBundle(
          user,
          {
            narrativeId: "nar_strict_01",
            profileId: "prof_strict_01",
            targetReflectionAge: 50,
            persistToMemory: false,
          },
          "idem_gen_nomem_ok", // Replaying same Idempotency-Key after consent withdrawal MUST fail closed!
        ),
      (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
    );

    // Owner can STILL exercise deletion of narrative and profile after withdrawing processing consent!
    const delNar = await service.deleteNarrativeBundle(
      user,
      "nar_strict_01",
      { reason: "Delete narrative after consent withdrawal" },
      "idem_del_nar_post_withdraw",
    );
    assert.equal(delNar.value.status, "purged_by_owner");

    const delProf = await service.deleteFutureSelfProfile(
      user,
      "prof_strict_01",
      { reason: "Delete profile after consent withdrawal" },
      "idem_del_prof_post_withdraw",
    );
    assert.equal(delProf.value.status, "purged_by_owner");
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
    assert.equal(
      JSON.stringify(await runtime.listOutbox(svc)).includes(rawCrisisMarker),
      false,
    );
    assert.equal(
      JSON.stringify(await runtime.listAudit(svc, 200)).includes(rawCrisisMarker),
      false,
    );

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

test("Pass-2 P2-F01, P2-F02 & P2-F03 regressions: cross-account profileId collision preserves victim DEK, in-progress idempotency lock fails closed with VERSION_CONFLICT until lease expiry, exact participant scope matching, and minorStatus=minor guardian revocation & succession", async () => {
  await withB22Service(
    async ({
      runtime,
      service,
      b11Service,
      clock,
      advanceMs,
      seedAdultParticipantInB04,
      trustedEvidenceKey,
      privatePem,
    }) => {
      const svc = makeServiceActor();
      const victim = makeActor("actor_victim_owner");
      const attacker = makeActor("actor_foreign_attacker");

      await seedAdultParticipantInB04(svc, "part_victim", victim);
      await seedAdultParticipantInB04(svc, "part_attacker", attacker);

      // =====================================================================
      // P2-F01: Victim creates & updates profile; foreign attacker colliding on victim's profileId MUST NOT clobber victim's DEK!
      // =====================================================================
      const createdVictim = await service.upsertFutureSelfProfile(
        victim,
        {
          profileId: "prof_victim_shared_id",
          participantId: "part_victim",
          selectedThemes: ["learning"],
          responses: [
            {
              questionId: "q_v1",
              theme: "learning",
              isSensitiveQuestion: false,
              skipped: false,
              userFacts: ["VICTIM_FACT_V1_1001"],
            },
          ],
        },
        "idem_victim_v1",
      );
      assert.equal(createdVictim.value.outcome, "profile_saved");

      const firstEnv = await runtime.getRecord(
        svc,
        B22_PROFILES_COLLECTION,
        "prof_victim_shared_id",
      );
      const firstKeyId = firstEnv.data.encryptedSelection.keyId;

      const updatedVictim = await service.upsertFutureSelfProfile(
        victim,
        {
          profileId: "prof_victim_shared_id",
          participantId: "part_victim",
          selectedThemes: ["learning"],
          responses: [
            {
              questionId: "q_v1",
              theme: "learning",
              isSensitiveQuestion: false,
              skipped: false,
              userFacts: ["VICTIM_FACT_V2_INTACT_2002"],
            },
          ],
        },
        "idem_victim_v2",
      );
      assert.equal(updatedVictim.value.outcome, "profile_saved");

      // Superseded v1 DEK was destroyed upon v2 commit; v2 has a distinct immutable keyId
      const firstKeyAfterUpdate = await runtime.getRecord(svc, B22_KEYRING_COLLECTION, firstKeyId);
      assert.equal(firstKeyAfterUpdate.data.status, "destroyed");
      assert.equal(firstKeyAfterUpdate.data.wrappedDekB64, null);

      const secondEnv = await runtime.getRecord(
        svc,
        B22_PROFILES_COLLECTION,
        "prof_victim_shared_id",
      );
      const secondKeyId = secondEnv.data.encryptedSelection.keyId;
      assert.notEqual(secondKeyId, firstKeyId);

      // Foreign attacker supplies victim's profileId + attacker's own valid B04 participantId!
      await assert.rejects(
        () =>
          service.upsertFutureSelfProfile(
            attacker,
            {
              profileId: "prof_victim_shared_id",
              participantId: "part_attacker",
              selectedThemes: ["career"],
              responses: [
                {
                  questionId: "q_att",
                  theme: "career",
                  isSensitiveQuestion: false,
                  skipped: false,
                  userFacts: ["ATTACKER_CLOBBER_ATTEMPT"],
                },
              ],
            },
            "idem_attacker_clobber_attempt",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );

      // Victim's profile MUST still decrypt to VICTIM_FACT_V2_INTACT_2002 with zero data loss!
      const victimReadAfterAttack = await service.getFutureSelfProfile(
        victim,
        "prof_victim_shared_id",
      );
      assert.equal(
        victimReadAfterAttack.selection.nonSkippedUserFacts[0].text,
        "VICTIM_FACT_V2_INTACT_2002",
      );

      // =====================================================================
      // P2-F02: Active in_progress idempotency action lease fails closed with retryable VERSION_CONFLICT until lease expires!
      // =====================================================================
      const contendedPayload = {
        profileId: "prof_contended_lock",
        participantId: "part_victim",
        selectedThemes: ["learning"],
        responses: [
          {
            questionId: "q_lock",
            theme: "learning",
            isSensitiveQuestion: false,
            skipped: false,
            userFacts: ["LOCKED_FACT_3003"],
          },
        ],
      };
      // Build exact actionId & fingerprintSha256 used by upsertFutureSelfProfile
      const contendedIdem = "idem_contended_in_progress";
      const contendedActionId = b22Sha256(
        `${victim.tenantId}\0${victim.actorId}\0b22.upsertProfile\0${contendedIdem}`,
      );
      const contendedSelectionDigest = b22Sha256(
        validateB22ProfileThemeSelection({
          selectedThemes: contendedPayload.selectedThemes,
          responses: contendedPayload.responses,
        }),
      );
      const contendedFingerprint = b22Sha256({
        actionName: "b22.upsertProfile",
        actorId: victim.actorId,
        payload: {
          profileId: "prof_contended_lock",
          participantId: "part_victim",
          policyVersion: parseB22PolicyVersion(undefined),
          linkedWorkId: null,
          selectionDigest: contendedSelectionDigest,
        },
      });
      await runtime.createRecord(svc, {
        collection: B22_ACTIONS_COLLECTION,
        id: contendedActionId,
        processingPurpose: "future_self_narrative",
        ownerActorId: victim.actorId,
        participantIds: [],
        data: {
          actionId: contendedActionId,
          actionName: "b22.upsertProfile",
          actorId: victim.actorId,
          fingerprintSha256: contendedFingerprint,
          status: "in_progress",
          claimNonce: "holder-nonce-active",
          resultKind: "in_progress",
          refId: null,
          secondaryRefId: null,
          tertiaryRefId: null,
          metadata: {},
          startedAt: clock().toISOString(),
          updatedAt: clock().toISOString(),
        },
        idempotencyKey: "seed_contended_in_progress",
      });

      await assert.rejects(
        () => service.upsertFutureSelfProfile(victim, contendedPayload, contendedIdem),
        (err) =>
          err instanceof DomainError &&
          err.code === "VERSION_CONFLICT" &&
          err.retryable === true,
      );
      await assert.rejects(
        () => service.getFutureSelfProfile(victim, "prof_contended_lock"),
        (err) => err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND",
      );

      // Advance past 15s lease -> stale in_progress lock is safely reclaimed and profile is created!
      advanceMs(16_000);
      const reclaimedRes = await service.upsertFutureSelfProfile(
        victim,
        contendedPayload,
        contendedIdem,
      );
      assert.equal(reclaimedRes.value.outcome, "profile_saved");
      assert.equal(reclaimedRes.value.profile.profileId, "prof_contended_lock");

      // =====================================================================
      // P2-F03: Exact participantId scope matching & minorStatus="minor" guardian verification, revocation & succession!
      // =====================================================================
      // 1. Adult participant granted consent ONLY on future-self:someone_else MUST fail closed with CONSENT_REQUIRED!
      const wrongScopeUser = makeActor("actor_wrong_scope");
      const partExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
      const registerSignedEvidence = async (mut, tag) => {
        const evId = `ev_${tag}_${randomUUID().slice(0, 8)}`;
        const ev = signExternalEvidence(
          {
            version: "ltm.external-evidence.v1",
            evidenceId: evId,
            tenantId: svc.tenantId,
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
          { ...svc, purpose: "age_transformation", operationId: `op-${evId}` },
          { evidence: ev, idempotencyKey: `idem-${evId}` },
        );
        return evId;
      };

      const wrongMut = {
        operation: "participant.register",
        tenantId: svc.tenantId,
        participantId: "part_wrong_scope",
        ownerActorId: wrongScopeUser.actorId,
        minorStatus: "adult",
        expiresAt: partExp,
        expectedVersion: null,
      };
      const wrongEvId = await registerSignedEvidence(wrongMut, "wrong_scope");
      await runtime.registerParticipant(
        { ...svc, purpose: "age_transformation", operationId: `op-reg-${wrongEvId}` },
        { ...wrongMut, evidenceId: wrongEvId, idempotencyKey: "reg_part_wrong_scope" },
      );
      await runtime.grantConsent(
        { ...wrongScopeUser, purpose: "future_self_narrative" },
        {
          participantId: "part_wrong_scope",
          grantorCapacity: "self",
          purpose: "future_self_narrative",
          scope: { resource: "future-self:unrelated_other_subject", actions: ["process"] },
          policyVersion: "2026-12",
          evidenceHash: sha256Of("wrong-scope-consent"),
          expiresAt: new Date(clock().getTime() + 90 * 24 * 3600_000).toISOString(),
          idempotencyKey: "grant_wrong_scope_consent",
        },
      );
      await assert.rejects(
        () =>
          service.upsertFutureSelfProfile(
            wrongScopeUser,
            {
              participantId: "part_wrong_scope",
              selectedThemes: ["learning"],
              responses: [
                {
                  questionId: "q1",
                  theme: "learning",
                  isSensitiveQuestion: false,
                  skipped: false,
                  userFacts: ["错绑资源作用域不可放行"],
                },
              ],
            },
            "idem_wrong_scope_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
      );

      // 2. Register minor participant (minorStatus: "minor") + verified Guardian 1
      const guardian1 = makeActor("actor_guardian_1", {
        roles: ["consumer", "guardian"],
        guardianVerified: true,
      });
      const guardian1Unverified = makeActor("actor_guardian_1", {
        roles: ["consumer", "guardian"],
        guardianVerified: false,
      });
      const guardian2 = makeActor("actor_guardian_2", {
        roles: ["consumer", "guardian"],
        guardianVerified: true,
      });

      const minorRegMut = {
        operation: "participant.register",
        tenantId: svc.tenantId,
        participantId: "part_minor_teen",
        ownerActorId: guardian1.actorId,
        minorStatus: "minor",
        expiresAt: partExp,
        expectedVersion: null,
      };
      const minorRegEv = await registerSignedEvidence(minorRegMut, "minor_reg");
      await runtime.registerParticipant(
        { ...svc, purpose: "age_transformation", operationId: `op-reg-${minorRegEv}` },
        { ...minorRegMut, evidenceId: minorRegEv, idempotencyKey: "reg_part_minor_teen" },
      );

      const authExp = new Date(clock().getTime() + 150 * 24 * 3600_000).toISOString();
      const minorScope = {
        resource: "future-self:part_minor_teen",
        actions: ["archive", "process", "share", "store", "transform"],
      };
      const g1AuthMut = {
        operation: "participant-authority.grant",
        tenantId: svc.tenantId,
        authorizationId: "auth_g1_minor_teen",
        authorizedActorId: guardian1.actorId,
        participantId: "part_minor_teen",
        capacity: "guardian",
        scope: minorScope,
        expiresAt: authExp,
      };
      const g1AuthEv = await registerSignedEvidence(g1AuthMut, "g1_auth");
      const g1Auth = (
        await runtime.grantParticipantAuthority(
          { ...svc, purpose: "age_transformation", operationId: `op-auth-${g1AuthEv}` },
          {
            authorizationId: "auth_g1_minor_teen",
            authorizedActorId: guardian1.actorId,
            participantId: "part_minor_teen",
            capacity: "guardian",
            scope: minorScope,
            expiresAt: authExp,
            evidenceId: g1AuthEv,
            idempotencyKey: "grant_auth_g1_minor",
          },
        )
      ).value;

      const consentExp = new Date(clock().getTime() + 120 * 24 * 3600_000).toISOString();
      for (const [purpose, actions] of [
        ["future_self_narrative", ["process", "transform"]],
        ["future_self_memory", ["process", "store"]],
        ["family_library", ["archive", "process", "share"]],
      ]) {
        await runtime.grantConsent(
          { ...guardian1, purpose },
          {
            participantId: "part_minor_teen",
            grantorCapacity: "guardian",
            purpose,
            scope: { resource: "future-self:part_minor_teen", actions },
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`g1-minor-${purpose}`),
            expiresAt: consentExp,
            idempotencyKey: `grant_g1_minor_${purpose}`,
          },
        );
      }

      // Unverified guardian session MUST be rejected with GUARDIAN_VERIFICATION_REQUIRED
      await assert.rejects(
        () =>
          service.upsertFutureSelfProfile(
            guardian1Unverified,
            {
              profileId: "prof_minor_g1",
              participantId: "part_minor_teen",
              selectedThemes: ["learning"],
              responses: [
                {
                  questionId: "qm1",
                  theme: "learning",
                  isSensitiveQuestion: false,
                  skipped: false,
                  userFacts: ["高中理科竞赛学习"],
                },
              ],
            },
            "idem_minor_unverified_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "GUARDIAN_VERIFICATION_REQUIRED",
      );

      // Verified Guardian 1 creates minor profile with sensitive theme + generates narrative & memory
      const minorProf1 = await service.upsertFutureSelfProfile(
        guardian1,
        {
          profileId: "prof_minor_g1",
          participantId: "part_minor_teen",
          selectedThemes: ["learning", "values_faith"],
          responses: [
            {
              questionId: "qm1",
              theme: "learning",
              isSensitiveQuestion: false,
              skipped: false,
              userFacts: ["正在准备天文社团观测"],
            },
            {
              questionId: "qm2_sens",
              theme: "values_faith",
              isSensitiveQuestion: true,
              skipped: false,
              userAspirations: ["未成年人私密价值反思_MINOR_SENSITIVE_771"],
            },
          ],
        },
        "idem_minor_prof_g1",
      );
      assert.equal(minorProf1.value.profile.containsMinor, true);

      const minorNar1 = await service.generateFutureSelfNarrativeBundle(
        guardian1,
        {
          narrativeId: "nar_minor_g1",
          profileId: "prof_minor_g1",
          targetReflectionAge: 25,
          persistToMemory: true,
          memoryId: "mem_minor_g1",
        },
        "idem_minor_nar_g1",
      );
      assert.equal(minorNar1.value.narrativeRecord.containsMinor, true);
      assert.equal(minorNar1.value.savedMemory.containsMinor, true);

      // Minor sensitive narrative CANNOT be archived into household scope even with explicitSensitiveFamilyShareConsent=true!
      await b11Service.createHouseholdSpace(
        { ...guardian1, purpose: "family_library" },
        { householdId: "hh_minor_g1", name: "监护人家庭空间" },
        "idem_hh_minor_g1",
      );
      await b11Service.upsertStorageEntitlement(
        { ...svc, purpose: "family_library" },
        {
          libraryScopeId: householdLibraryScopeId("hh_minor_g1"),
          planTier: "family_plus",
          expiresAt: partExp,
        },
        "idem_ent_hh_minor_g1",
      );
      await assert.rejects(
        () =>
          service.archiveNarrativeToB11Library(
            guardian1,
            "nar_minor_g1",
            {
              targetScope: "household",
              householdId: "hh_minor_g1",
              explicitSensitiveFamilyShareConsent: true,
            },
            "idem_minor_sens_hh_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );
      const minorPersonalArch = await service.archiveNarrativeToB11Library(
        guardian1,
        "nar_minor_g1",
        { assetId: "b11_minor_personal_g1", targetScope: "personal" },
        "idem_minor_personal_arch_ok",
      );
      assert.equal(minorPersonalArch.value.b11AssetId, "b11_minor_personal_g1");

      // While Guardian 1 is STILL active, Guardian 2 (even if granted authority) cannot overwrite or hijack minor profile!
      await assert.rejects(
        () =>
          service.upsertFutureSelfProfile(
            guardian2,
            {
              profileId: "prof_minor_g2",
              participantId: "part_minor_teen",
              selectedThemes: ["learning"],
              responses: [
                {
                  questionId: "q1",
                  theme: "learning",
                  isSensitiveQuestion: false,
                  skipped: false,
                  userFacts: ["G2 premature attempt"],
                },
              ],
            },
            "idem_g2_premature_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );

      // Revoke Guardian 1's participant-authority in B04!
      const revokeG1Mut = {
        operation: "participant-authority.revoke",
        tenantId: svc.tenantId,
        authorizationId: "auth_g1_minor_teen",
        capacity: "guardian",
        expectedVersion: g1Auth.version,
        reason: "Guardianship transferred from Guardian 1 to Guardian 2",
      };
      const revokeG1Ev = await registerSignedEvidence(revokeG1Mut, "revoke_g1");
      await runtime.revokeParticipantAuthority(
        { ...svc, purpose: "age_transformation", operationId: `op-rev-${revokeG1Ev}` },
        {
          authorizationId: "auth_g1_minor_teen",
          capacity: "guardian",
          expectedVersion: g1Auth.version,
          reason: revokeG1Mut.reason,
          evidenceId: revokeG1Ev,
          idempotencyKey: "revoke_auth_g1_minor",
        },
      );

      // Ex-Guardian 1 is immediately blocked on ALL reads, prints, memory listings, replays, AND deletes!
      await assert.rejects(
        () => service.getFutureSelfProfile(guardian1, "prof_minor_g1"),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );
      await assert.rejects(
        () => service.getNarrativeBundle(guardian1, "nar_minor_g1"),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );
      await assert.rejects(
        () => service.getPrintableTimeCapsuleTemplate(guardian1, "nar_minor_g1"),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );
      assert.equal((await service.listNarrativeMemoryEntries(guardian1)).length, 0);
      await assert.rejects(
        () => service.listNarrativeMemoryEntries(guardian1, "part_minor_teen"),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );
      await assert.rejects(
        () =>
          service.deleteFutureSelfProfile(
            guardian1,
            "prof_minor_g1",
            { reason: "ex-guardian unauthorized delete" },
            "idem_ex_g1_del_prof_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );
      await assert.rejects(
        () =>
          service.deleteNarrativeBundle(
            guardian1,
            "nar_minor_g1",
            { reason: "ex-guardian unauthorized delete" },
            "idem_ex_g1_del_nar_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );
      await assert.rejects(
        () =>
          service.deleteNarrativeMemoryEntry(
            guardian1,
            "mem_minor_g1",
            { reason: "ex-guardian unauthorized delete" },
            "idem_ex_g1_del_mem_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );

      // Appoint Guardian 2 in B04 and grant minor consents -> Guardian 2 succeeds without cross-profile lockout AND purges G1's legacy minor profile!
      const g2AuthMut = {
        operation: "participant-authority.grant",
        tenantId: svc.tenantId,
        authorizationId: "auth_g2_minor_teen",
        authorizedActorId: guardian2.actorId,
        participantId: "part_minor_teen",
        capacity: "guardian",
        scope: minorScope,
        expiresAt: authExp,
      };
      const g2AuthEv = await registerSignedEvidence(g2AuthMut, "g2_auth");
      await runtime.grantParticipantAuthority(
        { ...svc, purpose: "age_transformation", operationId: `op-auth-${g2AuthEv}` },
        {
          authorizationId: "auth_g2_minor_teen",
          authorizedActorId: guardian2.actorId,
          participantId: "part_minor_teen",
          capacity: "guardian",
          scope: minorScope,
          expiresAt: authExp,
          evidenceId: g2AuthEv,
          idempotencyKey: "grant_auth_g2_minor",
        },
      );
      for (const [purpose, actions] of [
        ["future_self_narrative", ["process", "transform"]],
        ["future_self_memory", ["process", "store"]],
      ]) {
        await runtime.grantConsent(
          { ...guardian2, purpose },
          {
            participantId: "part_minor_teen",
            grantorCapacity: "guardian",
            purpose,
            scope: { resource: "future-self:part_minor_teen", actions },
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`g2-minor-${purpose}`),
            expiresAt: consentExp,
            idempotencyKey: `grant_g2_minor_${purpose}`,
          },
        );
      }

      const g2Prof = await service.upsertFutureSelfProfile(
        guardian2,
        {
          profileId: "prof_minor_g2",
          participantId: "part_minor_teen",
          selectedThemes: ["learning"],
          responses: [
            {
              questionId: "qg2_1",
              theme: "learning",
              isSensitiveQuestion: false,
              skipped: false,
              userFacts: ["新任监护人陪同下的科学实验目标"],
            },
          ],
        },
        "idem_g2_minor_prof_ok",
      );
      assert.equal(g2Prof.value.outcome, "profile_saved");
      assert.equal(g2Prof.value.profile.containsMinor, true);

      const g2PurgeLegacy = await service.deleteFutureSelfProfile(
        guardian2,
        "prof_minor_g1",
        {
          cascadePurgeNarratives: true,
          cascadePurgeMemories: true,
          cascadeDeleteArchivedLibraryCopies: true,
          reason: "Successor guardian purged revoked ex-guardian minor records",
        },
        "idem_g2_purge_g1_legacy",
      );
      assert.equal(g2PurgeLegacy.value.status, "purged_by_owner");
      assert.deepEqual(g2PurgeLegacy.value.purgedNarrativeIds, ["nar_minor_g1"]);
      assert.deepEqual(g2PurgeLegacy.value.purgedMemoryIds, ["mem_minor_g1"]);
      assert.deepEqual(g2PurgeLegacy.value.deletedArchivedB11AssetIds, ["b11_minor_personal_g1"]);
    },
  );
});
