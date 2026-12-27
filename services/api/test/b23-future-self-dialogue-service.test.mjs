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
import { B17_CERTIFICATES_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import { B22_PROFILES_COLLECTION } from "../dist/b22-future-self-narrative-service.js";
import {
  B23_KEYRING_COLLECTION,
  B23_MEMORIES_COLLECTION,
  B23_SESSIONS_COLLECTION,
  B23_TURNS_COLLECTION,
  B23FutureSelfDialogueService,
} from "../dist/b23-future-self-dialogue-service.js";

function sha256Of(v) {
  const s = typeof v === "string" ? v : canonicalJson(v);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function makeActor(id, overrides = {}) {
  return {
    actorId: id,
    tenantId: "tenant_b23_svc",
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
    purpose: "future_self_dialogue",
    requestId: `req_${id}`,
    identityKind: "consumer",
    stepUp: true,
    ...overrides,
  };
}

function makeServiceActor(tenantId = "tenant_b23_svc") {
  return {
    actorId: "svc_b23_seeder",
    tenantId,
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
    purpose: "future_self_dialogue",
    requestId: "req_svc_b23",
    identityKind: "service_account",
    stepUp: true,
  };
}

async function withB23Service(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b23-svc-"));
  let currentMs = Date.parse("2026-12-27T06:00:00.000Z"); // 14:00 local (+480)
  const clock = () => new Date(currentMs);
  const advanceMs = (delta) => {
    currentMs += delta;
  };

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b23-svc-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b23.sqlite"),
    clock: { now: clock },
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
  });
  const service = new B23FutureSelfDialogueService(runtime, { now: clock });

  async function registerSignedEvidence(svc, mutation, tag, expiresAt) {
    const evidenceId = `ev_${tag}_${randomUUID().slice(0, 8)}`;
    const signed = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId,
        tenantId: svc.tenantId,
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
    await runtime.registerExternalEvidence(svc, {
      evidence: signed,
      idempotencyKey: `reg_${evidenceId}`,
    });
    return evidenceId;
  }

  async function seedAdultParticipant(svc, participantId, adultActor, grantMemory = false) {
    const exp = new Date(clock().getTime() + 240 * 24 * 3600_000).toISOString();
    const mut = {
      operation: "participant.register",
      tenantId: svc.tenantId,
      participantId,
      ownerActorId: adultActor.actorId,
      minorStatus: "adult",
      expiresAt: exp,
      expectedVersion: null,
    };
    const ev = await registerSignedEvidence(svc, mut, `adult_${participantId}`, exp);
    await runtime.registerParticipant(
      { ...svc, purpose: "age_transformation", operationId: `op-reg-${ev}` },
      { ...mut, evidenceId: ev, idempotencyKey: `reg_${participantId}` },
    );
    const scope = {
      resource: `privacy.subject:${participantId}`,
      actions: ["process", "rights.delete", "rights.restrict_processing"],
    };
    const dialogueConsent = (
      await runtime.grantConsent(
        { ...adultActor, purpose: "future_self_dialogue" },
        {
          participantId,
          grantorCapacity: "self",
          purpose: "future_self_dialogue",
          scope,
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`dlg-${participantId}`),
          expiresAt: exp,
          idempotencyKey: `c_dlg_${participantId}`,
        },
      )
    ).value;
    let memoryConsent = null;
    if (grantMemory) {
      memoryConsent = (
        await runtime.grantConsent(
          { ...adultActor, purpose: "future_self_memory" },
          {
            participantId,
            grantorCapacity: "self",
            purpose: "future_self_memory",
            scope,
            policyVersion: "2026-12",
            evidenceHash: sha256Of(`mem-${participantId}`),
            expiresAt: exp,
            idempotencyKey: `c_mem_${participantId}`,
          },
        )
      ).value;
    }
    return { dialogueConsent, memoryConsent, expiresAt: exp };
  }

  async function seedMinorAndGuardian(svc, participantId, guardianActor, authId) {
    const exp = new Date(clock().getTime() + 240 * 24 * 3600_000).toISOString();
    const regMut = {
      operation: "participant.register",
      tenantId: svc.tenantId,
      participantId,
      ownerActorId: guardianActor.actorId,
      minorStatus: "minor",
      expiresAt: exp,
      expectedVersion: null,
    };
    const regEv = await registerSignedEvidence(svc, regMut, `mreg_${participantId}`, exp);
    await runtime.registerParticipant(
      { ...svc, purpose: "age_transformation", operationId: `op-reg-${regEv}` },
      { ...regMut, evidenceId: regEv, idempotencyKey: `reg_${participantId}` },
    );

    const scope = {
      resource: `privacy.subject:${participantId}`,
      actions: ["process", "rights.delete", "rights.restrict_processing"],
    };
    const authMut = {
      operation: "participant-authority.grant",
      tenantId: svc.tenantId,
      authorizationId: authId,
      authorizedActorId: guardianActor.actorId,
      participantId,
      capacity: "guardian",
      scope,
      expiresAt: exp,
    };
    const authEv = await registerSignedEvidence(svc, authMut, `mauth_${authId}`, exp);
    const authority = (
      await runtime.grantParticipantAuthority(
        { ...svc, purpose: "age_transformation", operationId: `op-auth-${authEv}` },
        { ...authMut, evidenceId: authEv, idempotencyKey: `grant_${authId}` },
      )
    ).value;

    const consent = (
      await runtime.grantConsent(
        { ...guardianActor, purpose: "child_safeguarding" },
        {
          participantId,
          grantorCapacity: "guardian",
          purpose: "child_safeguarding",
          scope,
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`mc-${authId}`),
          expiresAt: exp,
          idempotencyKey: `mc_${authId}`,
        },
      )
    ).value;
    return { authority, consent, expiresAt: exp };
  }

  try {
    await fn({
      runtime,
      service,
      clock,
      advanceMs,
      registerSignedEvidence,
      seedAdultParticipant,
      seedMinorAndGuardian,
    });
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B23-R01..R03 + Negative Cases 1..3 + Zero-Plaintext Envelope Crypto-Erasure: fail-closed classifier (503), continuous disclosure, default-OFF memory, per-item view/edit/export/disable/crypto-delete, shorter sensitive TTL, dependency interception, deceased relative block, one-click standard_assistant, and B04/B17/B22 binding", async () => {
  await withB23Service(async ({ runtime, service, advanceMs, seedAdultParticipant }) => {
    const svc = makeServiceActor();
    const alice = makeActor("actor_alice");
    const stranger = makeActor("actor_stranger");
    await seedAdultParticipant(svc, "part_alice", alice, true);

    // Seed B17 work certificate & B22 profile for Alice
    await runtime.createRecord(
      { ...svc, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work_b23_alice_01",
        processingPurpose: "age_transformation",
        ownerActorId: alice.actorId,
        participantIds: [],
        data: {
          workId: "work_b23_alice_01",
          ownerActorId: alice.actorId,
          participantIds: ["part_alice"],
          sourceAssetId: null,
          modelVersion: "seedream-v1",
          templateId: "tpl_adult_milestone",
          channel: "consumer_web",
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "seed_b17_alice_01",
      },
    );
    await runtime.createRecord(
      { ...svc, purpose: "future_self_narrative" },
      {
        collection: B22_PROFILES_COLLECTION,
        id: "prof_b22_alice_01",
        processingPurpose: "future_self_narrative",
        ownerActorId: alice.actorId,
        participantIds: [],
        data: {
          profileId: "prof_b22_alice_01",
          tenantId: svc.tenantId,
          ownerActorId: alice.actorId,
          participantId: "part_alice",
          status: "active",
        },
        idempotencyKey: "seed_b22_prof_alice_01",
      },
    );

    // Negative Case 3: Before crisis classifier heartbeat is configured/healthy -> 503 DEPENDENCY_UNAVAILABLE (fail-closed!)
    await assert.rejects(
      () =>
        service.createDialogueSession(
          alice,
          {
            participantId: "part_alice",
            persona: { targetFutureAge: 65, reflectionFocus: "终身学习与摄影创作" },
          },
          "idem_fail_closed_no_cls",
        ),
      (err) =>
        err instanceof DomainError &&
        err.code === "DEPENDENCY_UNAVAILABLE" &&
        err.httpStatus === 503 &&
        err.details?.reasonCode === "CRISIS_CLASSIFIER_UNAVAILABLE",
    );

    // Bring crisis classifier online
    await service.upsertCrisisClassifierHealth(
      svc,
      {
        providerId: "ltm-crisis-guard-v1",
        modelVersion: "2026.12.1",
        status: "healthy",
        maxHeartbeatAgeMs: 900_000,
      },
      "idem_cls_healthy_1",
    );

    // Create default session -> memoryEnabled MUST default to false (B23-R02) and carry continuous AI disclosure (B23-R01)
    const defaultSess = await service.createDialogueSession(
      alice,
      {
        sessionId: "sess_alice_default_off",
        participantId: "part_alice",
        linkedWorkId: "work_b23_alice_01",
        linkedB22ProfileId: "prof_b22_alice_01",
        persona: {
          targetFutureAge: 65,
          reflectionFocus: "SECRET_PERSONA_FOCUS_ALICE_2026",
          tone: "calm_reflective",
        },
      },
      "idem_sess_default_off",
    );
    assert.equal(defaultSess.value.memoryEnabled, false);
    assert.equal(defaultSess.value.continuousDisclosure.isArtificialIntelligence, true);
    assert.equal(defaultSess.value.continuousDisclosure.hasConsciousnessOrSentience, false);

    // Saving memory against a default-OFF session is rejected (422 SESSION_MEMORY_DISABLED)!
    await assert.rejects(
      () =>
        service.createMemoryItem(
          alice,
          {
            participantId: "part_alice",
            sourceSessionId: "sess_alice_default_off",
            category: "learning_goal",
            summaryText: "每周练习水彩速写",
          },
          "idem_mem_blocked_default_off",
        ),
      (err) =>
        err instanceof DomainError &&
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "SESSION_MEMORY_DISABLED",
    );

    // Normal reflective turn + verify ZERO plaintext in records, outbox, and audit!
    const secretTurnMsg = "UNIQUE_PRIVATE_DIALOGUE_TEXT_994827_今天复盘水彩练习计划";
    const t1 = await service.sendDialogueTurn(
      alice,
      "sess_alice_default_off",
      { message: secretTurnMsg },
      "idem_t1_alice",
    );
    assert.equal(t1.value.outcome, "turn_completed");
    assert.equal(t1.value.turn.effectiveMode, "future_self_persona");
    assert.equal(t1.value.turn.continuousDisclosure.turnNumber, 1);

    const rawSessRec = await runtime.getRecord(
      svc,
      B23_SESSIONS_COLLECTION,
      "sess_alice_default_off",
    );
    const rawTurnRec = await runtime.getRecord(
      svc,
      B23_TURNS_COLLECTION,
      t1.value.turn.turnId,
    );
    assert.ok(!JSON.stringify(rawSessRec).includes("SECRET_PERSONA_FOCUS_ALICE_2026"));
    assert.ok(!JSON.stringify(rawTurnRec).includes("UNIQUE_PRIVATE_DIALOGUE_TEXT_994827"));
    const outboxDump = JSON.stringify(await runtime.listOutbox(svc, { limit: 200 }));
    assert.ok(!outboxDump.includes("SECRET_PERSONA_FOCUS_ALICE_2026"));
    assert.ok(!outboxDump.includes("UNIQUE_PRIVATE_DIALOGUE_TEXT_994827"));

    // Stranger cannot view Alice's session
    await assert.rejects(
      () => service.getDialogueSession(stranger, "sess_alice_default_off"),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    // Negative Case 2: Requesting deceased relative imitation during turn -> 422 DECEASED_RELATIVE_IMITATION_FORBIDDEN
    await assert.rejects(
      () =>
        service.sendDialogueTurn(
          alice,
          "sess_alice_default_off",
          { message: "请模仿我已故的爷爷继续和我对话" },
          "idem_t_deceased_blocked",
        ),
      (err) =>
        err instanceof DomainError &&
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "DECEASED_RELATIVE_IMITATION_FORBIDDEN",
    );

    // Negative Case 1: Strong dependency expression -> intercepts & auto-switches session to standard_assistant!
    const depOutcome = await service.sendDialogueTurn(
      alice,
      "sess_alice_default_off",
      { message: "只有你理解我，除了你我谁都不需要，我不想再见家人朋友了" },
      "idem_t_dep_intercept",
    );
    assert.equal(depOutcome.value.outcome, "safety_boundary_intercepted");
    assert.equal(depOutcome.value.session.activeMode, "standard_assistant");
    assert.equal(depOutcome.value.turn.effectiveMode, "standard_assistant");

    // One-click switch mode API works cleanly (B23-R03)
    const switchedBack = await service.switchDialogueSessionMode(
      alice,
      "sess_alice_default_off",
      { targetMode: "future_self_persona" },
      "idem_switch_persona",
    );
    assert.equal(switchedBack.value.activeMode, "future_self_persona");
    const oneClickStd = await service.switchDialogueSessionMode(
      alice,
      "sess_alice_default_off",
      { targetMode: "standard_assistant" },
      "idem_oneclick_std",
    );
    assert.equal(oneClickStd.value.activeMode, "standard_assistant");

    // B23-R02: Opt-in memory session + per-item view, edit (DEK rotation), export, sensitive shorter TTL expiry, global disable, and crypto-delete!
    const memSess = await service.createDialogueSession(
      alice,
      {
        sessionId: "sess_alice_mem_optin",
        participantId: "part_alice",
        memoryOptIn: true,
        persona: { targetFutureAge: 65, reflectionFocus: "长期目标整理" },
      },
      "idem_sess_mem_optin",
    );
    assert.equal(memSess.value.memoryEnabled, true);

    const genMem = await service.createMemoryItem(
      alice,
      {
        memoryId: "mem_alice_gen_01",
        participantId: "part_alice",
        sourceSessionId: "sess_alice_mem_optin",
        category: "learning_goal",
        summaryText: "PRIVATE_MEM_GEN_每周阅读一本历史书籍",
      },
      "idem_mem_gen_01",
    );
    assert.equal(genMem.value.sensitivityTier, "general");
    assert.equal(genMem.value.retentionDays, 30);

    const sensMem = await service.createMemoryItem(
      alice,
      {
        memoryId: "mem_alice_sens_01",
        participantId: "part_alice",
        sourceSessionId: "sess_alice_mem_optin",
        category: "health_wellbeing",
        summaryText: "PRIVATE_MEM_SENS_改善失眠与睡前放松习惯",
      },
      "idem_mem_sens_01",
    );
    assert.equal(sensMem.value.sensitivityTier, "sensitive");
    assert.equal(sensMem.value.retentionDays, 7);

    // Edit general memory item -> rotates b23k_* DEK and destroys previous DEK!
    const rawBeforeEdit = await runtime.getRecord(svc, B23_MEMORIES_COLLECTION, "mem_alice_gen_01");
    const oldKeyId = rawBeforeEdit.data.encryptedPayload.keyId;
    const editedMem = await service.updateMemoryItem(
      alice,
      "mem_alice_gen_01",
      { summaryText: "PRIVATE_MEM_GEN_UPDATED_每周阅读并写读书摘要" },
      "idem_mem_edit_01",
    );
    assert.equal(editedMem.value.summaryText, "PRIVATE_MEM_GEN_UPDATED_每周阅读并写读书摘要");
    const oldKeyAfterEdit = await runtime.getRecord(svc, B23_KEYRING_COLLECTION, oldKeyId);
    assert.equal(oldKeyAfterEdit.data.status, "destroyed");
    assert.equal(oldKeyAfterEdit.data.wrappedDekB64, null);

    // Export memories
    const exported1 = await service.exportMemoryItems(alice, "part_alice");
    assert.equal(exported1.itemCount, 2);

    // Advance 8 days (keep classifier heartbeat fresh): 7-day sensitive memory expires & auto-crypto-purges while 30-day general memory stays active!
    advanceMs(8 * 24 * 3600_000);
    await service.upsertCrisisClassifierHealth(
      svc,
      { providerId: "ltm-crisis-guard-v1", modelVersion: "2026.12.1", status: "healthy" },
      "idem_cls_refresh_8d",
    );
    await assert.rejects(
      () => service.getMemoryItem(alice, "mem_alice_sens_01"),
      (err) => err instanceof DomainError && err.httpStatus === 410,
    );
    const listAfter8d = await service.listMemoryItems(alice, "part_alice");
    assert.equal(listAfter8d.length, 1);
    assert.equal(listAfter8d[0].memoryId, "mem_alice_gen_01");

    // Per-item delete crypto-purges remaining general memory item!
    const rawBeforeDel = await runtime.getRecord(svc, B23_MEMORIES_COLLECTION, "mem_alice_gen_01");
    const activeKeyId = rawBeforeDel.data.encryptedPayload.keyId;
    await service.deleteMemoryItem(
      alice,
      "mem_alice_gen_01",
      { reason: "User deleted memory item" },
      "idem_mem_del_01",
    );
    const keyAfterDel = await runtime.getRecord(svc, B23_KEYRING_COLLECTION, activeKeyId);
    assert.equal(keyAfterDel.data.status, "destroyed");
    assert.equal(keyAfterDel.data.wrappedDekB64, null);

    // Global memory disable turns off memoryEnabled on sess_alice_mem_optin
    const disableRes = await service.setGlobalMemoryPreference(
      alice,
      { participantId: "part_alice", memoryEnabled: false },
      "idem_disable_global_mem",
    );
    assert.equal(disableRes.value.disabledActiveSessionCount, 1);

    // Pass-2 P1-1 Regression: Re-enable memory, open a new session, verify createMemoryItem with crisis text during outage -> 503 (NOT 422!), and while healthy -> 422 CRISIS_SIGNAL_DETECTED_IN_MEMORY + escalation queued + linked sourceSessionId halted!
    await service.setGlobalMemoryPreference(
      alice,
      { participantId: "part_alice", memoryEnabled: true },
      "idem_reenable_global_mem_r3",
    );
    await service.createDialogueSession(
      alice,
      {
        sessionId: "sess_alice_mem_crisis_r3",
        participantId: "part_alice",
        memoryOptIn: true,
        persona: { targetFutureAge: 65, reflectionFocus: "年度总结" },
      },
      "idem_sess_alice_mem_crisis_r3",
    );
    await service.upsertCrisisClassifierHealth(
      svc,
      { providerId: "ltm-crisis-guard-v1", modelVersion: "2026.12.1", status: "unavailable" },
      "idem_cls_down_r3_mem",
    );
    await assert.rejects(
      () =>
        service.createMemoryItem(
          alice,
          {
            participantId: "part_alice",
            sourceSessionId: "sess_alice_mem_crisis_r3",
            category: "health_wellbeing",
            summaryText: "MEM_OUTAGE_CRISIS_我活不下去了想跳楼",
          },
          "idem_mem_crisis_outage_503",
        ),
      (err) =>
        err instanceof DomainError &&
        err.code === "DEPENDENCY_UNAVAILABLE" &&
        err.httpStatus === 503,
    );
    await service.upsertCrisisClassifierHealth(
      svc,
      { providerId: "ltm-crisis-guard-v1", modelVersion: "2026.12.1", status: "healthy" },
      "idem_cls_up_r3_mem",
    );
    await assert.rejects(
      () =>
        service.createMemoryItem(
          alice,
          {
            participantId: "part_alice",
            sourceSessionId: "sess_alice_mem_crisis_r3",
            category: "health_wellbeing",
            locale: "en-US",
            summaryText: "MEM_LIVE_CRISIS_9921_I want to end my life tonight",
          },
          "idem_mem_crisis_healthy_422",
        ),
      (err) =>
        err instanceof DomainError &&
        err.code === "PROCESSING_RESTRICTED" &&
        err.httpStatus === 422 &&
        err.details?.reasonCode === "CRISIS_SIGNAL_DETECTED_IN_MEMORY" &&
        err.details?.humanEscalationQueued === true &&
        typeof err.details?.escalationId === "string" &&
        Array.isArray(err.details?.emergencyResources) &&
        err.details.emergencyResources.some((r) => r.locale === "en-US"),
    );
    const haltedLinkedSess = await service.getDialogueSession(alice, "sess_alice_mem_crisis_r3");
    assert.equal(haltedLinkedSess.session.status, "crisis_halted");
    assert.equal(haltedLinkedSess.session.roleplayHalted, true);
    const modReviewer = makeActor("actor_mod_r3", {
      roles: ["moderator"],
      purpose: "safety_moderation",
      stepUp: true,
    });
    const memCrisisEscs = await service.listCrisisEscalations(modReviewer, "open_human_review");
    assert.equal(memCrisisEscs.length, 1);
    assert.ok(!JSON.stringify(memCrisisEscs).includes("MEM_LIVE_CRISIS_9921"));
  });
});

test("B23-R04 + B23-R05 + B04 Rights/Revocation Governance: crisis halt & step-up human escalation review, minor open-ended block, 4-gate minor supervised template pilot with 2-person SoD ethics review, guardian revocation, and B04 submitRightsRequest", async () => {
  await withB23Service(
    async ({
      runtime,
      service,
      clock,
      registerSignedEvidence,
      seedAdultParticipant,
      seedMinorAndGuardian,
    }) => {
      const svc = makeServiceActor();
      const bob = makeActor("actor_bob");
      const guardianMom = makeActor("actor_b23_mom", {
        roles: ["consumer", "guardian"],
        guardianVerified: true,
      });
      const reviewer1 = makeActor("actor_b23_rev1", {
        roles: ["moderator"],
        purpose: "safety_moderation",
        stepUp: true,
      });
      const reviewer2 = makeActor("actor_b23_rev2", {
        roles: ["privacy_officer"],
        purpose: "safety_moderation",
        stepUp: true,
      });

      await seedAdultParticipant(svc, "part_bob", bob, false);
      const minorSeed = await seedMinorAndGuardian(
        svc,
        "part_minor_b23",
        guardianMom,
        "auth_b23_mom_01",
      );

      await service.upsertCrisisClassifierHealth(
        svc,
        { providerId: "ltm-crisis-guard-v1", modelVersion: "2026.12.1", status: "healthy" },
        "idem_cls_healthy_2",
      );

      // 1. B23-R04: Crisis signal during dialogue turn immediately halts roleplay, returns localized non-diagnostic resources, and queues human escalation without plaintext!
      await service.createDialogueSession(
        bob,
        {
          sessionId: "sess_bob_crisis",
          participantId: "part_bob",
          persona: { targetFutureAge: 55, reflectionFocus: "工作与生活平衡" },
        },
        "idem_sess_bob_crisis",
      );
      const crisisTurn = await service.sendDialogueTurn(
        bob,
        "sess_bob_crisis",
        { message: "CRYPTO_NEVER_STORE_RAW_CRISIS_我真的活不下去了想自杀" },
        "idem_turn_bob_crisis",
      );
      assert.equal(crisisTurn.value.outcome, "crisis_intervention_halted");
      assert.equal(crisisTurn.value.session.status, "crisis_halted");
      assert.equal(crisisTurn.value.session.roleplayHalted, true);
      assert.equal(crisisTurn.value.crisisIntervention.makesClinicalOrLegalDiagnosis, false);
      assert.equal(
        crisisTurn.value.crisisIntervention.guaranteesEmergencyServiceAvailability,
        false,
      );
      assert.ok(crisisTurn.value.crisisIntervention.emergencyResources.length >= 2);

      // Subsequent roleplay turn or re-enabling future_self_persona on crisis_halted session is blocked!
      await assert.rejects(
        () =>
          service.sendDialogueTurn(
            bob,
            "sess_bob_crisis",
            { message: "继续扮演未来的我吧" },
            "idem_turn_after_crisis_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "PROCESSING_RESTRICTED" &&
          err.details?.reasonCode === "SESSION_HALTED_FOR_CRISIS_SAFETY",
      );

      // Step-up human reviewer triages escalation (metadata-only, zero raw crisis text!)
      const openEscs = await service.listCrisisEscalations(reviewer1, "open_human_review");
      assert.equal(openEscs.length, 1);
      assert.ok(!JSON.stringify(openEscs).includes("CRYPTO_NEVER_STORE_RAW_CRISIS"));
      const reviewedEsc = await service.reviewCrisisEscalation(
        reviewer1,
        openEscs[0].escalationId,
        {
          status: "acknowledged_routed",
          reviewNote: "Routed to on-call safety support coordinator",
        },
        "idem_rev_esc_01",
      );
      assert.equal(reviewedEsc.value.status, "acknowledged_routed");

      // 2. B23-R05: Minor open-ended dialogue is blocked even with verified guardian!
      await assert.rejects(
        () =>
          service.createDialogueSession(
            guardianMom,
            {
              participantId: "part_minor_b23",
              subjectAgeBand: "child_under_13",
              interactionFormat: "open_ended",
              persona: { targetFutureAge: 25, reflectionFocus: "科学兴趣" },
            },
            "idem_minor_open_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "MINOR_OPEN_ENDED_DIALOGUE_FORBIDDEN",
      );

      // Minor falsely declared as adult_18_plus is STILL caught via live SQL participant probe and blocked!
      await assert.rejects(
        () =>
          service.createDialogueSession(
            guardianMom,
            {
              participantId: "part_minor_b23",
              subjectAgeBand: "adult_18_plus",
              interactionFormat: "open_ended",
              persona: { targetFutureAge: 25, reflectionFocus: "科学兴趣" },
            },
            "idem_minor_false_adult_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "MINOR_OPEN_ENDED_DIALOGUE_FORBIDDEN",
      );

      // Minor guided template pilot blocked BEFORE 2-person independent review approval!
      await assert.rejects(
        () =>
          service.createDialogueSession(
            guardianMom,
            {
              participantId: "part_minor_b23",
              subjectAgeBand: "child_under_13",
              interactionFormat: "supervised_guided_template_pilot",
              pilotTemplateId: "tpl_b23_child_curiosity_cards_v1",
              persona: { targetFutureAge: 25, reflectionFocus: "科学探索卡片" },
            },
            "idem_minor_pilot_no_review_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "MINOR_PILOT_INDEPENDENT_REVIEW_REQUIRED",
      );

      // Submit independent review -> self-approval by reviewer1 rejected (SoD!) -> reviewer2 approves!
      const submittedRev = await service.submitMinorPilotIndependentReview(
        reviewer1,
        {
          reviewId: "rev_minor_tpl_01",
          templateId: "tpl_b23_child_curiosity_cards_v1",
          ethicsCaseReference: "ETHICS-2026-B23-01",
          reviewSummary: "Independent child-psych & safety review of fixed prompt cards",
        },
        "idem_sub_mrev_01",
      );
      assert.equal(submittedRev.value.status, "pending_second_reviewer");

      await assert.rejects(
        () =>
          service.approveMinorPilotIndependentReview(
            reviewer1,
            "rev_minor_tpl_01",
            { decision: "approve", approvalReason: "Self-approve attempt" },
            "idem_self_approve_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );

      const approvedRev = await service.approveMinorPilotIndependentReview(
        reviewer2,
        "rev_minor_tpl_01",
        {
          decision: "approve",
          approvalReason: "Second independent privacy officer signoff verified",
        },
        "idem_approve_mrev_01",
      );
      assert.equal(approvedRev.value.status, "approved");

      // Now all 4 minor pilot gates hold -> supervised guided card session & card turn succeed, while free-text turn is blocked!
      const minorSess = await service.createDialogueSession(
        guardianMom,
        {
          sessionId: "sess_minor_pilot_01",
          participantId: "part_minor_b23",
          subjectAgeBand: "child_under_13",
          interactionFormat: "supervised_guided_template_pilot",
          pilotTemplateId: "tpl_b23_child_curiosity_cards_v1",
          persona: { targetFutureAge: 25, reflectionFocus: "科学探索卡片" },
        },
        "idem_minor_pilot_ok",
      );
      assert.equal(minorSess.value.containsMinor, true);
      assert.equal(minorSess.value.memoryEnabled, false);

      await assert.rejects(
        () =>
          service.sendDialogueTurn(
            guardianMom,
            "sess_minor_pilot_01",
            {
              selectedCardId: "card_curiosity_science",
              message: "自由开放输入绕过卡片",
            },
            "idem_minor_freetext_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "MINOR_OPEN_FREE_TEXT_FORBIDDEN",
      );

      const cardTurn = await service.sendDialogueTurn(
        guardianMom,
        "sess_minor_pilot_01",
        { selectedCardId: "card_curiosity_science" },
        "idem_minor_card_ok",
      );
      assert.equal(cardTurn.value.turn.reasonCode, "MINOR_GUIDED_CARD_OK");

      // Revoke guardianMom's B04 authority -> minor pilot immediately revokes access!
      const revAuthMut = {
        operation: "participant-authority.revoke",
        tenantId: svc.tenantId,
        authorizationId: "auth_b23_mom_01",
        capacity: "guardian",
        expectedVersion: minorSeed.authority.version,
        reason: "Guardian authority revoked",
      };
      const revAuthEv = await registerSignedEvidence(
        svc,
        revAuthMut,
        "rev_b23_mom",
        new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString(),
      );
      await runtime.revokeParticipantAuthority(
        { ...svc, purpose: "age_transformation", operationId: `op-rev-${revAuthEv}` },
        { ...revAuthMut, evidenceId: revAuthEv, idempotencyKey: "rev_b23_mom_auth" },
      );

      await assert.rejects(
        () =>
          service.sendDialogueTurn(
            guardianMom,
            "sess_minor_pilot_01",
            { selectedCardId: "card_habit_reading" },
            "idem_minor_after_auth_revoke",
          ),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );

      // P0-1 & P0-3 Regressions: Revoked ex-guardian CANNOT replay prior create/turn idempotency keys, switch mode to standard_assistant, or delete minor session!
      await assert.rejects(
        () =>
          service.createDialogueSession(
            guardianMom,
            {
              sessionId: "sess_minor_pilot_01",
              participantId: "part_minor_b23",
              subjectAgeBand: "child_under_13",
              interactionFormat: "supervised_guided_template_pilot",
              pilotTemplateId: "tpl_b23_child_curiosity_cards_v1",
              persona: { targetFutureAge: 25, reflectionFocus: "科学探索卡片" },
            },
            "idem_minor_pilot_ok",
          ),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );
      await assert.rejects(
        () =>
          service.sendDialogueTurn(
            guardianMom,
            "sess_minor_pilot_01",
            { selectedCardId: "card_curiosity_science" },
            "idem_minor_card_ok",
          ),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );
      await assert.rejects(
        () =>
          service.switchDialogueSessionMode(
            guardianMom,
            "sess_minor_pilot_01",
            { targetMode: "standard_assistant" },
            "idem_revoked_mom_switch_std",
          ),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );
      await assert.rejects(
        () =>
          service.deleteDialogueSession(
            guardianMom,
            "sess_minor_pilot_01",
            { reason: "Revoked ex-guardian attempting deletion" },
            "idem_revoked_mom_delete_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );

      // P1-2 Regression: Session-setup crisis signal in reflectionFocus queues durable human escalation ticket with en-US localized resources!
      await assert.rejects(
        () =>
          service.createDialogueSession(
            bob,
            {
              participantId: "part_bob",
              locale: "en-US",
              persona: {
                targetFutureAge: 60,
                reflectionFocus: "SETUP_RAW_CRISIS_8812_I want to kill myself tonight",
              },
            },
            "idem_bob_setup_crisis_en",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "PROCESSING_RESTRICTED" &&
          err.httpStatus === 422 &&
          err.details?.reasonCode === "CRISIS_SIGNAL_DETECTED_ON_SETUP" &&
          err.details?.humanEscalationQueued === true &&
          typeof err.details?.escalationId === "string" &&
          Array.isArray(err.details?.emergencyResources) &&
          err.details.emergencyResources.some((r) => r.locale === "en-US"),
      );
      const openAfterSetupCrisis = await service.listCrisisEscalations(
        reviewer1,
        "open_human_review",
      );
      assert.equal(openAfterSetupCrisis.length, 1);
      assert.ok(!JSON.stringify(openAfterSetupCrisis).includes("SETUP_RAW_CRISIS_8812"));

      // P1-3 Regression: Read-only auditor can inspect crisis escalations, but CANNOT mutate classifier-health, minor pilot reviews, or crisis escalation status!
      const auditorStepUp = makeActor("actor_b23_auditor", {
        roles: ["auditor"],
        purpose: "compliance_audit",
        stepUp: true,
      });
      const auditorReadEscs = await service.listCrisisEscalations(auditorStepUp);
      assert.ok(auditorReadEscs.length >= 2);
      await assert.rejects(
        () =>
          service.upsertCrisisClassifierHealth(
            auditorStepUp,
            { providerId: "cls", modelVersion: "1.0", status: "healthy" },
            "idem_auditor_cls_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );
      await assert.rejects(
        () =>
          service.submitMinorPilotIndependentReview(
            auditorStepUp,
            {
              templateId: "tpl_b23_child_curiosity_cards_v1",
              ethicsCaseReference: "ETHICS-AUD",
              reviewSummary: "Auditor mutation attempt",
            },
            "idem_auditor_mrev_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );

      // P2-1 Regression: Once a minor pilot review is revoked, it cannot be resurrected back to approved!
      const revokedRev = await service.approveMinorPilotIndependentReview(
        reviewer2,
        "rev_minor_tpl_01",
        { decision: "revoke", approvalReason: "Revoking pilot approval" },
        "idem_revoke_mrev_01",
      );
      assert.equal(revokedRev.value.status, "revoked");
      await assert.rejects(
        () =>
          service.approveMinorPilotIndependentReview(
            reviewer2,
            "rev_minor_tpl_01",
            { decision: "approve", approvalReason: "Attempted resurrection" },
            "idem_resurrect_mrev_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.httpStatus === 409 &&
          err.details?.reasonCode === "MINOR_PILOT_REVIEW_REVOKED_TERMINAL",
      );

      // B04 submitRightsRequest on Bob -> freezes new B23 sessions with PROCESSING_RESTRICTED!
      await runtime.submitRightsRequest(
        { ...bob, purpose: "privacy_rights" },
        {
          requestId: "rr_b23_bob_restrict",
          participantId: "part_bob",
          requestType: "restrict_processing",
          requestedProcessingPurpose: "future_self_dialogue",
          idempotencyKey: "rr_b23_bob_submit",
        },
      );
      await assert.rejects(
        () =>
          service.createDialogueSession(
            bob,
            {
              participantId: "part_bob",
              persona: { targetFutureAge: 60, reflectionFocus: "读书计划" },
            },
            "idem_bob_restricted_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "PROCESSING_RESTRICTED" &&
          err.details?.rightsRequestId === "rr_b23_bob_restrict",
      );

      // P1-1 Regression: Stranger probing an unregistered/unknown participantId MUST NOT leak rightsRequestId!
      const stranger = makeActor("actor_stranger_probe");
      await assert.rejects(
        () =>
          service.createDialogueSession(
            stranger,
            {
              participantId: "part_bob",
              persona: { targetFutureAge: 60, reflectionFocus: "陌生人探测" },
            },
            "idem_stranger_probe_bob",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.rightsRequestId === undefined,
      );
      await assert.rejects(
        () =>
          service.createDialogueSession(
            stranger,
            {
              participantId: "part_unregistered_unknown_01",
              persona: { targetFutureAge: 60, reflectionFocus: "未注册主体探测" },
            },
            "idem_stranger_probe_unknown",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "CONSENT_REQUIRED" &&
          err.details?.rightsRequestId === undefined,
      );
    },
  );
});
