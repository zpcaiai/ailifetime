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
import { B11_ASSETS_COLLECTION } from "../dist/b11-family-library-service.js";
import { B19_FREEZES_COLLECTION } from "../dist/b19-family-graph-service.js";
import { B20_SCENES_COLLECTION, B20_WITHDRAWALS_COLLECTION } from "../dist/b20-multi-person-scenes-service.js";
import { B21_ESCALATIONS_COLLECTION } from "../dist/b21-child-safeguards-service.js";
import { B22_NARRATIVES_COLLECTION } from "../dist/b22-future-self-narrative-service.js";
import { B23_SESSIONS_COLLECTION, B23_TURNS_COLLECTION } from "../dist/b23-future-self-dialogue-service.js";
import {
  B24_DELIVERABLES_COLLECTION,
  createB24AnnualArchiveRitualsService,
} from "../dist/b24-annual-archive-rituals-service.js";

function sha256Of(v) {
  const s = typeof v === "string" ? v : canonicalJson(v);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function makeActor(actorId, overrides = {}) {
  return {
    actorId,
    tenantId: "tenant_b24_svc",
    identityKind: "consumer",
    roles: ["consumer", "guardian", "household_admin"],
    guardianVerified: true,
    permissions: [
      "record:create",
      "record:read",
      "record:write",
      "consent:grant",
      "consent:grant:self",
      "consent:withdraw",
      "rights-request:create",
      "rights-request:read:self",
    ],
    purpose: "annual_archive",
    requestId: `req-${actorId}-${Math.random().toString(36).slice(2, 8)}`,
    stepUp: true,
    stepUpExpiresAt: "2027-01-01T06:10:00.000Z",
    ...overrides,
  };
}

async function withB24Harness(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b24-svc-"));
  let currentMs = Date.parse("2027-01-01T06:00:00.000Z"); // 14:00 UTC+8 (outside quiet hours 22:00..08:00)
  const clock = () => new Date(currentMs);
  const advanceMs = (delta) => {
    currentMs += delta;
  };

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b24-svc-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "ltm.sqlite"),
    clock: { now: clock },
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
  });

  const svcActor = {
    actorId: "svc_b24_seeder",
    tenantId: "tenant_b24_svc",
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
    purpose: "annual_archive",
    requestId: "req_svc_b24",
    stepUp: true,
  };

  async function registerSignedEvidence(mutation, tag, expiresAt) {
    const evidenceId = `ev_${tag}_${randomUUID().slice(0, 8)}`;
    const signed = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId,
        tenantId: svcActor.tenantId,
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
    await runtime.registerExternalEvidence(svcActor, {
      evidence: signed,
      idempotencyKey: `reg_${evidenceId}`,
    });
    return evidenceId;
  }

  async function registerAdult(participantId, ownerActor, purposes = ["annual_archive", "family_library", "age_transformation"]) {
    const exp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const mut = {
      operation: "participant.register",
      tenantId: svcActor.tenantId,
      participantId,
      ownerActorId: ownerActor.actorId,
      minorStatus: "adult",
      expiresAt: exp,
      expectedVersion: null,
    };
    const ev = await registerSignedEvidence(mut, `adult_${participantId}`, exp);
    await runtime.registerParticipant(
      { ...svcActor, purpose: "age_transformation", operationId: `op-reg-${ev}` },
      { ...mut, evidenceId: ev, idempotencyKey: `reg_${participantId}` },
    );
    const scope = {
      resource: `privacy.subject:${participantId}`,
      actions: ["process", "rights.delete", "rights.restrict_processing", "share", "transform"],
    };
    const consentIds = {};
    for (const purpose of purposes) {
      const c = await runtime.grantConsent(
        { ...ownerActor, purpose },
        {
          participantId,
          grantorCapacity: "self",
          purpose,
          scope,
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`c-${participantId}-${purpose}`),
          expiresAt: exp,
          idempotencyKey: `c_${participantId}_${purpose}`,
        },
      );
      consentIds[purpose] = c.value.id;
    }
    return { expiresAt: exp, consentIds };
  }

  async function registerMinor(participantId, guardianActor, authId, purposes = ["annual_archive", "family_library", "age_transformation"]) {
    const exp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const regMut = {
      operation: "participant.register",
      tenantId: svcActor.tenantId,
      participantId,
      ownerActorId: guardianActor.actorId,
      minorStatus: "minor",
      expiresAt: exp,
      expectedVersion: null,
    };
    const regEv = await registerSignedEvidence(regMut, `mreg_${participantId}`, exp);
    await runtime.registerParticipant(
      { ...svcActor, purpose: "age_transformation", operationId: `op-reg-${regEv}` },
      { ...regMut, evidenceId: regEv, idempotencyKey: `reg_${participantId}` },
    );
    const scope = {
      resource: `privacy.subject:${participantId}`,
      actions: ["process", "rights.delete", "rights.restrict_processing", "transform"],
    };
    const authMut = {
      operation: "participant-authority.grant",
      tenantId: svcActor.tenantId,
      authorizationId: authId,
      authorizedActorId: guardianActor.actorId,
      participantId,
      capacity: "guardian",
      scope,
      expiresAt: exp,
    };
    const authEv = await registerSignedEvidence(authMut, `mauth_${authId}`, exp);
    await runtime.grantParticipantAuthority(
      { ...svcActor, purpose: "age_transformation", operationId: `op-auth-${authEv}` },
      { ...authMut, evidenceId: authEv, idempotencyKey: `grant_${authId}` },
    );
    for (const purpose of purposes) {
      await runtime.grantConsent(
        { ...guardianActor, purpose },
        {
          participantId,
          grantorCapacity: "guardian",
          purpose,
          scope,
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`mc-${participantId}-${purpose}`),
          expiresAt: exp,
          idempotencyKey: `mc_${participantId}_${purpose}`,
        },
      );
    }
    return exp;
  }

  async function promoteParticipantToAdultInB04(participantId, newAdultOwnerActor, currentVersion = 1) {
    const exp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const mut = {
      operation: "participant.register",
      tenantId: svcActor.tenantId,
      participantId,
      ownerActorId: newAdultOwnerActor.actorId,
      minorStatus: "adult",
      expiresAt: exp,
      expectedVersion: currentVersion,
    };
    const ev = await registerSignedEvidence(mut, `promote_${participantId}`, exp);
    await runtime.registerParticipant(
      { ...svcActor, purpose: "age_transformation", operationId: `op-prom-${ev}` },
      { ...mut, evidenceId: ev, idempotencyKey: `prom_${participantId}_${currentVersion}` },
    );
  }

  try {
    const b24 = createB24AnnualArchiveRitualsService(runtime, { now: clock });
    await fn({
      runtime,
      svcActor,
      b24,
      registerAdult,
      registerMinor,
      promoteParticipantToAdultInB04,
      clock,
      advanceMs,
    });
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B24-R01, B24-R04, Constraint 1 & Negative Case 1: user-selected ritual subscription, reminder controls, immediate bereavement/estranged cutoff, and 1-click HMAC unsubscribe", async () => {
  await withB24Harness(async ({ b24, registerAdult }) => {
    const owner = makeActor("u_family_owner");
    const spouse = makeActor("u_spouse");
    await registerAdult("p_owner", owner);
    await registerAdult("p_spouse", spouse);

    // Reject date inference (B24-R01)
    await assert.rejects(
      () =>
        b24.createRitualSubscription(
          owner,
          {
            title: "推断纪念日",
            theme: "anniversary",
            scheduleSource: "exif_inferred",
            selectedMonth: 9,
            selectedDay: 18,
            participantIds: ["p_owner", "p_spouse"],
            reminderChannels: ["in_app"],
            longTermArchiveOptIn: true,
            reminderOptIn: true,
          },
          "idem_b24_infer_reject",
        ),
      /DATE_INFERENCE_FORBIDDEN|user_selected/u,
    );

    const created = await b24.createRitualSubscription(
      owner,
      {
        ritualId: "rit_wedding_anniv",
        title: "我们的结婚纪念日年度档案",
        theme: "anniversary",
        scheduleSource: "user_selected",
        selectedMonth: 10,
        selectedDay: 6,
        utcOffsetMinutes: 480,
        participantIds: ["p_owner", "p_spouse"],
        reminderChannels: ["in_app", "email"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
        frequency: "annual_once",
      },
      "idem_b24_create_ritual_1",
    );
    assert.equal(created.replayed, false);
    assert.equal(created.value.scheduleSource, "user_selected");
    assert.equal(created.value.dateInferenceApplied, false);
    assert.ok(created.value.oneClickUnsubscribeToken?.startsWith("b24unsub."));

    // Replay returns identical record
    const replayed = await b24.createRitualSubscription(
      owner,
      {
        ritualId: "rit_wedding_anniv",
        title: "我们的结婚纪念日年度档案",
        theme: "anniversary",
        scheduleSource: "user_selected",
        selectedMonth: 10,
        selectedDay: 6,
        utcOffsetMinutes: 480,
        participantIds: ["p_owner", "p_spouse"],
        reminderChannels: ["in_app", "email"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
        frequency: "annual_once",
      },
      "idem_b24_create_ritual_1",
    );
    assert.equal(replayed.replayed, true);

    // Manipulative shame/FOMO reminder copy rejected (B24-R04)
    await assert.rejects(
      () =>
        b24.updateReminderControls(
          owner,
          "rit_wedding_anniv",
          { customReminderMessage: "再不记录就晚了，别错过家人的未来后悔一辈子！" },
          "idem_b24_fomo_reject",
        ),
      /MANIPULATIVE_SHAME_FEAR_OR_FOMO_COPY_FORBIDDEN|missing the future/u,
    );

    // Dispatch succeeds during local daytime
    const disp1 = await b24.evaluateAndDispatchRitualReminder(
      owner,
      "rit_wedding_anniv",
      {},
      "idem_b24_disp_1",
    );
    assert.equal(disp1.value.dispatched, true);
    assert.equal(disp1.value.updatedDispatchCount, 1);

    // Constraint 1 & Negative Case 1: Deceased/estranged member sensitivity mode immediately shuts off pushes!
    const sens = await b24.setMemberSensitivityMode(
      owner,
      {
        participantId: "p_spouse",
        sensitivityMode: "deceased_immediate_cutoff",
        reasonNote: "亲人离世，停止一切主动纪念日推送并转入静默档案模式",
      },
      "idem_b24_sens_1",
    );
    assert.equal(sens.value.immediatePushCutoffApplied, true);
    assert.deepEqual(sens.value.affectedRitualIds, ["rit_wedding_anniv"]);

    const dispAfterBereavement = await b24.evaluateAndDispatchRitualReminder(
      owner,
      "rit_wedding_anniv",
      {},
      "idem_b24_disp_bereaved",
    );
    assert.equal(dispAfterBereavement.value.dispatched, false);
    assert.equal(dispAfterBereavement.value.decision.sensitiveModeActive, true);
    assert.equal(dispAfterBereavement.value.decision.harmfulAnniversaryPushBlocked, true);
    assert.ok(
      dispAfterBereavement.value.decision.suppressionReasons.includes(
        "SENSITIVE_DECEASED_OR_ESTRANGED_MEMBER_IMMEDIATE_CUTOFF",
      ),
    );

    // Create a second ritual and verify 1-click HMAC token unsubscribe without session headers
    const created2 = await b24.createRitualSubscription(
      owner,
      {
        ritualId: "rit_solo_review",
        title: "个人年度回顾",
        theme: "annual_review",
        scheduleSource: "user_selected",
        selectedMonth: 12,
        selectedDay: 28,
        participantIds: ["p_owner"],
        reminderChannels: ["email"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
      },
      "idem_b24_create_ritual_2",
    );
    const unsubReceipt = await b24.oneClickUnsubscribeByToken(
      created2.value.oneClickUnsubscribeToken,
    );
    assert.equal(unsubReceipt.unsubscribed, true);
    assert.equal(unsubReceipt.reminderOptIn, false);
    const afterUnsub = await b24.getRitualSubscription(owner, "rit_solo_review");
    assert.equal(afterUnsub.reminderOptIn, false);
    assert.ok(afterUnsub.unsubscribedAt !== null);
  });
});

test("B24-R02, B24-R03 & Negative Cases 2..3: non-medical annual comparison, cycle-scoped single-charge dedup, withdrawn photo/scene rejection, and 5-deliverable version/consent inheritance", async () => {
  await withB24Harness(async ({ runtime, svcActor, b24, registerAdult }) => {
    const owner = makeActor("u_refresh_owner");
    const elder = makeActor("u_elder");
    await registerAdult("p_refresh_owner", owner);
    await registerAdult("p_elder", elder);

    await b24.createRitualSubscription(
      owner,
      {
        ritualId: "rit_family_year",
        title: "家庭年度回顾与退休纪念",
        theme: "retirement",
        scheduleSource: "user_selected",
        selectedMonth: 6,
        selectedDay: 15,
        participantIds: ["p_refresh_owner", "p_elder"],
        reminderChannels: ["in_app"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
      },
      "idem_b24_rit_year",
    );

    // Reject medical / biological age diagnosis in annual refresh (B24-R02)
    await assert.rejects(
      () =>
        b24.createAnnualRefreshJob(
          owner,
          "rit_family_year",
          {
            cycleYear: 2027,
            previousAssetId: "asset_2026",
            currentAssetId: "asset_2027",
            userReflectionNote: "对比显示生理年龄偏高且存在皮肤病变医疗诊断信号",
            unitCostCredits: 15,
          },
          "idem_b24_med_reject",
        ),
      /MEDICAL_OR_PREDICTIVE_AGING_INTERPRETATION_FORBIDDEN|medical diagnosis/u,
    );

    // Negative Case 3: Duplicate annual refresh generation in same cycle charges ONCE (15 + 0 = 15)
    const [jobA, jobB] = await Promise.all([
      b24.createAnnualRefreshJob(
        owner,
        "rit_family_year",
        {
          cycleYear: 2027,
          previousAssetId: "asset_2026_ok",
          currentAssetId: "asset_2027_ok",
          previousArtisticWorkId: "work_2026_art",
          userReflectionNote: "今年一家人在院子里合影，笑容比去年艺术时间轴更灿烂",
          observedVisualHighlights: ["银发造型温暖自然"],
          unitCostCredits: 15,
        },
        "idem_b24_refresh_concurrent_a",
      ),
      b24.createAnnualRefreshJob(
        owner,
        "rit_family_year",
        {
          cycleYear: 2027,
          previousAssetId: "asset_2026_ok",
          currentAssetId: "asset_2027_ok",
          previousArtisticWorkId: "work_2026_art",
          userReflectionNote: "重复点击同年度同素材生成任务",
          unitCostCredits: 15,
        },
        "idem_b24_refresh_concurrent_b",
      ),
    ]);
    assert.equal(jobA.value.chargedCredits + jobB.value.chargedCredits, 15);
    const statuses = [jobA.value.billingStatus, jobB.value.billingStatus].sort();
    assert.deepEqual(statuses, ["charged_once", "deduplicated_zero_additional_charge"]);

    // P1-2: Idempotent replay of the deduplicated caller preserves chargedCredits === 0
    const dedupIdem =
      jobA.value.billingStatus === "deduplicated_zero_additional_charge"
        ? "idem_b24_refresh_concurrent_a"
        : "idem_b24_refresh_concurrent_b";
    const dedupNote =
      dedupIdem === "idem_b24_refresh_concurrent_a"
        ? "今年一家人在院子里合影，笑容比去年艺术时间轴更灿烂"
        : "重复点击同年度同素材生成任务";
    const dedupPayload = {
      cycleYear: 2027,
      previousAssetId: "asset_2026_ok",
      currentAssetId: "asset_2027_ok",
      previousArtisticWorkId: "work_2026_art",
      userReflectionNote: dedupNote,
      ...(dedupIdem === "idem_b24_refresh_concurrent_a"
        ? { observedVisualHighlights: ["银发造型温暖自然"] }
        : {}),
      unitCostCredits: 15,
    };
    const replayedDedup = await b24.createAnnualRefreshJob(
      owner,
      "rit_family_year",
      dedupPayload,
      dedupIdem,
    );
    assert.equal(replayedDedup.replayed, true);
    assert.equal(replayedDedup.value.chargedCredits, 0);
    assert.equal(replayedDedup.value.billingStatus, "deduplicated_zero_additional_charge");

    // Negative Case 2: Referencing a withdrawn/deleted photo in annual refresh fails closed
    await runtime.createRecord(svcActor, {
      collection: "media.deletion-receipts",
      id: "del_asset_revoked_2025",
      processingPurpose: "annual_archive",
      ownerActorId: owner.actorId,
      participantIds: [],
      data: { assetId: "asset_revoked_2025", deletedAt: "2027-01-01T05:00:00.000Z" },
      idempotencyKey: "seed_del_asset_2025",
    });
    await assert.rejects(
      () =>
        b24.createAnnualRefreshJob(
          owner,
          "rit_family_year",
          {
            cycleYear: 2028,
            previousAssetId: "asset_revoked_2025",
            currentAssetId: "asset_2027_ok",
            userReflectionNote: "尝试使用已撤回照片",
            unitCostCredits: 10,
          },
          "idem_b24_revoked_photo_reject",
        ),
      /REFERENCED_ASSET_WITHDRAWN_OR_DELETED|withdrawn/u,
    );

    // B24-R03: Create family_yearbook, growth_album, memorial_video, retirement_letter, and physical_gift_reorder
    const yearbook = await b24.createDeliverableOrGiftReorder(
      owner,
      "rit_family_year",
      {
        deliverableId: "deliv_yearbook_v2",
        deliverableKind: "family_yearbook",
        title: "2027 家庭年鉴精装版",
        referencedAssetIds: ["asset_2026_ok", "asset_2027_ok"],
        sourceArtifactVersion: "yearbook.v2.4",
        sourceTemplateVersion: "tpl.classic.v3",
        paidPermanentEntitlement: true,
      },
      "idem_b24_yearbook",
    );
    assert.equal(yearbook.value.versionAndAuthorizationInherited, true);
    assert.equal(yearbook.value.inheritedArtifactVersion, "yearbook.v2.4");

    const memorialVideo = await b24.createDeliverableOrGiftReorder(
      owner,
      "rit_family_year",
      {
        deliverableId: "deliv_mem_video_1",
        deliverableKind: "memorial_video",
        title: "家族纪念艺术短片",
        referencedAssetIds: ["asset_2026_ok"],
        containsMemorialDeceasedSubject: true,
        paidPermanentEntitlement: true,
      },
      "idem_b24_mem_video",
    );
    assert.ok(memorialVideo.value.visibleAiLabel.startsWith("AI 重构｜AI 生成合成"));

    await b24.createDeliverableOrGiftReorder(
      owner,
      "rit_family_year",
      {
        deliverableId: "deliv_retire_letter_1",
        deliverableKind: "retirement_letter",
        title: "致退休新篇章的温暖家书",
        dedicationNote: "愿退休后的每一天都自在从容",
        paidPermanentEntitlement: true,
      },
      "idem_b24_retire_letter",
    );

    const reorder = await b24.createDeliverableOrGiftReorder(
      owner,
      "rit_family_year",
      {
        deliverableId: "deliv_gift_reorder_1",
        parentDeliverableId: "deliv_yearbook_v2",
        deliverableKind: "physical_gift_reorder",
      },
      "idem_b24_gift_reorder",
    );
    assert.equal(reorder.value.reorderGenerationNumber, 2);
    assert.equal(reorder.value.inheritedArtifactVersion, "yearbook.v2.4");
    assert.equal(reorder.value.inheritedTemplateVersion, "tpl.classic.v3");
    assert.deepEqual(reorder.value.participantIds, ["p_refresh_owner", "p_elder"]);

    // If a referenced B20 scene had a member withdrawal, deliverable creation fails closed!
    await runtime.createRecord({ ...svcActor, purpose: "family_scene" }, {
      collection: B20_SCENES_COLLECTION,
      id: "b20_scene_halted",
      processingPurpose: "family_scene",
      ownerActorId: owner.actorId,
      participantIds: [],
      data: {
        sceneId: "b20_scene_halted",
        rootSceneId: "b20_scene_halted",
        participantIds: ["p_refresh_owner", "p_elder"],
        withdrawnParticipantIds: ["p_elder"],
        status: "member_withdrawn_halted",
      },
      idempotencyKey: "seed_b20_halted",
    });
    await runtime.createRecord({ ...svcActor, purpose: "family_scene" }, {
      collection: B20_WITHDRAWALS_COLLECTION,
      id: "b20_w_1",
      processingPurpose: "family_scene",
      ownerActorId: elder.actorId,
      participantIds: [],
      data: { rootSceneId: "b20_scene_halted", targetSceneId: "b20_scene_halted" },
      idempotencyKey: "seed_b20_w_1",
    });
    await assert.rejects(
      () =>
        b24.createDeliverableOrGiftReorder(
          owner,
          "rit_family_year",
          {
            deliverableKind: "growth_album",
            title: "引用已撤回多人场景的成长册",
            referencedB20SceneId: "b20_scene_halted",
          },
          "idem_b24_b20_withdrawn_reject",
        ),
      /REFERENCED_ASSET_WITHDRAWN_OR_DELETED|CONSENT_WITHDRAWN/u,
    );
  });
});

test("B24-R05 & Constraints 2..3: minor reaching majority reconfirmation gate, subscription expiry paid-permanent preservation, legacy steward scope, and open-format archive excluding B23 private dialogues", async () => {
  await withB24Harness(
    async ({ runtime, svcActor, b24, registerAdult, registerMinor, promoteParticipantToAdultInB04, clock }) => {
      const guardian = makeActor("u_guardian_parent");
      const cameOfAgeAdult = makeActor("u_child_turned_18", { guardianVerified: false, roles: ["consumer"] });
      const steward = makeActor("u_legacy_steward", { guardianVerified: false, roles: ["consumer"] });

      await registerAdult("p_parent", guardian);
      await registerMinor("p_child", guardian, "auth_child_1");

      await b24.createRitualSubscription(
        guardian,
        {
          ritualId: "rit_growth_18",
          title: "孩子成长册与毕业仪式",
          theme: "graduation",
          scheduleSource: "user_selected",
          selectedMonth: 7,
          selectedDay: 1,
          participantIds: ["p_parent", "p_child"],
          reminderChannels: ["in_app"],
          longTermArchiveOptIn: true,
          reminderOptIn: true,
        },
        "idem_b24_growth_rit",
      );

      const growthAlbum = await b24.createDeliverableOrGiftReorder(
        guardian,
        "rit_growth_18",
        {
          deliverableId: "deliv_growth_paid_perm",
          deliverableKind: "growth_album",
          title: "0-18 岁艺术成长纪念册（已付费永久版）",
          paidPermanentEntitlement: true,
        },
        "idem_b24_growth_album",
      );
      assert.equal(growthAlbum.value.paidPermanentEntitlement, true);

      // Seed a B11 paid permanent work and private B23 dialogue turns (which must NEVER appear in B24 archive!)
      await runtime.createRecord({ ...svcActor, purpose: "family_library" }, {
        collection: B11_ASSETS_COLLECTION,
        id: "b11_paid_perm_frame",
        processingPurpose: "family_library",
        ownerActorId: guardian.actorId,
        participantIds: [],
        data: {
          ownerActorId: guardian.actorId,
          participantIds: ["p_parent"],
          displayTitle: "已购实体相框永久数字母版",
          paidOrderStatus: "completed",
          lifecycleState: "active",
          contentSha256: sha256Of("b11:paid-frame-bytes"),
        },
        idempotencyKey: "seed_b11_paid_perm",
      });
      await runtime.createRecord({ ...svcActor, purpose: "future_self_dialogue" }, {
        collection: B23_SESSIONS_COLLECTION,
        id: "b23_priv_sess",
        processingPurpose: "future_self_dialogue",
        ownerActorId: guardian.actorId,
        participantIds: [],
        data: { sessionId: "b23_priv_sess", secretNote: "DO_NOT_EXPORT_B23_PRIVATE_DIALOGUE" },
        idempotencyKey: "seed_b23_sess",
      });
      await runtime.createRecord({ ...svcActor, purpose: "future_self_dialogue" }, {
        collection: B23_TURNS_COLLECTION,
        id: "b23_priv_turn_1",
        processingPurpose: "future_self_dialogue",
        ownerActorId: guardian.actorId,
        participantIds: [],
        data: { turnId: "b23_priv_turn_1", encryptedTurn: "SECRET_B23_CIPHERTEXT" },
        idempotencyKey: "seed_b23_turn",
      });

      // Constraint 2: Minor reaches legal majority -> freeze refresh, reorder & archive inclusion until adult self reconfirms!
      const maj = await b24.recordMinorMajorityTransition(
        guardian,
        { participantId: "p_child", reachedMajorityAt: clock().toISOString() },
        "idem_b24_maj_rec",
      );
      assert.equal(maj.value.status, "awaiting_adult_self_reconfirmation");

      await assert.rejects(
        () =>
          b24.createDeliverableOrGiftReorder(
            guardian,
            "rit_growth_18",
            {
              parentDeliverableId: "deliv_growth_paid_perm",
              deliverableKind: "physical_gift_reorder",
            },
            "idem_b24_blocked_until_adult_reconfirms",
          ),
        /ADULT_MAJORITY_RECONFIRMATION_REQUIRED|reached legal majority/u,
      );

      // Former guardian attempting to reconfirm on behalf of came-of-age adult is rejected!
      await promoteParticipantToAdultInB04("p_child", cameOfAgeAdult, 1);
      await assert.rejects(
        () =>
          b24.reconfirmAdultMajorityPermissions(
            guardian,
            { participantId: "p_child", reconfirmDataAndWorks: true },
            "idem_b24_guardian_proxy_reconfirm_reject",
          ),
        (err) =>
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "FORMER_GUARDIAN_CANNOT_RECONFIRM_ADULT_SUBJECT",
      );

      // Adult child grants direct 'self' B04 consent and reconfirms!
      const exp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
      await runtime.grantConsent(
        { ...cameOfAgeAdult, purpose: "annual_archive" },
        {
          participantId: "p_child",
          grantorCapacity: "self",
          purpose: "annual_archive",
          scope: { resource: "privacy.subject:p_child", actions: ["process", "share"] },
          policyVersion: "2026-12",
          evidenceHash: sha256Of("adult-self-consent-p_child"),
          expiresAt: exp,
          idempotencyKey: "c_adult_self_p_child",
        },
      );
      const reconfirmed = await b24.reconfirmAdultMajorityPermissions(
        cameOfAgeAdult,
        { participantId: "p_child", reconfirmDataAndWorks: true },
        "idem_b24_adult_self_reconfirm_ok",
      );
      assert.equal(reconfirmed.value.status, "adult_self_reconfirmed");
      assert.equal(reconfirmed.value.reconfirmedByAdultActorId, cameOfAgeAdult.actorId);

      // Reorder now succeeds after adult self-reconfirmation!
      const unlockedReorder = await b24.createDeliverableOrGiftReorder(
        guardian,
        "rit_growth_18",
        {
          deliverableId: "deliv_growth_reorder_after_18",
          parentDeliverableId: "deliv_growth_paid_perm",
          deliverableKind: "physical_gift_reorder",
        },
        "idem_b24_reorder_after_18",
      );
      assert.equal(unlockedReorder.value.versionAndAuthorizationInherited, true);

      // Constraint 3: Subscription expiry NEVER deletes paid permanent works!
      await assert.rejects(
        () =>
          b24.applySubscriptionExpiryState(
            guardian,
            "rit_growth_18",
            {
              subscriptionStatus: "expired",
              requestedDeletePaidPermanentIds: ["deliv_growth_paid_perm"],
            },
            "idem_b24_del_paid_reject",
          ),
        (err) =>
          err.code === "PROCESSING_RESTRICTED" &&
          err.details?.reasonCode ===
            "PAID_PERMANENT_WORK_DELETION_ON_SUBSCRIPTION_EXPIRY_FORBIDDEN",
      );

      const expEval = await b24.applySubscriptionExpiryState(
        guardian,
        "rit_growth_18",
        { subscriptionStatus: "expired" },
        "idem_b24_expire_ok",
      );
      assert.equal(expEval.value.paidPermanentWorksDeletedCount, 0);
      assert.ok(expEval.value.paidPermanentDeliverablesRetainedIds.includes("deliv_growth_paid_perm"));
      assert.ok(expEval.value.paidPermanentDeliverablesRetainedIds.includes("b11_paid_perm_frame"));

      const stillExists = await runtime.getRecord(
        svcActor,
        B24_DELIVERABLES_COLLECTION,
        "deliv_growth_paid_perm",
      );
      assert.equal(stillExists.deletedAt, null);

      // B24-R05: Configure legacy contact & closure plan + export open-format archive (owner & steward)
      const plan = await b24.configureLegacyContactAndClosurePlan(
        guardian,
        {
          legacyStewardActorId: steward.actorId,
          stewardDisplayName: "家庭遗产档案保管人",
          stewardScope: "download_consented_open_archive_only",
          waitingPeriodDays: 30,
          closureDirective: "transfer_consented_works_to_steward_then_erase",
          consentedTransferableDeliverableIds: ["deliv_growth_paid_perm"],
        },
        "idem_b24_legacy_plan",
      );
      assert.equal(plan.value.plan.privateB23DialogueTransferAllowed, false);
      assert.equal(plan.value.plan.newAiGenerationByStewardAllowed, false);

      const ownerExport = await b24.exportOpenFormatFamilyArchive(
        guardian,
        {},
        "idem_b24_owner_export",
      );
      assert.equal(
        ownerExport.value.archivePackage.archiveFormatStandard,
        "ltm.open-family-archive.bagit-jsonld.v1",
      );
      assert.equal(ownerExport.value.archivePackage.platformLockIn, false);
      assert.equal(ownerExport.value.archivePackage.privateB23DialogueTranscriptsExcluded, true);
      const serializedArchive = JSON.stringify(ownerExport.value);
      assert.ok(!serializedArchive.includes("DO_NOT_EXPORT_B23_PRIVATE_DIALOGUE"));
      assert.ok(!serializedArchive.includes("SECRET_B23_CIPHERTEXT"));
      assert.equal(ownerExport.value.archivePackage.includedItems.length, 3);

      const stewardExport = await b24.exportOpenFormatFamilyArchive(
        steward,
        { ownerActorId: guardian.actorId },
        "idem_b24_steward_export",
      );
      assert.equal(stewardExport.value.exportedByRole, "designated_legacy_steward");
      assert.deepEqual(
        stewardExport.value.archivePackage.includedItems.map((i) => i.itemId),
        ["deliv_growth_paid_perm"],
      );
    },
  );
});

test("B24 Pass-1 Adversarial Hardening (P0-1..P0-3, P1-1..P1-5, P2-1..P2-3): majority authority & direct B04 promotion gate, cross-actor B22/B11 hijack & group-photo participant union, subject-wide bereavement lock, colon-ID unsub, B21/B19 freeze cutoff, and reminder controls", async () => {
  await withB24Harness(
    async ({
      runtime,
      svcActor,
      b24,
      registerAdult,
      registerMinor,
      promoteParticipantToAdultInB04,
      clock,
      advanceMs,
    }) => {
      const guardian = makeActor("oidc:guardian:1");
      const adultChild = makeActor("oidc:child_18:1", { guardianVerified: false, roles: ["consumer"] });
      const intruder = makeActor("u_intruder", { guardianVerified: false, roles: ["consumer"] });
      const spouse = makeActor("u_estranged_spouse", { guardianVerified: false, roles: ["consumer"] });

      await registerAdult("p_guardian_2", guardian);
      await registerAdult("p_pure_adult", intruder);
      await registerAdult("p_estranged_spouse", spouse);
      await registerMinor("p_minor_auto", guardian, "auth_minor_auto_1");

      // P0-1a: Unrelated tenant actor cannot trigger recordMinorMajorityTransition on someone else's minor
      await assert.rejects(
        () =>
          b24.recordMinorMajorityTransition(
            intruder,
            { participantId: "p_minor_auto", reachedMajorityAt: clock().toISOString() },
            "idem_b24_p0_1_intruder",
          ),
        (err) =>
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "UNAUTHORIZED_MAJORITY_TRANSITION_ACTOR",
      );

      // P0-1b: Pure adult with zero minor history cannot be frozen via recordMinorMajorityTransition
      await assert.rejects(
        () =>
          b24.recordMinorMajorityTransition(
            intruder,
            { participantId: "p_pure_adult", reachedMajorityAt: clock().toISOString() },
            "idem_b24_p0_1_pure_adult",
          ),
        (err) =>
          err.code === "VALIDATION_FAILED" &&
          err.details?.reasonCode === "PARTICIPANT_NOT_ELIGIBLE_FOR_MAJORITY_TRANSITION",
      );

      // Create ritual with minor + colon-containing ritualId and actorId (P1-3)
      const colonRitual = await b24.createRitualSubscription(
        guardian,
        {
          ritualId: "ritual:colon:growth:1",
          title: "成长档案年度仪式",
          theme: "birthday",
          scheduleSource: "user_selected",
          selectedMonth: 5,
          selectedDay: 20,
          participantIds: ["p_guardian_2", "p_minor_auto"],
          reminderChannels: ["email"],
          longTermArchiveOptIn: true,
          reminderOptIn: true,
        },
        "idem_b24_colon_ritual",
      );
      assert.ok(colonRitual.value.oneClickUnsubscribeToken.startsWith("b24unsub."));

      // P0-3: Promote p_minor_auto directly to "adult" in B04 WITHOUT calling recordMinorMajorityTransition
      await promoteParticipantToAdultInB04("p_minor_auto", adultChild, 1);

      // Former guardian's minor-era consent must NOT satisfy annual refresh after B04 adult promotion!
      await assert.rejects(
        () =>
          b24.createAnnualRefreshJob(
            guardian,
            "ritual:colon:growth:1",
            {
              cycleYear: 2027,
              previousAssetId: "asset_g_2026",
              currentAssetId: "asset_g_2027",
              userReflectionNote: "温馨家庭艺术回顾",
              unitCostCredits: 10,
            },
            "idem_b24_p0_3_auto_block",
          ),
        (err) =>
          err.code === "CONSENT_REQUIRED" &&
          err.details?.reasonCode === "ADULT_MAJORITY_RECONFIRMATION_REQUIRED",
      );

      // Adult child grants direct 'self' B04 consent and calls reconfirmAdultMajorityPermissions directly (without prior transition record!)
      const exp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
      await runtime.grantConsent(
        { ...adultChild, purpose: "annual_archive" },
        {
          participantId: "p_minor_auto",
          grantorCapacity: "self",
          purpose: "annual_archive",
          scope: { resource: "privacy.subject:p_minor_auto", actions: ["process", "share"] },
          policyVersion: "2026-12",
          evidenceHash: sha256Of("adult-self-p_minor_auto"),
          expiresAt: exp,
          idempotencyKey: "c_adult_self_p_minor_auto",
        },
      );
      const directReconfirm = await b24.reconfirmAdultMajorityPermissions(
        adultChild,
        { participantId: "p_minor_auto", reconfirmDataAndWorks: true },
        "idem_b24_p0_3_direct_reconfirm",
      );
      assert.equal(directReconfirm.value.status, "adult_self_reconfirmed");

      // P0-1c: Former guardian cannot re-freeze an already adult_self_reconfirmed participant!
      await assert.rejects(
        () =>
          b24.recordMinorMajorityTransition(
            adultChild,
            { participantId: "p_minor_auto", reachedMajorityAt: clock().toISOString() },
            "idem_b24_p0_1_refreeze_reject",
          ),
        (err) =>
          err.code === "VERSION_CONFLICT" &&
          err.details?.reasonCode === "ADULT_MAJORITY_ALREADY_RECONFIRMED",
      );

      // P1-3: 1-click HMAC unsubscribe succeeds with colon-containing actorId and ritualId
      const colonUnsub = await b24.oneClickUnsubscribeByToken(
        colonRitual.value.oneClickUnsubscribeToken,
      );
      assert.equal(colonUnsub.unsubscribed, true);
      assert.equal(colonUnsub.ritualId, "ritual:colon:growth:1");

      // P0-2: Solo ritual attempting to hijack another user's private B22 narrative or B11 asset, or smuggle an unconsented group-photo subject
      await b24.createRitualSubscription(
        guardian,
        {
          ritualId: "rit_solo_g2",
          title: "个人档案静默纪念",
          theme: "annual_review",
          scheduleSource: "user_selected",
          selectedMonth: 8,
          selectedDay: 8,
          participantIds: ["p_guardian_2"],
          reminderChannels: [],
          longTermArchiveOptIn: true,
          reminderOptIn: false,
        },
        "idem_b24_solo_archive_only",
      );

      // Seed intruder's private B22 narrative & B11 asset, plus guardian's group photo with unconsented guest
      await runtime.createRecord({ ...svcActor, purpose: "future_self_narrative" }, {
        collection: B22_NARRATIVES_COLLECTION,
        id: "b22_intruder_private_letter",
        processingPurpose: "future_self_narrative",
        ownerActorId: intruder.actorId,
        participantIds: [],
        data: {
          narrativeId: "b22_intruder_private_letter",
          ownerActorId: intruder.actorId,
          participantId: "p_pure_adult",
          visibility: "private_owner_only",
          status: "active",
        },
        idempotencyKey: "seed_b22_intruder_priv",
      });
      await runtime.createRecord({ ...svcActor, purpose: "family_library" }, {
        collection: B11_ASSETS_COLLECTION,
        id: "b11_intruder_photo",
        processingPurpose: "family_library",
        ownerActorId: intruder.actorId,
        participantIds: [],
        data: {
          ownerActorId: intruder.actorId,
          participantIds: ["p_pure_adult"],
          lifecycleState: "active",
        },
        idempotencyKey: "seed_b11_intruder_photo",
      });
      await runtime.createRecord({ ...svcActor, purpose: "family_library" }, {
        collection: B11_ASSETS_COLLECTION,
        id: "b11_group_photo_with_guest",
        processingPurpose: "family_library",
        ownerActorId: guardian.actorId,
        participantIds: [],
        data: {
          ownerActorId: guardian.actorId,
          participantIds: ["p_guardian_2", "p_unconsented_guest"],
          lifecycleState: "active",
        },
        idempotencyKey: "seed_b11_group_guest",
      });

      await assert.rejects(
        () =>
          b24.createDeliverableOrGiftReorder(
            guardian,
            "rit_solo_g2",
            {
              deliverableKind: "retirement_letter",
              title: "尝试引用他人私密未来信",
              referencedB22NarrativeId: "b22_intruder_private_letter",
            },
            "idem_b24_p0_2_b22_hijack",
          ),
        (err) =>
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "CROSS_USER_PRIVATE_B22_NARRATIVE_FORBIDDEN",
      );

      await assert.rejects(
        () =>
          b24.createAnnualRefreshJob(
            guardian,
            "rit_solo_g2",
            {
              cycleYear: 2027,
              previousAssetId: "b11_intruder_photo",
              currentAssetId: "asset_own_2027",
              userReflectionNote: "引用他人照片",
            },
            "idem_b24_p0_2_b11_hijack",
          ),
        (err) =>
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "CROSS_ACTOR_RESOURCE_REFERENCE_FORBIDDEN",
      );

      await assert.rejects(
        () =>
          b24.createAnnualRefreshJob(
            guardian,
            "rit_solo_g2",
            {
              cycleYear: 2027,
              previousAssetId: "b11_group_photo_with_guest",
              currentAssetId: "asset_own_2027",
              userReflectionNote: "尝试将未授权合影成员混入单人档案刷新",
            },
            "idem_b24_p0_2_group_smuggle",
          ),
        (err) => err.code === "CONSENT_REQUIRED",
      );

      // P1-5 & P2-2: Manipulative deliverable title rejected; duplicate deliverableId & unpaid reorder escalation rejected
      await assert.rejects(
        () =>
          b24.createDeliverableOrGiftReorder(
            guardian,
            "rit_solo_g2",
            {
              deliverableKind: "family_yearbook",
              title: "Don't miss the future Family Yearbook",
            },
            "idem_b24_p1_5_bad_title",
          ),
        (err) =>
          err.code === "PROCESSING_RESTRICTED" &&
          err.details?.reasonCode === "MANIPULATIVE_SHAME_FEAR_OR_FOMO_COPY_FORBIDDEN",
      );

      const unpaidParent = await b24.createDeliverableOrGiftReorder(
        guardian,
        "rit_solo_g2",
        {
          deliverableId: "deliv_unpaid_preview_1",
          deliverableKind: "family_yearbook",
          title: "2027 家庭年鉴预览草稿",
          paidPermanentEntitlement: false,
        },
        "idem_b24_unpaid_parent",
      );
      assert.equal(unpaidParent.value.paidPermanentEntitlement, false);

      await assert.rejects(
        () =>
          b24.createDeliverableOrGiftReorder(
            guardian,
            "rit_solo_g2",
            {
              deliverableId: "deliv_unpaid_preview_1",
              deliverableKind: "family_yearbook",
              title: "重复 deliverableId 冲突检查",
              paidPermanentEntitlement: false,
            },
            "idem_b24_dup_deliv_id",
          ),
        (err) => err.code === "VERSION_CONFLICT",
      );

      await assert.rejects(
        () =>
          b24.createDeliverableOrGiftReorder(
            guardian,
            "rit_solo_g2",
            {
              parentDeliverableId: "deliv_unpaid_preview_1",
              deliverableKind: "physical_gift_reorder",
              paidPermanentEntitlement: true,
            },
            "idem_b24_escalate_paid_reject",
          ),
        (err) =>
          err.code === "AUTH_FORBIDDEN" &&
          err.details?.reasonCode === "REORDER_ENTITLEMENT_ESCALATION_FORBIDDEN",
      );

      // P1-1 & P2-3: Subject-wide estranged cutoff across another owner's ritual + re-enable lock + reminder controls
      await b24.createRitualSubscription(
        guardian,
        {
          ritualId: "rit_couple_controls",
          title: "家庭纪念日提醒控制测试",
          theme: "anniversary",
          scheduleSource: "user_selected",
          selectedMonth: 11,
          selectedDay: 11,
          utcOffsetMinutes: 480,
          participantIds: ["p_guardian_2", "p_estranged_spouse"],
          reminderChannels: ["in_app"],
          longTermArchiveOptIn: true,
          reminderOptIn: true,
          frequency: "annual_once",
        },
        "idem_b24_couple_controls",
      );

      // Reject malformed pausedUntilIso (P2-2)
      await assert.rejects(
        () =>
          b24.updateReminderControls(
            guardian,
            "rit_couple_controls",
            { pausedUntilIso: "2027-02-30-not-utc" },
            "idem_b24_bad_snooze_iso",
          ),
        (err) => err.code === "VALIDATION_FAILED",
      );

      // Snooze until future timestamp -> REMINDER_SNOOZED_UNTIL_FUTURE_TIMESTAMP
      const futureSnoozeIso = new Date(clock().getTime() + 7 * 24 * 3600_000).toISOString();
      await b24.updateReminderControls(
        guardian,
        "rit_couple_controls",
        { pausedUntilIso: futureSnoozeIso },
        "idem_b24_snooze_set",
      );
      const snoozedEval = await b24.evaluateAndDispatchRitualReminder(
        guardian,
        "rit_couple_controls",
        {},
        "idem_b24_eval_snoozed",
      );
      assert.equal(snoozedEval.value.dispatched, false);
      assert.ok(
        snoozedEval.value.decision.suppressionReasons.includes(
          "REMINDER_SNOOZED_UNTIL_FUTURE_TIMESTAMP",
        ),
      );

      // Clear snooze, mute p_estranged_spouse -> MEMBER_LEVEL_SHIELD_ACTIVE
      await b24.updateReminderControls(
        guardian,
        "rit_couple_controls",
        { pausedUntilIso: null, mutedParticipantIds: ["p_estranged_spouse"] },
        "idem_b24_shield_set",
      );
      const shieldEval = await b24.evaluateAndDispatchRitualReminder(
        guardian,
        "rit_couple_controls",
        {},
        "idem_b24_eval_shield",
      );
      assert.equal(shieldEval.value.dispatched, false);
      assert.ok(
        shieldEval.value.decision.suppressionReasons.includes("MEMBER_LEVEL_SHIELD_ACTIVE"),
      );

      // Clear shield -> dispatch once, then immediate second dispatch hits REMINDER_FREQUENCY_CAP_NOT_ELAPSED
      await b24.updateReminderControls(
        guardian,
        "rit_couple_controls",
        { mutedParticipantIds: [] },
        "idem_b24_shield_clear",
      );
      const firstOk = await b24.evaluateAndDispatchRitualReminder(
        guardian,
        "rit_couple_controls",
        {},
        "idem_b24_eval_first_ok",
      );
      assert.equal(firstOk.value.dispatched, true);

      advanceMs(60_000);
      const capEval = await b24.evaluateAndDispatchRitualReminder(
        guardian,
        "rit_couple_controls",
        {},
        "idem_b24_eval_freq_cap",
      );
      assert.equal(capEval.value.dispatched, false);
      assert.ok(
        capEval.value.decision.suppressionReasons.includes("REMINDER_FREQUENCY_CAP_NOT_ELAPSED"),
      );

      // Estranged spouse subject sets estranged_immediate_cutoff -> halts guardian's ritual across the tenant!
      const spouseCutoff = await b24.setMemberSensitivityMode(
        spouse,
        {
          participantId: "p_estranged_spouse",
          sensitivityMode: "estranged_immediate_cutoff",
          reasonNote: "关系疏远，本人要求停止所有涉及我的纪念日推送",
        },
        "idem_b24_spouse_subject_cutoff",
      );
      assert.equal(spouseCutoff.value.subjectScopedPropagation, true);
      assert.ok(spouseCutoff.value.affectedRitualIds.includes("rit_couple_controls"));

      // Guardian attempting to re-enable reminderOptIn: true or paused: false while estranged cutoff is active fails closed!
      await assert.rejects(
        () =>
          b24.updateReminderControls(
            guardian,
            "rit_couple_controls",
            { paused: false, reminderOptIn: true },
            "idem_b24_reenable_during_cutoff_reject",
          ),
        (err) =>
          err.code === "PROCESSING_RESTRICTED" &&
          err.details?.reasonCode === "SENSITIVE_MEMBER_REMINDER_CUTOFF_ACTIVE",
      );

      // P2-1: B11 paid permanent work in deletion_conflict_frozen is excluded from open-format archive export
      await runtime.createRecord({ ...svcActor, purpose: "family_library" }, {
        collection: B11_ASSETS_COLLECTION,
        id: "b11_paid_frozen_conflict",
        processingPurpose: "family_library",
        ownerActorId: guardian.actorId,
        participantIds: [],
        data: {
          ownerActorId: guardian.actorId,
          participantIds: ["p_guardian_2"],
          displayTitle: "存在删除争议冻结的已购作品",
          paidOrderStatus: "paid",
          lifecycleState: "deletion_conflict_frozen",
          contentSha256: sha256Of("b11:frozen-paid"),
        },
        idempotencyKey: "seed_b11_paid_frozen",
      });
      const expBeforeFreeze = await b24.exportOpenFormatFamilyArchive(
        guardian,
        {},
        "idem_b24_export_exclude_frozen_b11",
      );
      assert.ok(
        expBeforeFreeze.value.archivePackage.excludedRevokedOrUnconfirmedItemIds.includes(
          "b11_paid_frozen_conflict",
        ),
      );
      assert.ok(
        !expBeforeFreeze.value.archivePackage.includedItems.some(
          (i) => i.itemId === "b11_paid_frozen_conflict",
        ),
      );

      // P1-4: Upstream B21 open safety escalation / B19 active dispute freeze blocks B24 refresh & deliverables
      await runtime.createRecord({ ...svcActor, purpose: "child_safeguarding" }, {
        collection: B21_ESCALATIONS_COLLECTION,
        id: "b21_esc_open_1",
        processingPurpose: "child_safeguarding",
        ownerActorId: guardian.actorId,
        participantIds: [],
        data: {
          escalationId: "b21_esc_open_1",
          participantId: "p_minor_auto",
          status: "open",
        },
        idempotencyKey: "seed_b21_esc_open",
      });
      await assert.rejects(
        () =>
          b24.createAnnualRefreshJob(
            guardian,
            "ritual:colon:growth:1",
            {
              cycleYear: 2028,
              previousAssetId: "asset_g_2027",
              currentAssetId: "asset_g_2028",
              userReflectionNote: "温馨家庭艺术回顾",
            },
            "idem_b24_b21_freeze_block",
          ),
        (err) =>
          err.code === "PROCESSING_RESTRICTED" &&
          err.details?.reasonCode === "UPSTREAM_B21_OR_B19_SAFETY_FREEZE_ACTIVE",
      );

      await runtime.createRecord({ ...svcActor, purpose: "family_graph" }, {
        collection: B19_FREEZES_COLLECTION,
        id: "b19_freeze_active_1",
        processingPurpose: "family_graph",
        ownerActorId: guardian.actorId,
        participantIds: [],
        data: {
          freezeId: "b19_freeze_active_1",
          targetParticipantId: "p_guardian_2",
          status: "active_frozen",
          resolution: null,
        },
        idempotencyKey: "seed_b19_freeze_open",
      });
      await assert.rejects(
        () =>
          b24.createDeliverableOrGiftReorder(
            guardian,
            "rit_solo_g2",
            {
              deliverableKind: "family_yearbook",
              title: "争议冻结期间尝试生成年鉴",
            },
            "idem_b24_b19_freeze_block",
          ),
        (err) =>
          err.code === "CONSENT_WITHDRAWN" ||
          err.code === "PROCESSING_RESTRICTED",
      );
    },
  );
});
