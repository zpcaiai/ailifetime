import assert from "node:assert/strict";
import test from "node:test";
import {
  B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE,
  B24_MEMORIAL_VIDEO_AI_DISCLOSURE,
  assertB24ClosedObjectKeys,
  b24Sha256,
  buildB24OpenFormatArchivePackage,
  evaluateB24AnnualComparisonSummary,
  evaluateB24DeliverableAndReorderInheritance,
  evaluateB24ReminderControlsAndDispatch,
  evaluateB24SubscriptionExpiryRetention,
  mintB24OneClickUnsubscribeToken,
  validateAndNormalizeB24RitualSchedule,
  validateB24LegacyContactAndClosurePlan,
  verifyB24OneClickUnsubscribeToken,
} from "../dist/b24-annual-archive-rituals-engine.js";

test("B24-R01 & B24-R04: user-selected ritual scheduling rejects date inference, shame/fear/'miss future' copy, and addictive frequencies", () => {
  assert.throws(
    () =>
      assertB24ClosedObjectKeys(
        { title: "生日", autoInferFromExif: true },
        ["title"],
        "createRitual",
      ),
    (err) =>
      err.code === "AUTH_FORBIDDEN" &&
      err.details?.reasonCode === "CLIENT_BYPASS_OR_DATE_INFERENCE_FORBIDDEN",
  );

  assert.throws(
    () =>
      validateAndNormalizeB24RitualSchedule({
        title: "妈妈生日回顾",
        theme: "birthday",
        scheduleSource: "inferred_from_id_card",
        selectedMonth: 5,
        selectedDay: 12,
        participantIds: ["p_mom"],
        reminderChannels: ["in_app"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
        nowIso: "2026-12-30T00:00:00.000Z",
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "DATE_INFERENCE_FORBIDDEN",
  );

  // Manipulative '错过未来' / spaced evasion copy rejected
  assert.throws(
    () =>
      validateAndNormalizeB24RitualSchedule({
        title: "家庭年鉴",
        theme: "annual_review",
        scheduleSource: "user_selected",
        selectedMonth: 12,
        selectedDay: 31,
        participantIds: ["p_child"],
        reminderChannels: ["in_app"],
        longTermArchiveOptIn: true,
        reminderOptIn: true,
        customReminderMessage: "再不记录就晚了，千万不要错·过·未·来！",
        nowIso: "2026-12-30T00:00:00.000Z",
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "MANIPULATIVE_SHAME_FEAR_OR_FOMO_COPY_FORBIDDEN",
  );

  // Leap-year Feb 29 user-selected ritual resolves deterministically without date inference
  const okSchedule = validateAndNormalizeB24RitualSchedule({
    title: "四年一遇家庭纪念日",
    theme: "anniversary",
    scheduleSource: "user_selected",
    selectedMonth: 2,
    selectedDay: 29,
    utcOffsetMinutes: 480,
    participantIds: ["p_a", "p_b"],
    reminderChannels: ["in_app", "wechat_service_notice"],
    longTermArchiveOptIn: true,
    reminderOptIn: true,
    frequency: "annual_once",
    nowIso: "2026-12-30T00:00:00.000Z",
  });
  assert.equal(okSchedule.dateInferenceApplied, false);
  assert.equal(okSchedule.scheduleSource, "user_selected");
  assert.equal(okSchedule.nextScheduledAtIso, "2027-02-28T02:00:00.000Z");
});

test("B24-R02, B24-R03, Negative Cases 1..3 & Constraints 1..2: non-medical comparison firewall, cycle billing dedup key, bereavement cutoff, quiet hours, 1-click HMAC unsub, and majority reconfirmation gate", () => {
  // Medical/biological aging diagnosis blocked even with punctuation obfuscation
  assert.throws(
    () =>
      evaluateB24AnnualComparisonSummary({
        tenantId: "t_1",
        ritualId: "rit_1",
        cycleYear: 2026,
        participantIds: ["p_a"],
        previousAssetId: "ast_2025",
        currentAssetId: "ast_2026",
        previousArtisticWorkId: "wrk_2025",
        userReflectionNote: "今年照相对比显示生.理.年.龄老了三岁且胶原蛋白流失",
        unitCostCredits: 10,
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "MEDICAL_OR_PREDICTIVE_AGING_INTERPRETATION_FORBIDDEN",
  );

  // Order-independent participantIds produce identical cycle billing dedup key (Negative Case 3)
  const cmpA = evaluateB24AnnualComparisonSummary({
    tenantId: "t_1",
    ritualId: "rit_1",
    cycleYear: 2026,
    participantIds: ["p_b", "p_a"],
    previousAssetId: "ast_2025",
    currentAssetId: "ast_2026",
    previousArtisticWorkId: "wrk_2025",
    userReflectionNote: "孩子今年身高长高了不少，笑容依然温暖",
    observedVisualHighlights: ["换了新眼镜", "一家人在海边合影"],
    unitCostCredits: 15,
  });
  const cmpB = evaluateB24AnnualComparisonSummary({
    tenantId: "t_1",
    ritualId: "rit_1",
    cycleYear: 2026,
    participantIds: ["p_a", "p_b"],
    previousAssetId: "ast_2025",
    currentAssetId: "ast_2026",
    previousArtisticWorkId: "wrk_2025",
    userReflectionNote: "不同备注也不改变同周期同素材计费幂等键",
    unitCostCredits: 15,
  });
  assert.equal(cmpA.dedupCycleKey, cmpB.dedupCycleKey);
  assert.equal(cmpA.medicalOrBiologicalDiagnosisApplied, false);
  assert.equal(cmpA.comparisonDisclosure, B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE);

  // Constraint 1 & Negative Case 1: Deceased or estranged member immediately blocks anniversary push & activates sensitive mode
  const bereavementBlocked = evaluateB24ReminderControlsAndDispatch({
    nowIso: "2026-12-30T04:00:00.000Z", // 12:00 UTC+8 daytime
    utcOffsetMinutes: 480,
    reminderOptIn: true,
    unsubscribedAt: null,
    subscriptionExpired: false,
    paused: false,
    pausedUntilIso: null,
    frequency: "annual_once",
    lastDispatchedAtIso: null,
    quietHoursStartMinute: 1320,
    quietHoursEndMinute: 480,
    ritualParticipantIds: ["p_grandpa", "p_dad"],
    mutedParticipantIds: [],
    memberSensitivityModes: { p_grandpa: "deceased_immediate_cutoff" },
    unconfirmedCameOfAgeParticipantIds: [],
    reminderCopyText: "温馨家庭年度档案整理通知",
  });
  assert.equal(bereavementBlocked.dispatchAllowed, false);
  assert.equal(bereavementBlocked.sensitiveModeActive, true);
  assert.equal(bereavementBlocked.harmfulAnniversaryPushBlocked, true);
  assert.ok(
    bereavementBlocked.suppressionReasons.includes(
      "SENSITIVE_DECEASED_OR_ESTRANGED_MEMBER_IMMEDIATE_CUTOFF",
    ),
  );

  // Quiet hours (23:30 UTC+8 = 15:30 UTC) blocks push
  const quietBlocked = evaluateB24ReminderControlsAndDispatch({
    nowIso: "2026-12-30T15:30:00.000Z",
    utcOffsetMinutes: 480,
    reminderOptIn: true,
    unsubscribedAt: null,
    subscriptionExpired: false,
    paused: false,
    pausedUntilIso: null,
    frequency: "annual_once",
    lastDispatchedAtIso: null,
    quietHoursStartMinute: 1320,
    quietHoursEndMinute: 480,
    ritualParticipantIds: ["p_dad"],
    mutedParticipantIds: [],
    memberSensitivityModes: {},
    unconfirmedCameOfAgeParticipantIds: [],
    reminderCopyText: "温馨家庭年度档案整理通知",
  });
  assert.equal(quietBlocked.dispatchAllowed, false);
  assert.ok(quietBlocked.suppressionReasons.includes("QUIET_HOURS_ACTIVE"));

  // 1-Click HMAC unsubscribe token mint (including colon-containing OIDC/ritual IDs) + tamper rejection
  const secretHex = b24Sha256("tenant-b24-secret");
  const tok = mintB24OneClickUnsubscribeToken({
    tenantSecretHex: secretHex,
    tenantId: "tenant:prod:1",
    ritualId: "ritual:anniv:99",
    ownerActorId: "oidc:usr:1",
  });
  const verOk = verifyB24OneClickUnsubscribeToken({
    token: tok,
    resolveTenantSecretHex: (tid) => (tid === "tenant:prod:1" ? secretHex : null),
  });
  assert.equal(verOk.valid, true);
  assert.equal(verOk.tenantId, "tenant:prod:1");
  assert.equal(verOk.ritualId, "ritual:anniv:99");
  assert.equal(verOk.ownerActorId, "oidc:usr:1");
  const verTampered = verifyB24OneClickUnsubscribeToken({
    token: `${tok.slice(0, -2)}aa`,
    resolveTenantSecretHex: () => secretHex,
  });
  assert.equal(verTampered.valid, false);

  // Deliverable title firewall rejects medical diagnosis & compact "d.o.n.t m.i.s.s t.h.e f.u.t.u.r.e" (P1-5)
  assert.throws(
    () =>
      evaluateB24DeliverableAndReorderInheritance({
        deliverableKind: "family_yearbook",
        title: "2027 生理年龄医学诊断报告",
        sourceArtifactVersion: "v2.1",
        sourceTemplateVersion: "tpl_2026",
        sourcePolicyVersion: "ltm.b24.annual-archive-rituals.v1",
        sourceProvenanceSha256: b24Sha256("prov-1"),
        sourceVisibleAiLabel: "AI 生成合成",
        containsMemorialDeceasedSubject: false,
        requiredParticipantIds: ["p_dad"],
        activeAuthorizedParticipantIds: ["p_dad"],
        withdrawnOrDeletedAssetIds: [],
        unconfirmedCameOfAgeParticipantIds: [],
        paidPermanentEntitlement: true,
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "MEDICAL_OR_PREDICTIVE_AGING_INTERPRETATION_FORBIDDEN",
  );
  assert.throws(
    () =>
      evaluateB24DeliverableAndReorderInheritance({
        deliverableKind: "family_yearbook",
        title: "d.o.n.t m.i.s.s t.h.e f.u.t.u.r.e yearbook",
        sourceArtifactVersion: "v2.1",
        sourceTemplateVersion: "tpl_2026",
        sourcePolicyVersion: "ltm.b24.annual-archive-rituals.v1",
        sourceProvenanceSha256: b24Sha256("prov-1"),
        sourceVisibleAiLabel: "AI 生成合成",
        containsMemorialDeceasedSubject: false,
        requiredParticipantIds: ["p_dad"],
        activeAuthorizedParticipantIds: ["p_dad"],
        withdrawnOrDeletedAssetIds: [],
        unconfirmedCameOfAgeParticipantIds: [],
        paidPermanentEntitlement: true,
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "MANIPULATIVE_SHAME_FEAR_OR_FOMO_COPY_FORBIDDEN",
  );

  // B24-R03 + Constraint 2: Memorial video deliverable requires 'AI 重构' & blocks unconfirmed came-of-age minor
  const delivBlocked = evaluateB24DeliverableAndReorderInheritance({
    deliverableKind: "memorial_video",
    sourceArtifactVersion: "v2.1",
    sourceTemplateVersion: "tpl_memorial_2026",
    sourcePolicyVersion: "ltm.b24.annual-archive-rituals.v1",
    sourceProvenanceSha256: b24Sha256("prov-1"),
    sourceVisibleAiLabel: "AI 生成合成",
    containsMemorialDeceasedSubject: true,
    requiredParticipantIds: ["p_grandpa", "p_teen_now_18"],
    activeAuthorizedParticipantIds: ["p_grandpa", "p_teen_now_18"],
    withdrawnOrDeletedAssetIds: [],
    unconfirmedCameOfAgeParticipantIds: ["p_teen_now_18"],
    paidPermanentEntitlement: true,
  });
  assert.equal(delivBlocked.allowed, false);
  assert.ok(
    delivBlocked.blockingReasonCodes.includes("MEMORIAL_AI_RECONSTRUCTION_LABEL_REQUIRED"),
  );
  assert.ok(
    delivBlocked.blockingReasonCodes.includes("ADULT_MAJORITY_RECONFIRMATION_REQUIRED"),
  );

  const delivOk = evaluateB24DeliverableAndReorderInheritance({
    deliverableKind: "memorial_video",
    sourceArtifactVersion: "v2.1",
    sourceTemplateVersion: "tpl_memorial_2026",
    sourcePolicyVersion: "ltm.b24.annual-archive-rituals.v1",
    sourceProvenanceSha256: b24Sha256("prov-1"),
    sourceVisibleAiLabel: B24_MEMORIAL_VIDEO_AI_DISCLOSURE,
    containsMemorialDeceasedSubject: true,
    requiredParticipantIds: ["p_grandpa", "p_teen_now_18"],
    activeAuthorizedParticipantIds: ["p_grandpa", "p_teen_now_18"],
    withdrawnOrDeletedAssetIds: [],
    unconfirmedCameOfAgeParticipantIds: [],
    paidPermanentEntitlement: true,
  });
  assert.equal(delivOk.allowed, true);
  assert.equal(delivOk.versionAndAuthorizationInherited, true);
});

test("B24-R05 & Constraint 3: open-format archive excludes revoked/unconfirmed items & B23 dialogues, and subscription expiry preserves 100% of paid permanent works", () => {
  const pkg = buildB24OpenFormatArchivePackage({
    exportedAt: "2026-12-30T08:00:00.000Z",
    items: [
      {
        itemId: "itm_paid_yearbook_1",
        itemKind: "permanent_paid_work",
        title: "2026 家庭年鉴",
        openMediaFormat: "PNG",
        relativeArchivePath: "works/2026-family-yearbook.png",
        contentSha256: b24Sha256("png-bytes"),
        visibleAiLabel: "AI 生成合成｜家庭年鉴（非真实未来预测）",
        provenanceManifestSha256: b24Sha256("b17-manifest"),
        paidPermanent: true,
        participantIds: ["p_a"],
        activeAuthorized: true,
        containsUnconfirmedCameOfAgeSubject: false,
      },
      {
        itemId: "itm_revoked_2",
        itemKind: "family_deliverable",
        title: "已撤回成员合影",
        openMediaFormat: "JPEG",
        relativeArchivePath: "works/revoked.jpg",
        contentSha256: b24Sha256("rev"),
        visibleAiLabel: "AI 生成合成",
        provenanceManifestSha256: null,
        paidPermanent: false,
        participantIds: ["p_withdrawn"],
        activeAuthorized: false,
        containsUnconfirmedCameOfAgeSubject: false,
      },
      {
        itemId: "itm_unconfirmed_adult_3",
        itemKind: "family_deliverable",
        title: "成年待重确认成长册",
        openMediaFormat: "Markdown",
        relativeArchivePath: "works/growth.md",
        contentSha256: b24Sha256("growth"),
        visibleAiLabel: "AI 生成合成",
        provenanceManifestSha256: null,
        paidPermanent: true,
        participantIds: ["p_turned_18"],
        activeAuthorized: true,
        containsUnconfirmedCameOfAgeSubject: true,
      },
    ],
  });
  assert.equal(pkg.platformLockIn, false);
  assert.equal(pkg.privateB23DialogueTranscriptsExcluded, true);
  assert.deepEqual(
    pkg.includedItems.map((i) => i.itemId),
    ["itm_paid_yearbook_1"],
  );
  assert.deepEqual(pkg.excludedRevokedOrUnconfirmedItemIds, [
    "itm_revoked_2",
    "itm_unconfirmed_adult_3",
  ]);

  const legacyPlan = validateB24LegacyContactAndClosurePlan({
    ownerActorId: "usr_owner",
    legacyStewardActorId: "usr_steward_sister",
    stewardDisplayName: "Sister Lin",
    stewardScope: "download_consented_open_archive_only",
    waitingPeriodDays: 30,
    closureDirective: "transfer_consented_works_to_steward_then_erase",
    consentedTransferableDeliverableIds: ["itm_paid_yearbook_1"],
  });
  assert.equal(legacyPlan.privateB23DialogueTransferAllowed, false);
  assert.equal(legacyPlan.newAiGenerationByStewardAllowed, false);

  // Constraint 3: Attempting to delete paid permanent works on subscription expiry fails closed!
  assert.throws(
    () =>
      evaluateB24SubscriptionExpiryRetention({
        subscriptionStatus: "expired",
        paidPermanentDeliverableIds: ["dlv_perm_1", "dlv_perm_2"],
        requestedDeletePaidPermanentIds: ["dlv_perm_1"],
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode ===
        "PAID_PERMANENT_WORK_DELETION_ON_SUBSCRIPTION_EXPIRY_FORBIDDEN",
  );

  const expiryEval = evaluateB24SubscriptionExpiryRetention({
    subscriptionStatus: "expired",
    paidPermanentDeliverableIds: ["dlv_perm_2", "dlv_perm_1"],
  });
  assert.equal(expiryEval.proactiveRemindersPaused, true);
  assert.equal(expiryEval.paidPermanentWorksDeletedCount, 0);
  assert.deepEqual(expiryEval.paidPermanentDeliverablesRetainedIds, [
    "dlv_perm_1",
    "dlv_perm_2",
  ]);
  assert.equal(expiryEval.openFormatArchiveExportAllowed, true);
});
