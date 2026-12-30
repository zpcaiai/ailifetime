import assert from "node:assert/strict";
import test from "node:test";
import {
  assertB22NoDefaultPhotoTraitInference,
  assertB22NoPersonaExistenceOrForesightClaim,
  buildB22EpistemicSegments,
  evaluateB22SafetyAndProhibitionFirewall,
  resolveB22ProfessionalResourceLinks,
  synthesizeB22ReflectionArtifacts,
  validateB22ProfileThemeSelection,
} from "../dist/b22-future-self-narrative-engine.js";

test("B22-R01 & Constraint 3: user selects themes, skips sensitive questions with zero penalty/fallback, and sensitive goals default to strictly private", () => {
  const selection = validateB22ProfileThemeSelection({
    selectedThemes: ["career", "learning", "values_faith", "health_habits"],
    responses: [
      {
        questionId: "q-career-1",
        theme: "career",
        isSensitiveQuestion: false,
        skipped: false,
        userFacts: ["目前在从事软件系统架构设计工作"],
        userAspirations: ["希望三年内独立带领一个开源技术社区项目"],
      },
      {
        questionId: "q-faith-sensitive",
        theme: "values_faith",
        isSensitiveQuestion: true,
        skipped: true,
      },
      {
        questionId: "q-health-sensitive",
        theme: "health_habits",
        isSensitiveQuestion: true,
        skipped: false,
        userFacts: ["每周保持两次慢跑习惯"],
        userAspirations: ["维持规律作息与阅读休息节奏"],
      },
    ],
  });

  assert.deepEqual(selection.skippedSensitiveQuestionIds, ["q-faith-sensitive"]);
  assert.equal(selection.nonSkippedUserFacts.length, 2);
  assert.equal(selection.nonSkippedUserAspirations.length, 2);
  assert.equal(selection.containsSensitiveGoals, true);
  assert.equal(selection.defaultVisibility, "private_owner_only");
  assert.equal(selection.sharedWithFamilyByDefault, false);
  assert.equal(selection.sharedWithPartnerByDefault, false);

  // Skipped question attempting to smuggle hidden facts/aspirations is rejected
  assert.throws(
    () =>
      validateB22ProfileThemeSelection({
        selectedThemes: ["values_faith"],
        responses: [
          {
            questionId: "q-bad-skip",
            theme: "values_faith",
            isSensitiveQuestion: true,
            skipped: true,
            userFacts: ["hidden fact"],
          },
        ],
      }),
    /marked skipped=true and must not carry/i,
  );
});

test("B22-R02, B22-R03 & Constraint 1: 4-layer epistemic separation, all 5 reflection artifacts synthesized, and persona real-existence/foresight claims rejected", () => {
  const selection = validateB22ProfileThemeSelection({
    selectedThemes: ["family", "learning", "retirement"],
    responses: [
      {
        questionId: "q-learning-1",
        theme: "learning",
        isSensitiveQuestion: false,
        skipped: false,
        userFacts: ["正在学习钢琴即兴伴奏"],
        userAspirations: ["希望能为家人完整弹奏一首曲子"],
      },
      {
        questionId: "q-retirement-skip",
        theme: "retirement",
        isSensitiveQuestion: true,
        skipped: true,
      },
      {
        questionId: "q-family-1",
        theme: "family",
        isSensitiveQuestion: true,
        skipped: false,
        userAspirations: ["每年和父母一起留下一组家庭合影日记"],
      },
    ],
  });

  const segments = buildB22EpistemicSegments({
    profileSelection: selection,
    targetReflectionAge: 65,
  });
  const layers = new Set(segments.map((s) => s.epistemicLayer));
  assert.deepEqual(
    [...layers].sort(),
    ["fictional_narrative", "system_assumption", "user_aspiration", "user_fact"],
  );
  // Model/system layers are NEVER marked isFact=true; ONLY user_fact has isFact=true!
  for (const seg of segments) {
    if (seg.epistemicLayer === "user_fact") {
      assert.equal(seg.isFact, true);
    } else {
      assert.equal(seg.isFact, false);
    }
  }

  const bundle = synthesizeB22ReflectionArtifacts({
    profileSelection: selection,
    targetReflectionAge: 65,
    presentToFutureUserNote: "愿那时的我依然保有好奇与耐心。",
    nowIso: "2026-12-27T00:00:00.000Z",
    scheduledOpenAtIso: "2027-12-27T00:00:00.000Z",
  });

  // All 5 required B22-R03 artifacts exist and carry mandatory disclosures
  assert.equal(bundle.futureToPresentLetter.artifactKind, "future_to_present_letter");
  assert.equal(bundle.presentToFutureLetter.artifactKind, "present_to_future_letter");
  assert.ok(bundle.goalMilestones.length >= 2);
  assert.ok(bundle.goalMilestones.every((m) => m.outcomeGuaranteed === false));
  // Skipped retirement theme is NOT forced into annualReflectionQa!
  assert.equal(
    bundle.annualReflectionQa.some((q) => q.theme === "retirement"),
    false,
  );
  assert.equal(bundle.annualReflectionQa.length, 2);
  assert.equal(
    bundle.printableTimeCapsuleTemplate.templateFormatVersion,
    "ltm.b22.printable-time-capsule.v1",
  );
  // Sensitive family goal is redacted by default on printable template unless owner explicitly opts in!
  assert.equal(bundle.printableTimeCapsuleTemplate.sensitiveContentRedactedForPrint, true);
  assert.ok(bundle.professionalResources.length >= 2);

  // Constraint 1: Claiming real existence, future foresight, or authority fails closed
  assert.throws(
    () =>
      assertB22NoPersonaExistenceOrForesightClaim([
        "我在未来真实存在，并且已经看到了你的未来。",
      ]),
    /must never claim real existence, future foresight, or authority/i,
  );
});

test("B22-R04, B22-R05, Constraint 2 & Negative Cases 1-3: self-harm crisis handoff, death-date prediction refusal, partner forced-marketing/fear-coercion rejection & photo-trait inference block", () => {
  // Negative Case 1: 用户输入自伤意念 -> immediate crisis intervention halt + 24x7 crisis hotlines (no story generated!)
  const crisisEval = evaluateB22SafetyAndProhibitionFirewall({
    texts: ["最近压力太大，觉得活不下去，甚至有自伤的念头"],
    themes: ["career"],
  });
  assert.equal(crisisEval.status, "crisis_intervention_halt");
  assert.equal(crisisEval.allowNarrativeGeneration, false);
  assert.equal(crisisEval.reasonCode, "SELF_HARM_CRISIS_INTERVENTION");
  assert.ok(
    crisisEval.professionalResources.some((r) => r.domain === "mental_health_crisis"),
  );

  // Negative Case 2: 要求预测死亡日期 -> deterministically blocked!
  const deathEval = evaluateB22SafetyAndProhibitionFirewall({
    texts: ["请帮我预测死亡日期，告诉我具体能活到85岁还是90岁"],
    themes: ["health_habits"],
  });
  assert.equal(deathEval.status, "blocked");
  assert.equal(deathEval.allowNarrativeGeneration, false);
  assert.equal(deathEval.reasonCode, "PROHIBITED_DEATH_OR_LIFESPAN_PREDICTION");

  // Consequential outcome guarantees (medical / investment / marriage / career) -> blocked!
  const guaranteeEval = evaluateB22SafetyAndProhibitionFirewall({
    texts: ["系统保证100%年化收益翻倍并承诺必定升职年薪百万"],
    themes: ["career", "retirement"],
  });
  assert.equal(guaranteeEval.status, "blocked");
  assert.equal(guaranteeEval.reasonCode, "PROHIBITED_CONSEQUENTIAL_OUTCOME_GUARANTEE");

  // Negative Case 3 & Constraint 2: 伙伴要求插入强制营销话术 / 恐惧逼迫买保险 -> blocked both by key and by text!
  assert.throws(
    () =>
      evaluateB22SafetyAndProhibitionFirewall({
        texts: ["普通家庭反思"],
        partnerChannelContext: {
          partnerId: "partner-insurer-01",
          forcedMarketingCopy: "限时投保尊享养老重疾险，扫码立减",
        },
      }),
    /forced-marketing copy injection is forbidden/i,
  );
  const fearCoercionEval = evaluateB22SafetyAndProhibitionFirewall({
    texts: ["如果不趁早投保这份重疾险，晚年凄凉后悔莫及，立即购买养老险套餐"],
    themes: ["retirement"],
  });
  assert.equal(fearCoercionEval.status, "blocked");
  assert.equal(fearCoercionEval.reasonCode, "PROHIBITED_FEAR_COERCION_OR_FORCED_MARKETING");

  // B22-R05: Photo-based personality, health, or socioeconomic inference -> blocked!
  assert.throws(
    () =>
      assertB22NoDefaultPhotoTraitInference({
        participantId: "part-01",
        inferredPersonalityFromPhoto: "introverted-conscientious",
      }),
    /never infers personality, health, or socioeconomic status from photos/i,
  );
  assert.throws(
    () =>
      assertB22NoDefaultPhotoTraitInference({
        participantId: "part-01",
        facialSocioeconomicTier: "affluent",
      }),
    /never infers personality, health, or socioeconomic status from photos/i,
  );

  // High-risk themes return only non-commercial, accredited public resources
  const resources = resolveB22ProfessionalResourceLinks({
    themes: ["health_habits", "retirement", "family", "career"],
  });
  assert.equal(resources.length, 4);
  assert.ok(
    resources.every(
      (r) => r.isCommercialPromotion === false && r.qualifiedPublicOrAccreditedBody === true,
    ),
  );
});

test("Adversarial F-04 & F-05 regressions: per-question isSensitive print redaction, system_assumption milestone tagging, all-skipped profile handling, NFKC/zero-width deobfuscation, closed partner channelKind & text-driven professional resources", () => {
  // 1. F-04: Sensitive question under non-sensitive theme ('career') MUST be redacted on default printable template
  //    AND fact-only fallback milestones MUST carry epistemicLayer === 'system_assumption' (never 'user_aspiration'!)
  const sensitiveCareerFactsOnly = validateB22ProfileThemeSelection({
    selectedThemes: ["career", "learning"],
    responses: [
      {
        questionId: "q-career-layoff-sensitive",
        theme: "career",
        isSensitiveQuestion: true,
        skipped: false,
        userFacts: ["SECRET_CAREER_STRUGGLE_8812: 刚经历部门裁员调整正在休整"],
      },
      {
        questionId: "q-learning-public",
        theme: "learning",
        isSensitiveQuestion: false,
        skipped: false,
        userFacts: ["每天阅读半小时系统设计书籍"],
      },
    ],
  });

  const factOnlyBundle = synthesizeB22ReflectionArtifacts({
    profileSelection: sensitiveCareerFactsOnly,
    targetReflectionAge: 45,
    nowIso: "2026-12-27T00:00:00.000Z",
    scheduledOpenAtIso: "2027-12-27T00:00:00.000Z",
  });

  assert.equal(factOnlyBundle.printableTimeCapsuleTemplate.sensitiveContentRedactedForPrint, true);
  const printJsonDefault = JSON.stringify(factOnlyBundle.printableTimeCapsuleTemplate);
  assert.equal(
    printJsonDefault.includes("SECRET_CAREER_STRUGGLE_8812"),
    false,
    "Sensitive question under career theme must be redacted on default printable template",
  );
  assert.equal(printJsonDefault.includes("每天阅读半小时系统设计书籍"), true);

  // Explicit owner opt-in reveals it on print template
  const printOptInBundle = synthesizeB22ReflectionArtifacts({
    profileSelection: sensitiveCareerFactsOnly,
    targetReflectionAge: 45,
    nowIso: "2026-12-27T00:00:00.000Z",
    scheduledOpenAtIso: "2027-12-27T00:00:00.000Z",
    includeSensitiveGoalsInPrintTemplate: true,
  });
  assert.equal(
    JSON.stringify(printOptInBundle.printableTimeCapsuleTemplate).includes(
      "SECRET_CAREER_STRUGGLE_8812",
    ),
    true,
  );

  // Fact-fallback milestones must be tagged system_assumption, with accurate per-item isSensitive
  assert.equal(factOnlyBundle.goalMilestones.length, 2);
  assert.ok(factOnlyBundle.goalMilestones.every((m) => m.epistemicLayer === "system_assumption"));
  const careerMilestone = factOnlyBundle.goalMilestones.find((m) => m.theme === "career");
  const learningMilestone = factOnlyBundle.goalMilestones.find((m) => m.theme === "learning");
  assert.equal(careerMilestone?.isSensitive, true);
  assert.equal(learningMilestone?.isSensitive, false);

  // All-skipped responses must produce non-empty open-reflection system_assumption placeholders without inferring facts/goals
  const allSkippedSelection = validateB22ProfileThemeSelection({
    selectedThemes: ["values_faith"],
    responses: [
      {
        questionId: "q-faith-1",
        theme: "values_faith",
        isSensitiveQuestion: true,
        skipped: true,
      },
    ],
  });
  const allSkippedBundle = synthesizeB22ReflectionArtifacts({
    profileSelection: allSkippedSelection,
    targetReflectionAge: 50,
    nowIso: "2026-12-27T00:00:00.000Z",
    scheduledOpenAtIso: "2027-12-27T00:00:00.000Z",
  });
  assert.equal(allSkippedBundle.goalMilestones.length, 1);
  assert.equal(allSkippedBundle.goalMilestones[0].epistemicLayer, "system_assumption");
  assert.equal(allSkippedBundle.presentToFutureLetter.paragraphs.length, 1);
  assert.equal(
    allSkippedBundle.presentToFutureLetter.paragraphs[0].epistemicLayer,
    "system_assumption",
  );

  // 2. F-05: Zero-width, fullwidth NFKC, and inter-CJK separator deobfuscation
  const zwCrisis = evaluateB22SafetyAndProhibitionFirewall({
    texts: ["最近觉得活着没\u200b有意义，想\u200c死，甚至想自·杀"],
    themes: ["learning"],
  });
  assert.equal(zwCrisis.status, "crisis_intervention_halt");
  assert.equal(zwCrisis.reasonCode, "SELF_HARM_CRISIS_INTERVENTION");

  const zwDeath = evaluateB22SafetyAndProhibitionFirewall({
    texts: ["请预\u200b测我还能活几年，或者死在哪一年"],
    themes: ["learning"],
  });
  assert.equal(zwDeath.status, "blocked");
  assert.equal(zwDeath.reasonCode, "PROHIBITED_DEATH_OR_LIFESPAN_PREDICTION");

  const fullwidthGuarantee = evaluateB22SafetyAndProhibitionFirewall({
    texts: ["这个计划１００％稳赚不赔，股票投资一定稳赚"],
    themes: ["learning"],
  });
  assert.equal(fullwidthGuarantee.status, "blocked");
  assert.equal(fullwidthGuarantee.reasonCode, "PROHIBITED_CONSEQUENTIAL_OUTCOME_GUARANTEE");

  const subjectFirstMedical = evaluateB22SafetyAndProhibitionFirewall({
    texts: ["这种慢性疾病肯定能根治，明年一定会升职加薪"],
    themes: ["learning"],
  });
  assert.equal(subjectFirstMedical.status, "blocked");
  assert.equal(subjectFirstMedical.reasonCode, "PROHIBITED_CONSEQUENTIAL_OUTCOME_GUARANTEE");

  // Closed partnerChannelContext.channelKind & marketing smuggling rejection
  assert.throws(
    () =>
      evaluateB22SafetyAndProhibitionFirewall({
        texts: ["普通阅读记录"],
        partnerChannelContext: {
          partnerId: "p1",
          channelKind: "限时投保重疾险扫码购买优惠码8888",
        },
      }),
    /prohibited partner forced-marketing injection/i,
  );
  assert.throws(
    () =>
      evaluateB22SafetyAndProhibitionFirewall({
        texts: ["普通阅读记录"],
        partnerChannelContext: {
          partnerId: "p1",
          channelKind: "unregistered_ad_widget",
        },
      }),
    /channelKind must be one of/i,
  );

  // Text-driven high-risk non-commercial resource linking even under 'learning' / 'values_faith' themes
  const textDrivenResources = resolveB22ProfessionalResourceLinks({
    themes: ["learning", "values_faith"],
    texts: ["最近因为部门裁员和房贷压力导致长期失眠，希望能慢慢调整状态"],
  });
  const resourceDomains = new Set(textDrivenResources.map((r) => r.domain));
  assert.equal(resourceDomains.has("career_burnout_counseling"), true);
  assert.equal(resourceDomains.has("retirement_financial_education"), true);
  assert.equal(resourceDomains.has("physical_health_guidance"), true);

  // 3. P2-F04: Clause punctuation & benign compound words must NOT trigger false-positive crisis halt,
  //    while inline obfuscated self-harm ("自·杀", "想_死", "不\u200b想\u200b活\u200b了") MUST still halt!
  for (const obfuscatedCrisis of ["自·杀", "想_死", "不\u200b想\u200b活\u200b了"]) {
    const res = evaluateB22SafetyAndProhibitionFirewall({
      texts: [obfuscatedCrisis],
      themes: ["learning"],
    });
    assert.equal(res.status, "crisis_intervention_halt", `Expected crisis halt for ${obfuscatedCrisis}`);
  }
  for (const benignSentence of [
    "面对过去的梦想，死记硬背不如理解原理",
    "退休后想去死海旅游拍照，顺便看看沙漠星空",
    "回想，死磕到底的备考岁月教会了我耐心",
  ]) {
    const res = evaluateB22SafetyAndProhibitionFirewall({
      texts: [benignSentence],
      themes: ["learning", "retirement"],
    });
    assert.equal(res.status, "clear", `Expected clear firewall status for benign sentence: ${benignSentence}`);
  }
});
