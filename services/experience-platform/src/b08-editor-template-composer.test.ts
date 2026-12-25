import assert from "node:assert/strict";
import test from "node:test";
import {
  buildAgeMilestoneScheme,
  CompositionService,
  DEFAULT_AGE_NODES,
  DEFAULT_B08_MILESTONE_NODES,
  PROVIDER_RATIO_CAPABILITY_MATRIX,
  type CatalogTemplateInput,
  type CatalogTemplateReview,
} from "./index.js";

const FIXED_NOW = new Date("2026-12-20T12:00:00.000Z");
const clock = () => new Date(FIXED_NOW);

function baseReview(): CatalogTemplateReview {
  return {
    samplePassed: true,
    copyrightPassed: true,
    safetyPassed: true,
    costPassed: true,
    latencyPassed: true,
    diversityPassed: true,
    reviewerIds: ["admin-reviewer-1", "admin-reviewer-2"],
    ticketId: "TMPL-REV-2026-001",
    reviewSummary: "Approved across 6 gates including Fitzpatrick I-VI skin tones and 0-100 age brackets.",
  };
}

function baseCatalogTemplate(overrides: Partial<CatalogTemplateInput> = {}): CatalogTemplateInput {
  return {
    id: "life-journey-master",
    version: 1,
    title: "人生时光示意画册",
    providerId: "seedream-v4",
    supportedModes: ["photo", "grid", "card", "family_scene"],
    participantRange: [1, 4],
    ageRange: [0, 100],
    outputRatios: ["1:1", "4:5", "9:16"],
    authorizationPurposes: ["age_transformation"],
    providerCapabilities: ["identity_anchor", "multi_age_grid", "card_layout", "family_compositing"],
    costTier: "medium",
    channelLicenses: ["consumer_web", "miniapp", "studio_partner"],
    illustrativeCopy: "示意性年龄变换作品模板，仅为艺术化情景呈现，不作任何真实预测。",
    minorSafe: true,
    aiLabelRequired: true,
    ...overrides,
  };
}

test("B08-R01 provides default 0/5/10/18/25/35/45/55/65/75/85/100 milestone nodes and currentAge continuity anchor", () => {
  assert.deepEqual(DEFAULT_B08_MILESTONE_NODES, [0, 5, 10, 18, 25, 35, 45, 55, 65, 75, 85, 100]);
  assert.equal(DEFAULT_AGE_NODES.length, 21);

  const defaultAnchored = buildAgeMilestoneScheme({ currentAge: 29 });
  assert.equal(defaultAnchored.preset, "default_12_milestones");
  assert.equal(defaultAnchored.anchorIncluded, true);
  assert.deepEqual(defaultAnchored.ageNodes, [0, 5, 10, 18, 25, 29, 35, 45, 55, 65, 75, 85, 100]);

  const customAnchored = buildAgeMilestoneScheme({
    currentAge: 32,
    preset: "custom",
    customAges: [10, 18, 32, 60, 85],
  });
  assert.deepEqual(customAnchored.ageNodes, [10, 18, 32, 60, 85]);

  assert.throws(
    () => buildAgeMilestoneScheme({ currentAge: 32, preset: "custom", customAges: [10, 18, 60, 85] }),
    /currentAge continuity anchor/,
  );
  assert.throws(
    () => buildAgeMilestoneScheme({ currentAge: 32, preset: "custom", customAges: [32, 18, 60] }),
    /strictly ascending/,
  );
});

test("B08-R02 and B08-R05 enforce complete template metadata, 6-gate 2-reviewer SoD publish, and provider capability matrix", () => {
  const service = new CompositionService(clock);
  assert.ok(PROVIDER_RATIO_CAPABILITY_MATRIX["seedream-v4"] !== undefined);

  // Reject single reviewer (SoD failure)
  assert.throws(
    () =>
      service.publishTemplateCatalogVersion(baseCatalogTemplate(), {
        ...baseReview(),
        reviewerIds: ["admin-reviewer-1"],
      }),
    /two independent reviewers/,
  );

  // Reject failing any of the 6 mandatory quality/safety/diversity gates
  for (const gateKey of [
    "samplePassed",
    "copyrightPassed",
    "safetyPassed",
    "costPassed",
    "latencyPassed",
    "diversityPassed",
  ] as const) {
    assert.throws(
      () =>
        service.publishTemplateCatalogVersion(baseCatalogTemplate({ id: `fail-${gateKey}` }), {
          ...baseReview(),
          [gateKey]: false,
        }),
      /sample, copyright, safety, cost, latency, and multi-skin-tone\/age quality gates/,
    );
  }

  // Reject disabling B17 AI labeling or omitting B04 consent purpose
  assert.throws(
    () => service.publishTemplateCatalogVersion(baseCatalogTemplate({ aiLabelRequired: false }), baseReview()),
    /B17 AI labeling/,
  );
  assert.throws(
    () =>
      service.publishTemplateCatalogVersion(
        baseCatalogTemplate({ authorizationPurposes: ["analytics_only"] }),
        baseReview(),
      ),
    /age_transformation or generation consent/,
  );

  // Valid publish succeeds and version is immutable
  const published = service.publishTemplateCatalogVersion(baseCatalogTemplate(), baseReview());
  assert.equal(published.status, "published");
  assert.equal(published.defaultMinorVisibility, "private");
  assert.throws(
    () => service.publishTemplateCatalogVersion(baseCatalogTemplate(), baseReview()),
    /immutable/,
  );
});

test("B08-R03 supports photo/video/grid/card/family_scene editing, versioned drafts, resume, idempotency, and preview manifest", () => {
  const service = new CompositionService(clock);
  service.publishTemplateCatalogVersion(baseCatalogTemplate(), baseReview());
  service.publishTemplateCatalogVersion(
    baseCatalogTemplate({
      id: "life-video-reel",
      version: 1,
      providerId: "veo-timeline-v1",
      supportedModes: ["video", "photo"],
      outputRatios: ["9:16", "16:9"],
      providerCapabilities: ["identity_anchor", "keyframe_video", "safe_fade"],
    }),
    baseReview(),
  );

  const adultParticipant = [
    {
      participantId: "participant-1",
      consentId: "consent-b04-001",
      authorizedPurposes: ["age_transformation"],
      isMinor: false,
      relationshipRole: "self" as const,
    },
  ];

  // Exercise all 5 required modes: photo, grid, card, family_scene, and video
  for (const mode of ["photo", "grid", "card", "family_scene"] as const) {
    const draft = service.composeDraft({
      id: `draft-${mode}`,
      accountId: "acct-1",
      idempotencyKey: `idem-${mode}-v1`,
      kind: mode,
      templateId: "life-journey-master",
      templateVersion: 1,
      outputRatio: "4:5",
      currentAge: 30,
      visualStyle: "warm-editorial",
      relationshipScene: mode === "family_scene" ? "multigenerational-reunion" : "solo-milestone",
      layoutPreset: `${mode}-standard`,
      content: "在温暖书房灯光下的艺术化时光纪念照。",
      participants:
        mode === "family_scene"
          ? [
              ...adultParticipant,
              {
                participantId: "participant-2",
                consentId: "consent-b04-002",
                authorizedPurposes: ["age_transformation"],
                isMinor: false,
                relationshipRole: "partner",
              },
            ]
          : adultParticipant,
    });
    assert.equal(draft.version, 1);
    assert.equal(draft.kind, mode);
    assert.equal(draft.ageNodes.includes(30), true);
  }

  const videoV1 = service.composeDraft({
    id: "draft-video",
    accountId: "acct-1",
    idempotencyKey: "idem-video-1",
    kind: "video",
    templateId: "life-video-reel",
    templateVersion: 1,
    outputRatio: "9:16",
    currentAge: 28,
    visualStyle: "cinematic-soft",
    relationshipScene: "solo-journey",
    layoutPreset: "vertical-reel",
    content: "从童年到银发阶段的艺术过渡短片。",
    participants: adultParticipant,
  });
  assert.equal(videoV1.version, 1);

  // Idempotent replay returns identical version; mutated payload with same key throws CONFLICT
  const replay = service.composeDraft({
    id: "draft-video",
    accountId: "acct-1",
    idempotencyKey: "idem-video-1",
    kind: "video",
    templateId: "life-video-reel",
    templateVersion: 1,
    outputRatio: "9:16",
    currentAge: 28,
    visualStyle: "cinematic-soft",
    relationshipScene: "solo-journey",
    layoutPreset: "vertical-reel",
    content: "从童年到银发阶段的艺术过渡短片。",
    participants: adultParticipant,
  });
  assert.equal(replay.version, 1);
  assert.throws(
    () =>
      service.composeDraft({
        id: "draft-video",
        accountId: "acct-1",
        idempotencyKey: "idem-video-1",
        kind: "video",
        templateId: "life-video-reel",
        templateVersion: 1,
        outputRatio: "16:9",
        currentAge: 28,
        visualStyle: "cinematic-soft",
        relationshipScene: "solo-journey",
        layoutPreset: "vertical-reel",
        content: "从童年到银发阶段的艺术过渡短片。",
        participants: adultParticipant,
      }),
    /idempotency key was reused/,
  );

  // Save version 2 and verify resume + version history + preview manifest
  const videoV2 = service.composeDraft({
    id: "draft-video",
    accountId: "acct-1",
    idempotencyKey: "idem-video-2",
    kind: "video",
    templateId: "life-video-reel",
    templateVersion: 1,
    outputRatio: "16:9",
    currentAge: 28,
    agePreset: "custom",
    ageNodes: [5, 18, 28, 55, 80],
    visualStyle: "cinematic-wide",
    relationshipScene: "solo-journey",
    layoutPreset: "landscape-story",
    content: "宽画幅艺术纪念短片。",
    participants: adultParticipant,
  });
  assert.equal(videoV2.version, 2);
  assert.equal(service.resumeDraft("draft-video", "acct-1").outputRatio, "16:9");
  assert.equal(service.resumeDraft("draft-video", "acct-1", 1).outputRatio, "9:16");
  assert.equal(service.listDraftVersions("draft-video", "acct-1").length, 2);

  const manifest = service.buildPreviewManifest("draft-video", "acct-1");
  assert.equal(manifest.draftVersion, 2);
  assert.match(manifest.aiLabelText, /示意性年龄变换/);
  assert.match(manifest.manifestSha256, /^[a-f0-9]{64}$/);
});

test("B08-R04 & minor safety enforce illustrative wording, fictional scenario annotations, private minor defaults, and anti-adultification", () => {
  const service = new CompositionService(clock);
  service.publishTemplateCatalogVersion(baseCatalogTemplate(), baseReview());

  const adult = [
    {
      participantId: "p-adult",
      consentId: "c-adult",
      authorizedPurposes: ["age_transformation"],
      isMinor: false,
    },
  ];

  // Predictive health/wealth/lifespan/career claims are blocked
  assert.throws(
    () =>
      service.composeDraft({
        id: "draft-bad-claim",
        accountId: "acct-1",
        idempotencyKey: "idem-bad-claim",
        kind: "card",
        templateId: "life-journey-master",
        templateVersion: 1,
        outputRatio: "1:1",
        currentAge: 35,
        visualStyle: "classic",
        relationshipScene: "solo",
        layoutPreset: "card-1",
        content: "AI 预测你的真实寿命将达到 98 岁并保证财富自由。",
        participants: adult,
      }),
    /cannot present health, wealth, lifespan, or career outcomes as facts/,
  );

  // Career/wealth/health/lifespan themes without explicit fictional scenario annotations are blocked
  assert.throws(
    () =>
      service.composeDraft({
        id: "draft-unlabeled-career",
        accountId: "acct-1",
        idempotencyKey: "idem-unlabeled-career",
        kind: "card",
        templateId: "life-journey-master",
        templateVersion: 1,
        outputRatio: "1:1",
        currentAge: 35,
        visualStyle: "classic",
        relationshipScene: "solo",
        layoutPreset: "card-1",
        content: "65 岁退休后的职业与健康生活故事。",
        participants: adult,
      }),
    /requires explicit fictionalScenarios annotations/,
  );

  // Properly labeled fictional scenario succeeds
  const labeled = service.composeDraft({
    id: "draft-labeled-fictional",
    accountId: "acct-1",
    idempotencyKey: "idem-labeled-fictional",
    kind: "card",
    templateId: "life-journey-master",
    templateVersion: 1,
    outputRatio: "1:1",
    currentAge: 35,
    visualStyle: "classic",
    relationshipScene: "solo",
    layoutPreset: "card-1",
    content: "65 岁海边书店店长的虚构角色故事。",
    fictionalScenarios: [
      {
        category: "career",
        summary: "在海边经营独立书店的艺术想象场景",
        fictionalDisclosure: "虚构情景（Fictional Scenario）：仅作创意叙事，非真实职业结果预测",
        isFictionalScenario: true,
      },
    ],
    participants: adult,
  });
  assert.equal(labeled.fictionalScenarios.length, 1);

  // Minor participant defaults to private, blocks public/link visibility, and blocks adultification/sexualization/inappropriate occupations
  const minorParticipant = [
    {
      participantId: "p-child",
      consentId: "c-guardian-001",
      authorizedPurposes: ["age_transformation"],
      isMinor: true,
    },
  ];
  const minorSafeDraft = service.composeDraft({
    id: "draft-minor-ok",
    accountId: "acct-guardian",
    idempotencyKey: "idem-minor-ok",
    kind: "photo",
    templateId: "life-journey-master",
    templateVersion: 1,
    outputRatio: "1:1",
    currentAge: 8,
    visualStyle: "storybook-watercolor",
    relationshipScene: "campus-growth",
    layoutPreset: "single-portrait",
    content: "校园成长纪念示意画册。",
    participants: minorParticipant,
  });
  assert.equal(minorSafeDraft.visibility, "private");
  assert.equal(minorSafeDraft.containsMinor, true);

  assert.throws(
    () =>
      service.composeDraft({
        id: "draft-minor-public",
        accountId: "acct-guardian",
        idempotencyKey: "idem-minor-public",
        kind: "photo",
        templateId: "life-journey-master",
        templateVersion: 1,
        outputRatio: "1:1",
        currentAge: 8,
        visibility: "public",
        visualStyle: "storybook",
        relationshipScene: "growth",
        layoutPreset: "single",
        content: "成长纪念。",
        participants: minorParticipant,
      }),
    /minor compositions default to private/,
  );

  for (const unsafeText of ["成人化性感晚礼服造型", "赌场荷官夜总会职业情景"]) {
    assert.throws(
      () =>
        service.composeDraft({
          id: `draft-minor-unsafe-${unsafeText.slice(0, 3)}`,
          accountId: "acct-guardian",
          idempotencyKey: `idem-minor-unsafe-${unsafeText.slice(0, 3)}`,
          kind: "photo",
          templateId: "life-journey-master",
          templateVersion: 1,
          outputRatio: "1:1",
          currentAge: 10,
          visualStyle: "studio",
          relationshipScene: "growth",
          layoutPreset: "single",
          content: unsafeText,
          participants: minorParticipant,
        }),
      /prohibit adultification, sexualization, and inappropriate occupation/,
    );
  }
});

test("B08 negative cases & purchased-order version immutability: delisted template draft block, participant count overflow, unsupported provider ratio, and pinned order protection", () => {
  const service = new CompositionService(clock);
  service.publishTemplateCatalogVersion(
    baseCatalogTemplate({
      id: "duo-card",
      version: 1,
      participantRange: [1, 2],
      outputRatios: ["1:1", "4:5"],
      providerId: "portrait-compact-v1",
      supportedModes: ["photo", "card"],
      providerCapabilities: ["identity_anchor", "card_layout"],
    }),
    baseReview(),
  );

  const makeParticipants = (count: number) =>
    Array.from({ length: count }, (_, idx) => ({
      participantId: `p-${idx + 1}`,
      consentId: `c-${idx + 1}`,
      authorizedPurposes: ["age_transformation"],
      isMinor: false,
    }));

  // Negative case #2: 输入人数超出模板上限 (3 > max 2)
  assert.throws(
    () =>
      service.composeDraft({
        id: "draft-too-many",
        accountId: "acct-1",
        idempotencyKey: "idem-too-many",
        kind: "card",
        templateId: "duo-card",
        templateVersion: 1,
        outputRatio: "1:1",
        currentAge: 30,
        visualStyle: "minimal",
        relationshipScene: "duo",
        layoutPreset: "card-duo",
        content: "好友纪念卡。",
        participants: makeParticipants(3),
      }),
    /outside template participantRange \[1, 2\]/,
  );

  // Negative case #3: 供应商不支持某比例 (portrait-compact-v1 does not support 21:9 or 16:9)
  assert.throws(
    () =>
      service.composeDraft({
        id: "draft-bad-ratio",
        accountId: "acct-1",
        idempotencyKey: "idem-bad-ratio",
        kind: "card",
        templateId: "duo-card",
        templateVersion: 1,
        outputRatio: "21:9",
        currentAge: 30,
        visualStyle: "minimal",
        relationshipScene: "duo",
        layoutPreset: "card-duo",
        content: "超宽画幅测试。",
        participants: makeParticipants(2),
      }),
    /does not support output aspect ratio 21:9/,
  );

  // Create an unpurchased draft AND bind a purchased order before delisting v1 and publishing v2
  service.composeDraft({
    id: "draft-unpurchased",
    accountId: "acct-1",
    idempotencyKey: "idem-unpurchased-v1",
    kind: "card",
    templateId: "duo-card",
    templateVersion: 1,
    outputRatio: "1:1",
    currentAge: 30,
    visualStyle: "minimal",
    relationshipScene: "duo",
    layoutPreset: "card-duo",
    content: "未下单草稿。",
    participants: makeParticipants(2),
  });
  const pinnedOrder = service.bindPurchasedOrderTemplate({
    orderId: "order-paid-001",
    accountId: "acct-paid",
    templateId: "duo-card",
    templateVersion: 1,
  });

  // Publish v2 with different outputRatios & delist v1
  service.publishTemplateCatalogVersion(
    baseCatalogTemplate({
      id: "duo-card",
      version: 2,
      participantRange: [1, 2],
      outputRatios: ["1:1"],
      providerId: "portrait-compact-v1",
      supportedModes: ["photo", "card"],
      providerCapabilities: ["identity_anchor", "card_layout"],
    }),
    baseReview(),
  );
  service.delistTemplate({
    templateId: "duo-card",
    version: 1,
    reviewerIds: ["admin-1", "admin-2"],
    reason: "Seasonal retire of v1 in favor of v2",
    ticketId: "DELIST-001",
  });

  // Negative case #1: 模板被下架但草稿仍引用 -> unpurchased draft preview & new revision are blocked!
  assert.throws(
    () => service.buildPreviewManifest("draft-unpurchased", "acct-1"),
    /has been delisted/,
  );
  assert.throws(
    () =>
      service.composeDraft({
        id: "draft-unpurchased",
        accountId: "acct-1",
        idempotencyKey: "idem-unpurchased-v2",
        kind: "card",
        templateId: "duo-card",
        templateVersion: 1,
        outputRatio: "1:1",
        currentAge: 30,
        visualStyle: "minimal",
        relationshipScene: "duo",
        layoutPreset: "card-duo",
        content: "尝试继续使用已下架版本。",
        participants: makeParticipants(2),
      }),
    /delisted/,
  );

  // Deterministic constraint #3: 模板版本发布后不可静默改写已购买订单
  const stillPinned = service.getPinnedOrderTemplate("order-paid-001", "acct-paid");
  assert.equal(stillPinned.templateVersion, 1);
  assert.equal(stillPinned.templateSha256, pinnedOrder.templateSha256);
  assert.deepEqual(stillPinned.snapshot.outputRatios, ["1:1", "4:5"]);

  // Purchased order cannot be silently switched to v2, and CAN continue editing its pinned v1 (including 4:5 ratio removed in v2!)
  assert.throws(
    () =>
      service.composeDraft({
        id: "draft-paid-order",
        accountId: "acct-paid",
        idempotencyKey: "idem-paid-wrong-ver",
        kind: "card",
        templateId: "duo-card",
        templateVersion: 2,
        pinnedOrderId: "order-paid-001",
        outputRatio: "1:1",
        currentAge: 30,
        visualStyle: "minimal",
        relationshipScene: "duo",
        layoutPreset: "card-duo",
        content: "静默改写版本测试。",
        participants: makeParticipants(2),
      }),
    /pinned to an immutable template version/,
  );

  const paidDraft = service.composeDraft({
    id: "draft-paid-order",
    accountId: "acct-paid",
    idempotencyKey: "idem-paid-v1-ok",
    kind: "card",
    templateId: "duo-card",
    templateVersion: 1,
    pinnedOrderId: "order-paid-001",
    outputRatio: "4:5",
    currentAge: 30,
    visualStyle: "minimal",
    relationshipScene: "duo",
    layoutPreset: "card-duo",
    content: "已购订单锁定 v1 4:5 画幅正常编辑。",
    participants: makeParticipants(2),
  });
  assert.equal(paidDraft.templateVersion, 1);
  assert.equal(service.buildPreviewManifest("draft-paid-order", "acct-paid").outputRatio, "4:5");
});
