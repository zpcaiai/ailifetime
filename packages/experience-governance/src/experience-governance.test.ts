import assert from "node:assert/strict";
import {
  CANONICAL_PERSONAS,
  CANONICAL_RESEARCH_PROTOCOLS,
  CANONICAL_SERVICE_BLUEPRINTS,
  createCanonicalResearchRepository,
} from "./research-catalog.js";
import test from "node:test";
import {
  DesignSystem,
  ExperienceQualityGovernance,
  InformationArchitecture,
  LocalizationRuntime,
  MANDATORY_STATUTORY_MODULES,
  PROFILE_PRESETS,
  ProductProfileCompiler,
  ResearchBlueprintRepository,
  sha256,
  type BlueprintJourney,
  type ComponentBehavior,
  type ContentObject,
  type CoreComponent,
  type PersonaKind,
  type Portal,
  type ProfilePreset,
  type RouteContract,
} from "./index.js";

const NOW = "2026-08-28T00:00:00.000Z";

test("B51 all seven presets compile dependency closure; balanced metrics, RFC approvals, and replayable plans are enforced", () => {
  assert.deepEqual(Object.keys(PROFILE_PRESETS).sort(), ["b2b2c-standard", "china-commercial", "consumer-web", "full-b2c", "full-commercial", "global-enterprise", "lean-mvp"]);
  const compiler = new ProductProfileCompiler(); const profile = compiler.compile({ id: "profile-1", version: 1, preset: "full-commercial", regions: ["CN", "EU"], languages: ["zh-CN", "en"], brands: ["ltm"], channels: ["direct", "studio"], clients: ["web", "mobile", "wechat-mini", "kiosk"], payments: ["wechat", "card"], aiProviders: ["provider-a"], deployments: ["cn", "eu"], complianceRegimes: ["PIPL", "GDPR"], commercialModels: ["b2c", "b2b2c"] }); assert.ok(profile.modules.includes("consent")); assert.ok(profile.modules.includes("multi-region"));
  for (const kind of ["north_star", "growth", "revenue", "quality", "safety", "cost"] as const) compiler.registerMetric({ id: `${kind}-metric`, kind, definition: `canonical ${kind}`, owner: `${kind}-owner`, sourceArtifactSha256: sha256(kind) }); compiler.validateMetricPortfolio(); compiler.proposeRfc({ id: "rfc-1", module: "voice", action: "enable", compatibility: "additive API v2", riskSha256: sha256("risk"), releaseGateIds: ["consent", "safety", "voice-provider"] }); compiler.approveRfc("rfc-1", "product-approver"); compiler.approveRfc("rfc-1", "security-approver"); const plan = compiler.executionPlan(profile.id, { B01: ["identity"], B14: ["media"], B63: ["mobile"], B999: ["not-selected"] }); assert.deepEqual(plan.selectedBatches, ["B01", "B14", "B63"]); assert.equal(plan.excluded.B999, "module_not_selected_by_profile"); assert.match(plan.replaySha256, /^[a-f0-9]{64}$/u);
});

test("B51 enforces statutory disclosure/consent/safety/deletion across all 7 presets, regional compliance closure, anti-vanity metrics, RFC sunset/dependency updates, and mid-flight evidence invalidation", () => {
  const presets: ProfilePreset[] = [
    "lean-mvp",
    "consumer-web",
    "full-b2c",
    "b2b2c-standard",
    "china-commercial",
    "global-enterprise",
    "full-commercial",
  ];
  for (const preset of presets) {
    const compiler = new ProductProfileCompiler();
    const compiled = compiler.compile({
      id: `preset-${preset}`,
      version: 1,
      preset,
      regions: ["CN", "EU"],
      languages: ["zh-CN", "en"],
      brands: ["ltm"],
      channels: ["direct"],
      clients: ["web"],
      payments: ["card", "wechat"],
      aiProviders: ["provider-a"],
      deployments: ["cn", "eu"],
      complianceRegimes: ["PIPL", "GDPR"],
      commercialModels: ["b2c"],
    });
    for (const statutory of MANDATORY_STATUTORY_MODULES) {
      assert.equal(compiled.modules.includes(statutory), true, `${preset} missing statutory module ${statutory}`);
    }
  }

  const compiler = new ProductProfileCompiler();
  assert.throws(
    () =>
      compiler.compile({
        id: "illegal-disable",
        version: 1,
        preset: "lean-mvp",
        regions: ["US"],
        languages: ["en"],
        brands: ["ltm"],
        channels: ["direct"],
        clients: ["web"],
        payments: [],
        aiProviders: ["provider-a"],
        deployments: ["us"],
        complianceRegimes: ["CCPA"],
        commercialModels: ["free"],
        disabledModules: ["consent"],
      }),
    /statutory capability module consent cannot be disabled/,
  );
  assert.throws(
    () =>
      compiler.compile({
        id: "illegal-batch-exclude",
        version: 1,
        preset: "lean-mvp",
        regions: ["US"],
        languages: ["en"],
        brands: ["ltm"],
        channels: ["direct"],
        clients: ["web"],
        payments: [],
        aiProviders: ["provider-a"],
        deployments: ["us"],
        complianceRegimes: ["CCPA"],
        commercialModels: ["free"],
        excludedBatches: ["B05"],
      }),
    /statutory batch B05 cannot be excluded/,
  );
  assert.throws(
    () =>
      compiler.compile({
        id: "cn-without-pipl",
        version: 1,
        preset: "china-commercial",
        regions: ["CN"],
        languages: ["zh-CN"],
        brands: ["ltm"],
        channels: ["direct"],
        clients: ["wechat-mini"],
        payments: ["wechat"],
        aiProviders: ["provider-a"],
        deployments: ["cn"],
        complianceRegimes: ["GDPR"],
        commercialModels: ["b2c"],
      }),
    /PIPL/,
  );
  assert.throws(
    () =>
      compiler.compile({
        id: "commerce-without-payment",
        version: 1,
        preset: "full-b2c",
        regions: ["US"],
        languages: ["en"],
        brands: ["ltm"],
        channels: ["direct"],
        clients: ["web"],
        payments: [],
        aiProviders: ["provider-a"],
        deployments: ["us"],
        complianceRegimes: ["CCPA"],
        commercialModels: ["b2c"],
      }),
    /payment rail/,
  );
  assert.throws(
    () =>
      compiler.registerMetric({
        id: "downloads",
        kind: "north_star",
        definition: "Total app downloads",
        owner: "growth-lead",
        sourceArtifactSha256: sha256("downloads"),
      }),
    /vanity metric/,
  );
  assert.throws(
    () =>
      compiler.proposeRfc({
        id: "rfc-disable-deletion",
        module: "deletion",
        action: "disable",
        compatibility: "none",
        riskSha256: sha256("risk"),
        releaseGateIds: ["privacy-gate"],
      }),
    /statutory module deletion/,
  );
  assert.throws(
    () =>
      compiler.proposeRfc({
        id: "rfc-deprecate-no-sunset",
        module: "kiosk",
        action: "deprecate",
        compatibility: "legacy kiosk sunset",
        riskSha256: sha256("risk"),
        releaseGateIds: ["kiosk-gate"],
      }),
    /sunsetVersion/,
  );
  const rfcDeprecate = compiler.proposeRfc({
    id: "rfc-deprecate-kiosk",
    module: "kiosk",
    action: "deprecate",
    compatibility: "migrate kiosk to web studio portal",
    sunsetVersion: "3.0.0",
    riskSha256: sha256("risk-kiosk"),
    releaseGateIds: ["kiosk-gate"],
  });
  const rfcEnable = compiler.proposeRfc({
    id: "rfc-enable-hologram",
    module: "hologram-frame",
    action: "enable",
    compatibility: "additive v2",
    dependsOn: ["consumer", "media"],
    riskSha256: sha256("risk-hologram"),
    releaseGateIds: ["media-gate", "safety-gate"],
  });
  assert.notEqual(rfcEnable.dependencyGraphSha256, rfcDeprecate.dependencyGraphSha256);

  compiler.compile({
    id: "evolving-profile",
    version: 1,
    preset: "consumer-web",
    regions: ["US"],
    languages: ["en"],
    brands: ["ltm"],
    channels: ["direct"],
    clients: ["web"],
    payments: [],
    aiProviders: ["provider-a"],
    deployments: ["us"],
    complianceRegimes: ["CCPA"],
    commercialModels: ["free"],
  });
  compiler.compile({
    id: "evolving-profile",
    version: 2,
    preset: "full-b2c",
    regions: ["US"],
    languages: ["en"],
    brands: ["ltm"],
    channels: ["direct"],
    clients: ["web"],
    payments: ["card"],
    aiProviders: ["provider-a"],
    deployments: ["us"],
    complianceRegimes: ["CCPA"],
    commercialModels: ["b2c"],
  });
  const impact = compiler.evaluateEvidenceInvalidation("evolving-profile", 1, 2, {
    B01: ["identity"],
    B31: ["commerce", "orders"],
  });
  assert.equal(impact.profileChanged, true);
  assert.deepEqual(impact.retainedBatches, ["B01"]);
  assert.deepEqual(impact.invalidatedBatches, ["B31"]);

  assert.throws(
    () =>
      compiler.executionPlan(
        "evolving-profile",
        { B00: ["audit"], B01: ["identity"], B02: ["consent"], B31: ["orders"] },
        { requiredBatches: ["B999"] },
      ),
    /unknown required batch: B999/,
  );
  const closedPlan = compiler.executionPlan(
    "evolving-profile",
    {
      B00: ["baseline-only"],
      B01: ["architecture-only"],
      B31: ["orders"],
    },
    {
      batchDependencies: {
        B01: ["B00"],
        B31: ["B01"],
      },
    },
  );
  assert.deepEqual(closedPlan.selectedBatches, ["B00", "B01", "B31"]);
});

test("B52 eight personas/journeys, risk-node mappings, safe qualitative research, and scope invalidation are traceable", () => {
  const repository = new ResearchBlueprintRepository(); const personas: PersonaKind[] = ["consumer", "family", "minor_guardian", "studio", "gift", "insurance_retirement", "support", "operations"]; for (const kind of personas) repository.addPersona({ id: `persona-${kind}`, kind, goals: ["complete task safely"], contexts: ["mobile and desktop"], accessibilityNeeds: ["plain language"], prohibitedInferences: ["health, wealth, race, religion, sexuality, insurance and credit attributes"] }); const journeys: BlueprintJourney[] = ["first_generation", "family_invite", "gift_purchase", "annual_update", "refund", "data_deletion", "partner_onboarding", "failure_recovery"]; for (const journey of journeys) repository.publishBlueprint({ journey, steps: [{ id: `${journey}-step`, actor: "customer", frontstage: "clear task", backstage: "durable workflow", systems: ["api", "worker"], risk: "high", productRequirementId: `REQ-${journey}`, eventId: `event.${journey}`, remedy: "resume or support escalation", sloMinutes: 30, owner: `${journey}-owner` }] }); repository.assertCoverage(); assert.throws(() => repository.recordStudy({ id: "study-bad", scriptSha256: sha256("script"), recruitmentCriteria: ["representative"], anonymizedRecordReferences: ["anon_research_ref_1"], sampleSize: 8, claimType: "statistical", insightIds: ["insight-1"] }), /overclaims/); repository.recordStudy({ id: "study-1", scriptSha256: sha256("script"), recruitmentCriteria: ["adult consumer with recent photo workflow"], anonymizedRecordReferences: ["anon_research_ref_1"], sampleSize: 8, claimType: "qualitative", insightIds: ["insight-1"] }); repository.trace({ insightId: "insight-1", requirementId: "REQ-first_generation", batchId: "B06", experimentId: "experiment-onboarding", assumptionVersion: 1 }); assert.equal(repository.invalidateForScopeChange(["REQ-first_generation"]), 1);
});

test("B52 canonical catalog and negative guards reject internal-employee samples, unconsented minor research, unauthorized faces, automated decisioning personas, and missing refund/failure journeys", () => {
  assert.equal(CANONICAL_PERSONAS.length, 8);
  assert.equal(CANONICAL_SERVICE_BLUEPRINTS.length, 8);
  assert.equal(CANONICAL_RESEARCH_PROTOCOLS.length, 2);

  const canonical = createCanonicalResearchRepository();
  const snapshot = canonical.exportSnapshot();
  assert.equal(snapshot.personas.length, 8);
  assert.equal(snapshot.blueprints.length, 8);
  assert.equal(snapshot.studies.length, 2);
  assert.equal(snapshot.traces.length, 5);
  assert.match(snapshot.snapshotSha256, /^[a-f0-9]{64}$/);

  // Negative Case 1: Sample consists solely of internal employees
  assert.throws(
    () =>
      canonical.recordStudy({
        id: "study-internal-only-cohorts",
        scriptSha256: sha256("script"),
        recruitmentCriteria: ["external and internal mix claimed"],
        participantCohorts: ["internal_employee"],
        anonymizedRecordReferences: ["anon_research_ref_emp_1"],
        sampleSize: 12,
        claimType: "qualitative",
        insightIds: ["insight-emp"],
      }),
    /internal employees/,
  );
  assert.throws(
    () =>
      canonical.recordStudy({
        id: "study-internal-only-count",
        scriptSha256: sha256("script"),
        recruitmentCriteria: ["company dogfooding"],
        internalEmployeeCount: 15,
        anonymizedRecordReferences: ["anon_research_ref_emp_2"],
        sampleSize: 15,
        claimType: "qualitative",
        insightIds: ["insight-emp-2"],
      }),
    /internal employees/,
  );

  // Negative Case 2: Minor research lacking guardian consent evidence
  assert.throws(
    () =>
      canonical.recordStudy({
        id: "study-minor-no-guardian",
        scriptSha256: sha256("script"),
        recruitmentCriteria: ["family with children aged 8-12"],
        includesMinorParticipants: true,
        anonymizedRecordReferences: ["anon_research_ref_minor_1"],
        sampleSize: 10,
        claimType: "qualitative",
        insightIds: ["insight-minor"],
      }),
    /guardian consent/,
  );

  // Constraint 1: Unauthorized real human faces in research materials
  assert.throws(
    () =>
      canonical.recordStudy({
        id: "study-unconsented-face",
        scriptSha256: sha256("script"),
        recruitmentCriteria: ["external adult consumers"],
        containsRealFaceMedia: true,
        anonymizedRecordReferences: ["anon_research_ref_face_1"],
        sampleSize: 10,
        claimType: "qualitative",
        insightIds: ["insight-face"],
      }),
    /unauthorized real human faces/,
  );

  // Constraint 2: Personas used for automated consequential decisioning
  assert.throws(
    () =>
      canonical.addPersona({
        id: "persona-illegal-underwriting",
        kind: "insurance_retirement",
        goals: ["automated underwriting and insurance pricing from age simulation"],
        contexts: ["backoffice"],
        accessibilityNeeds: ["standard"],
        prohibitedInferences: ["health and insurance attributes"],
      }),
    /automated high-impact decisions/,
  );

  // Constraint 3: Qualitative interview overclaimed as statistical even with large sampleSize
  assert.throws(
    () =>
      canonical.recordStudy({
        id: "study-qual-overclaim",
        scriptSha256: sha256("script"),
        evidenceMethod: "interview",
        recruitmentCriteria: ["external adult consumers"],
        anonymizedRecordReferences: ["anon_research_ref_qual_overclaim"],
        sampleSize: 150,
        claimType: "statistical",
        insightIds: ["insight-overclaim"],
      }),
    /qualitative/,
  );

  // Negative Case 3: Journey blueprints missing refund or failure_recovery fail coverage gate
  const incompleteRepo = new ResearchBlueprintRepository();
  for (const persona of CANONICAL_PERSONAS) incompleteRepo.addPersona(persona);
  for (const bp of CANONICAL_SERVICE_BLUEPRINTS) {
    if (bp.journey !== "refund" && bp.journey !== "failure_recovery") {
      incompleteRepo.publishBlueprint(bp);
    }
  }
  assert.throws(() => incompleteRepo.assertCoverage(), /blueprint coverage lacks refund/);

  // Scope/batch change invalidates linked assumptions and monotonic revalidation restores current state
  assert.equal(canonical.invalidateForBatchChange(["B03", "B12"]), 2);
  const revalidated = canonical.revalidateTrace({
    insightId: "insight-timeout-refund-reassurance",
    experimentId: "exp-failover-recovery-drawer-v2",
    nextAssumptionVersion: 2,
  });
  assert.equal(revalidated.state, "current");
  assert.equal(revalidated.assumptionVersion, 2);
});

function states(): RouteContract["states"] { return { draft: { messageKey: "state.draft", recoveryAction: "continue_editing" }, processing: { messageKey: "state.processing", recoveryAction: "view_progress" }, failed: { messageKey: "state.failed", recoveryAction: "retry_or_support" }, awaiting_authorization: { messageKey: "state.awaiting_authorization", recoveryAction: "invite_participant" }, awaiting_payment: { messageKey: "state.awaiting_payment", recoveryAction: "resume_checkout" }, refunded: { messageKey: "state.refunded", recoveryAction: "view_receipt" }, deleted: { messageKey: "state.deleted", recoveryAction: "return_to_library" } }; }

test("B53 shared machine manifest covers seven portals/ten objects and server-filters route/search by tenant, consent, child and purpose", () => {
  const ia = new InformationArchitecture(); const objects: ContentObject[] = ["project", "participant", "age_frame", "artwork", "order", "family", "partner", "store", "ticket", "settlement"]; for (const object of objects) ia.name(object, { "zh-CN": `简体-${object}`, "zh-TW": `繁體-${object}`, en: object }); const portals: Portal[] = ["consumer", "family", "partner", "store", "admin", "support", "developer"]; portals.forEach((portal, index) => ia.route({ id: `route-${portal}`, portal, path: `/${portal}/:id`, object: objects[index] ?? "project", roles: [`${portal}_reader`], purposes: ["operations"], tenantScoped: true, participantConsentStates: ["granted"], childAllowed: portal === "family", breadcrumbs: ["home", portal], deepLink: `ltm://${portal}/:id`, states: states() })); const actor = { role: "consumer_reader", tenantId: "tenant-1", purposes: ["operations"], participantConsentState: "granted", participantMinor: false }; assert.equal(ia.authorize({ routeId: "route-consumer", serverActor: actor, resourceTenantId: "tenant-1" }).portal, "consumer"); assert.throws(() => ia.authorize({ routeId: "route-consumer", serverActor: actor, resourceTenantId: "tenant-2" }), /server route policy/); assert.equal(ia.search({ portal: "consumer", serverActor: actor, resources: [{ routeId: "route-consumer", tenantId: "tenant-1" }, { routeId: "route-consumer", tenantId: "tenant-2" }] }).length, 1); const manifest = ia.manifest(); assert.equal(manifest.consumers.length, 5); assert.equal(Object.keys(manifest.objectNames).length, 10);
});

function behavior(name: CoreComponent): ComponentBehavior { return { name, keyboard: "Tab, arrows, Enter and Escape follow platform conventions", screenReader: "label, role, state and description announced", focus: "visible 2px focus ring and managed restoration", error: "error is linked with aria-describedby and role=alert", minimumTouchPx: 44, highContrast: "system colors retained", reducedMotion: "motion disabled when preferred" }; }

test("B54 tokens, safe tenant themes, twelve accessible components, changelog, visual baselines and design handoff are executable", () => {
  const design = new DesignSystem(); design.publishTokens({ version: 1, colors: { foreground: "#111111", background: "#ffffff", brand: "#0055aa" }, typography: { family: "system-ui", basePx: 16 }, spacing: { sm: 8, md: 16 }, radii: { sm: 4 }, shadows: { raised: "0 2px 4px #0003" }, motion: { fast: 120, slow: 240 }, breakpoints: { sm: 320, lg: 1024 }, density: { comfortable: 1 } }); design.theme({ tenantId: "tenant-1", baseVersion: 1, overrides: { "color.brand": "#0066cc" } }); assert.throws(() => design.theme({ tenantId: "tenant-bad", baseVersion: 1, overrides: { "color.safetyWarning": "transparent" } }), /unapproved/); const components: CoreComponent[] = ["form", "upload", "participant_authorization", "timeline", "progress", "media_preview", "price", "order", "table", "chart", "dialog", "notification"]; for (const component of components) design.behavior(behavior(component)); design.assertComponentCoverage(); const html = design.render("dialog", { id: "confirm", label: "Delete <asset>", description: "This cannot be undone", value: "Confirm" }); assert.match(html, /role="dialog"/); assert.match(html, /&lt;asset&gt;/); design.change({ version: 2, summary: "Add accessible consent state", deprecated: ["legacy-consent"], replacement: { "legacy-consent": "participant_authorization" } }); assert.equal(design.visualBaseline({ component: "dialog", viewport: "mobile", theme: "default", renderedArtifactSha256: sha256(html), approve: true }).state, "APPROVED"); assert.equal(design.visualBaseline({ component: "dialog", viewport: "mobile", theme: "default", renderedArtifactSha256: sha256(`${html}changed`), approve: false }).state, "REVIEW_REQUIRED"); assert.equal(design.handoff().componentBehaviors.length, 12);
});

function publishLocales(runtime: LocalizationRuntime): void { runtime.publish({ locale: "en", version: 1, messages: { illustrative: "AI-created illustrative simulation" }, pluralRules: { items: { one: "{count} item", other: "{count} items" } }, genderNeutral: true }); runtime.publish({ locale: "zh-CN", version: 1, messages: { illustrative: "AI 生成的示意性模拟" }, pluralRules: { items: { one: "{count} 项", other: "{count} 项" } }, genderNeutral: true }); runtime.publish({ locale: "zh-TW", version: 1, messages: { illustrative: "AI 生成的示意性模擬" }, pluralRules: { items: { one: "{count} 項", other: "{count} 項" } }, genderNeutral: true }); }

test("B55 three locale packs work across surfaces with formatting/fallback; zoned jobs dedupe; CI matrix covers accessibility/responsive/pseudo/RTL", () => {
  const runtime = new LocalizationRuntime(); publishLocales(runtime); assert.equal(runtime.message({ locale: "fr", version: 1, surface: "email", key: "illustrative" }), "AI-created illustrative simulation"); assert.equal(runtime.message({ locale: "en", version: 1, surface: "sms", key: "items", count: 2 }), "2 items"); const formatted = runtime.format({ locale: "zh-CN", currency: "CNY", amountMinor: 1_234, utc: NOW, timeZone: "Asia/Shanghai", name: { given: "明", family: "李" }, address: { country: "中国", region: "上海", city: "上海", line: "测试路1号" } }); assert.equal(formatted.name, "李明"); assert.equal(runtime.executeOnce({ jobId: "renewal-1", scheduledLocalDateTime: "2026-11-01T01:30:00", timeZone: "America/New_York", resolvedUtc: "2026-11-01T05:30:00.000Z", kind: "subscription" }), "EXECUTE"); assert.equal(runtime.executeOnce({ jobId: "renewal-1", scheduledLocalDateTime: "2026-11-01T01:30:00", timeZone: "America/New_York", resolvedUtc: "2026-11-01T06:30:00.000Z", kind: "subscription" }), "DUPLICATE"); assert.match(runtime.pseudo("Continue"), /^［/u); assert.ok(runtime.ciMatrix().audits.includes("static-a11y")); assert.ok(runtime.ciMatrix().directions.includes("rtl-reserved"));
});

test("B56 UX baselines, dual-reviewed safety copy, visual approval, release validation and privacy-safe health alerts execute", () => {
  const quality = new ExperienceQualityGovernance(); quality.baseline({ journeyId: "first-generation", taskSuccessBasisPoints: 8_500, completionP50Seconds: 120, errorBasisPoints: 500, abandonmentBasisPoints: 1_000, comprehensionBasisPoints: 9_000, satisfactionBasisPoints: 8_000, sampleSize: 30, measuredAt: NOW, evidenceSha256: sha256("baseline") }); quality.proposeCopy({ id: "copy-ai", kind: "illustrative_ai", locale: "en", version: 1, text: "AI-created illustrative simulation, not a prediction.", proposedBy: "content-author" }); assert.throws(() => quality.approveCopy("copy-ai", "content-author"), /independent/); quality.approveCopy("copy-ai", "safety-reviewer"); quality.approveCopy("copy-ai", "legal-reviewer"); assert.match(quality.copy("copy-ai"), /not a prediction/); assert.equal(quality.visual({ page: "checkout", browser: "chromium", device: "mobile", artifactSha256: sha256("screenshot-1"), approveBy: "visual-reviewer" }).state, "BASELINE_CREATED"); assert.equal(quality.visual({ page: "checkout", browser: "chromium", device: "mobile", artifactSha256: sha256("screenshot-2") }).state, "DIFF_REVIEW"); quality.validateFeature({ id: "feature-1", method: "usability_test", evidenceSha256: sha256("study"), issues: [{ severity: "medium", description: "long copy on small screens" }] }); assert.throws(() => quality.recordHealth({ journeyId: "first-generation", taskSuccessBasisPoints: 7_000, errorBasisPoints: 1_500, abandonmentBasisPoints: 2_000, rawFaceIncluded: true, sensitiveConversationIncluded: false }), /raw face/); quality.recordHealth({ journeyId: "first-generation", taskSuccessBasisPoints: 7_000, errorBasisPoints: 1_500, abandonmentBasisPoints: 2_000, rawFaceIncluded: false, sensitiveConversationIncluded: false }); assert.equal(quality.dashboard().health[0]?.alert, true);
});

test("B56 high-severity findings remain blocked unless a trusted evidence resolver accepts the exact issue binding", () => {
  const blocked = new ExperienceQualityGovernance(undefined, () => new Date(NOW));
  assert.equal(blocked.validateFeature({ id: "high-risk-feature", method: "controlled_alternative", evidenceSha256: sha256("study-high"), issues: [{ severity: "high", description: "consent wording can be misunderstood", riskAcceptanceEvidenceId: "caller-string" }] }), "blocked");
  assert.equal(blocked.featureState("high-risk-feature"), "blocked");
  const authority = { verify: (input: { featureId: string; issueSha256: string; evidenceId: string; at: string }) => input.featureId === "high-risk-feature" && input.issueSha256 === sha256(JSON.stringify({ description: "consent wording can be misunderstood", severity: "high" })) && input.evidenceId === "signed-risk-acceptance-1" && input.at === NOW };
  const governed = new ExperienceQualityGovernance(authority, () => new Date(NOW));
  assert.equal(governed.validateFeature({ id: "high-risk-feature", method: "controlled_alternative", evidenceSha256: sha256("study-high"), issues: [{ severity: "high", description: "consent wording can be misunderstood", riskAcceptanceEvidenceId: "signed-risk-acceptance-1" }] }), "validated");
});
