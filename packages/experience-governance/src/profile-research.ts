import { ExperienceError, digest, sha256, stableJson } from "./common.js";

export type ProfilePreset =
  | "lean-mvp"
  | "consumer-web"
  | "full-b2c"
  | "b2b2c-standard"
  | "china-commercial"
  | "global-enterprise"
  | "full-commercial";

export type ProfileAdoptionMode = "new" | "adapt" | "new-or-adapt";

export interface ProjectProfile {
  readonly id: string;
  readonly version: number;
  readonly mode?: ProfileAdoptionMode;
  readonly regions: readonly string[];
  readonly languages: readonly string[];
  readonly brands: readonly string[];
  readonly channels: readonly string[];
  readonly clients: readonly ("web" | "mobile" | "wechat-mini" | "kiosk")[];
  readonly payments: readonly string[];
  readonly aiProviders: readonly string[];
  readonly deployments: readonly string[];
  readonly complianceRegimes: readonly string[];
  readonly commercialModels: readonly string[];
  readonly modules: readonly string[];
}

export interface MetricDefinition {
  readonly id: string;
  readonly kind: "north_star" | "growth" | "revenue" | "quality" | "safety" | "cost";
  readonly definition: string;
  readonly owner: string;
  readonly sourceArtifactSha256: string;
}

export const MANDATORY_STATUTORY_MODULES = Object.freeze([
  "consent",
  "ai-disclosure",
  "safety",
  "deletion",
  "audit",
] as const);

export const MANDATORY_STATUTORY_BATCHES = Object.freeze([
  "B00",
  "B01",
  "B02",
  "B03",
  "B04",
  "B05",
  "B10",
  "B51",
] as const);

export const VANITY_METRIC_IDENTIFIERS = Object.freeze([
  "downloads",
  "app_downloads",
  "installs",
  "page_views",
  "pageviews",
  "pv",
  "impressions",
  "raw_clicks",
  "registered_users_total",
] as const);

const BASE_MODULE_DEPENDENCIES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  consumer: ["identity", "consent", "ai-disclosure", "safety", "deletion", "audit", "media", "generation"],
  commerce: ["consumer", "catalog", "payments", "orders"],
  family: ["consumer", "family-consent"],
  partner: ["commerce", "tenant-isolation", "partner-api"],
  china: ["wechat-mini", "china-payments", "china-data-residency"],
  enterprise: ["partner", "multi-region", "audit", "sso"],
  full: ["consumer", "commerce", "family", "partner", "china", "enterprise", "support", "analytics"],
});

export const PROFILE_PRESETS: Readonly<Record<ProfilePreset, readonly string[]>> = Object.freeze({
  "lean-mvp": ["consumer"],
  "consumer-web": ["consumer", "web"],
  "full-b2c": ["consumer", "commerce", "family", "support"],
  "b2b2c-standard": ["partner", "studio"],
  "china-commercial": ["commerce", "china"],
  "global-enterprise": ["enterprise", "mobile"],
  "full-commercial": ["full"],
});

function isVanityMetric(id: string, definition: string): boolean {
  const normalizedId = id.trim().toLowerCase().replace(/[^a-z0-9]+/gu, "_").replace(/^_+|_+$/gu, "");
  if ((VANITY_METRIC_IDENTIFIERS as readonly string[]).includes(normalizedId)) {
    return true;
  }
  const normalizedDef = definition.trim().toLowerCase();
  return (
    /^(?:total\s+|cumulative\s+|raw\s+)?(?:app\s+)?(?:downloads|installs|page\s*views|impressions|clicks)$/u.test(
      normalizedDef,
    )
  );
}

function assertRegionalAndCommercialClosure(input: {
  readonly regions: readonly string[];
  readonly clients: readonly ("web" | "mobile" | "wechat-mini" | "kiosk")[];
  readonly payments: readonly string[];
  readonly complianceRegimes: readonly string[];
  readonly modules: readonly string[];
}): void {
  const hasChinaRegion = input.regions.some((region) => region === "CN" || region === "CN-mainland");
  const hasEuRegion = input.regions.some((region) => region === "EU" || region === "EEA");
  if (hasChinaRegion && !input.complianceRegimes.includes("PIPL")) {
    throw new ExperienceError("VALIDATION", "China region profile requires PIPL in complianceRegimes");
  }
  if (hasEuRegion && !input.complianceRegimes.includes("GDPR")) {
    throw new ExperienceError("VALIDATION", "EU region profile requires GDPR in complianceRegimes");
  }
  if (input.clients.includes("wechat-mini") && (!hasChinaRegion || !input.complianceRegimes.includes("PIPL"))) {
    throw new ExperienceError("VALIDATION", "wechat-mini client requires China region and PIPL compliance closure");
  }
  if (input.modules.includes("commerce") && input.payments.length === 0) {
    throw new ExperienceError("VALIDATION", "commerce profile requires at least one configured payment rail");
  }
}

export interface ScopeRfcRecord {
  readonly id: string;
  readonly module: string;
  readonly action: "enable" | "disable" | "deprecate";
  readonly compatibility: string;
  readonly dependsOn: readonly string[];
  readonly sunsetVersion?: string;
  readonly dependencyGraphSha256: string;
  readonly riskSha256: string;
  readonly releaseGateIds: readonly string[];
  readonly approvals: readonly string[];
  readonly state: "draft" | "approved";
}

export class ProductProfileCompiler {
  readonly #profiles = new Map<string, ProjectProfile>();
  readonly #profileHistory = new Map<string, ProjectProfile>();
  readonly #metrics = new Map<string, MetricDefinition>();
  readonly #moduleDependencies = new Map<string, readonly string[]>(Object.entries(BASE_MODULE_DEPENDENCIES));
  readonly #rfcs = new Map<string, ScopeRfcRecord>();

  compile(
    input: Omit<ProjectProfile, "modules"> & {
      readonly preset: ProfilePreset;
      readonly modules?: readonly string[];
      readonly disabledModules?: readonly string[];
      readonly excludedBatches?: readonly string[];
    },
  ): ProjectProfile {
    if (
      input.version < 1 ||
      input.regions.length === 0 ||
      input.languages.length === 0 ||
      input.channels.length === 0 ||
      input.clients.length === 0 ||
      input.aiProviders.length === 0 ||
      input.deployments.length === 0 ||
      input.complianceRegimes.length === 0 ||
      input.commercialModels.length === 0 ||
      PROFILE_PRESETS[input.preset] === undefined
    ) {
      throw new ExperienceError("VALIDATION", "project profile does not satisfy its schema");
    }

    const statutoryModules = new Set<string>(MANDATORY_STATUTORY_MODULES);
    for (const disabled of input.disabledModules ?? []) {
      if (statutoryModules.has(disabled)) {
        throw new ExperienceError(
          "VALIDATION",
          `statutory capability module ${disabled} cannot be disabled by project profile`,
        );
      }
    }
    const statutoryBatches = new Set<string>(MANDATORY_STATUTORY_BATCHES);
    for (const excludedBatch of input.excludedBatches ?? []) {
      if (statutoryBatches.has(excludedBatch)) {
        throw new ExperienceError(
          "VALIDATION",
          `statutory batch ${excludedBatch} cannot be excluded by project profile`,
        );
      }
    }

    const hasChinaRegion = input.regions.some((region) => region === "CN" || region === "CN-mainland");
    const closedModules = dependencyClosure(
      [
        ...MANDATORY_STATUTORY_MODULES,
        ...(PROFILE_PRESETS[input.preset] ?? []),
        ...input.clients,
        ...input.payments,
        ...(hasChinaRegion ? ["china-data-residency"] : []),
        ...(input.modules ?? []),
      ],
      this.#dependencyRecord(),
    );

    const disabledSet = new Set(input.disabledModules ?? []);
    const finalModules = Object.freeze(closedModules.filter((mod) => !disabledSet.has(mod)));
    for (const activeModule of finalModules) {
      for (const dep of this.#moduleDependencies.get(activeModule) ?? []) {
        if (!finalModules.includes(dep)) {
          throw new ExperienceError(
            "VALIDATION",
            `disabledModules breaks dependency closure: ${activeModule} requires ${dep}`,
          );
        }
      }
    }

    assertRegionalAndCommercialClosure({
      regions: input.regions,
      clients: input.clients,
      payments: input.payments,
      complianceRegimes: input.complianceRegimes,
      modules: finalModules,
    });

    const mode: ProfileAdoptionMode = input.mode ?? "adapt";
    const profile: ProjectProfile = Object.freeze({
      id: input.id,
      version: input.version,
      ...(input.mode === undefined ? {} : { mode }),
      regions: Object.freeze([...input.regions]),
      languages: Object.freeze([...input.languages]),
      brands: Object.freeze([...input.brands]),
      channels: Object.freeze([...input.channels]),
      clients: Object.freeze([...input.clients]),
      payments: Object.freeze([...input.payments]),
      aiProviders: Object.freeze([...input.aiProviders]),
      deployments: Object.freeze([...input.deployments]),
      complianceRegimes: Object.freeze([...input.complianceRegimes]),
      commercialModels: Object.freeze([...input.commercialModels]),
      modules: finalModules,
    });

    const prior = this.#profiles.get(profile.id);
    if (prior !== undefined && profile.version !== prior.version + 1) {
      throw new ExperienceError("CONFLICT", "project profile version must advance exactly once");
    }
    this.#profiles.set(profile.id, profile);
    this.#profileHistory.set(`${profile.id}@${profile.version}`, profile);
    return profile;
  }

  registerMetric(value: MetricDefinition): void {
    if (value.definition.trim() === "" || value.owner.trim() === "" || !digest(value.sourceArtifactSha256)) {
      throw new ExperienceError("VALIDATION", "product metric lacks definition, owner, or source");
    }
    if (value.kind === "north_star" && isVanityMetric(value.id, value.definition)) {
      throw new ExperienceError("VALIDATION", "north_star metric cannot be a vanity metric");
    }
    this.#metrics.set(value.id, Object.freeze(structuredClone(value)));
  }

  validateMetricPortfolio(): void {
    const metrics = [...this.#metrics.values()];
    const kinds = new Set(metrics.map((value) => value.kind));
    for (const required of ["north_star", "growth", "revenue", "quality", "safety", "cost"] as const) {
      if (!kinds.has(required)) {
        throw new ExperienceError("VALIDATION", `metric portfolio lacks ${required} guardrail`);
      }
    }
    const growthMetrics = metrics.filter((metric) => metric.kind === "growth");
    if (growthMetrics.every((metric) => isVanityMetric(metric.id, metric.definition))) {
      throw new ExperienceError("VALIDATION", "growth metric guardrails cannot consist solely of vanity metrics");
    }
  }

  proposeRfc(input: {
    readonly id: string;
    readonly module: string;
    readonly action: "enable" | "disable" | "deprecate";
    readonly compatibility: string;
    readonly dependsOn?: readonly string[];
    readonly sunsetVersion?: string;
    readonly riskSha256: string;
    readonly releaseGateIds: readonly string[];
  }): ScopeRfcRecord {
    if (
      input.module.trim() === "" ||
      !digest(input.riskSha256) ||
      input.releaseGateIds.length === 0 ||
      input.compatibility.trim() === ""
    ) {
      throw new ExperienceError("VALIDATION", "scope RFC lacks compatibility, risk, or release gates");
    }
    if (
      (input.action === "disable" || input.action === "deprecate") &&
      (MANDATORY_STATUTORY_MODULES as readonly string[]).includes(input.module)
    ) {
      throw new ExperienceError("VALIDATION", `scope RFC cannot ${input.action} statutory module ${input.module}`);
    }
    if (input.action === "deprecate" && (input.sunsetVersion === undefined || input.sunsetVersion.trim() === "")) {
      throw new ExperienceError("VALIDATION", "deprecation scope RFC requires an explicit sunsetVersion");
    }
    const resolvedDependsOn =
      input.dependsOn !== undefined
        ? Object.freeze([...input.dependsOn])
        : Object.freeze(
            this.#moduleDependencies.get(input.module) ??
              (input.action === "enable" ? ["consent", "safety"] : []),
          );
    if (resolvedDependsOn.some((dep) => dep.trim() === "" || dep === input.module)) {
      throw new ExperienceError("VALIDATION", "scope RFC dependsOn contains empty or self-referential dependency");
    }
    if (input.action === "enable") {
      this.#moduleDependencies.set(input.module, resolvedDependsOn);
    }
    const record: ScopeRfcRecord = Object.freeze({
      id: input.id,
      module: input.module,
      action: input.action,
      compatibility: input.compatibility,
      dependsOn: resolvedDependsOn,
      ...(input.sunsetVersion === undefined ? {} : { sunsetVersion: input.sunsetVersion }),
      dependencyGraphSha256: sha256(stableJson(this.#dependencyRecord())),
      riskSha256: input.riskSha256,
      releaseGateIds: Object.freeze([...input.releaseGateIds]),
      approvals: Object.freeze([]),
      state: "draft",
    });
    this.#rfcs.set(input.id, record);
    return record;
  }

  approveRfc(id: string, actorId: string): ScopeRfcRecord {
    const current = this.#rfcs.get(id);
    if (current === undefined || actorId.trim() === "" || current.approvals.includes(actorId)) {
      throw new ExperienceError("CONFLICT", "scope RFC approval is invalid");
    }
    const approvals = Object.freeze([...current.approvals, actorId]);
    const updated: ScopeRfcRecord = Object.freeze({
      ...current,
      approvals,
      state: approvals.length >= 2 ? "approved" : "draft",
    });
    this.#rfcs.set(id, updated);
    return updated;
  }

  evaluateEvidenceInvalidation(
    profileId: string,
    fromVersion: number,
    toVersion: number,
    completedBatches: Readonly<Record<string, readonly string[]>>,
  ): Readonly<{
    profileChanged: boolean;
    globalScopeChanged: boolean;
    invalidatedBatches: readonly string[];
    retainedBatches: readonly string[];
  }> {
    const prior = this.#profileHistory.get(`${profileId}@${fromVersion}`);
    const next = this.#profileHistory.get(`${profileId}@${toVersion}`);
    if (prior === undefined || next === undefined) {
      throw new ExperienceError("NOT_FOUND", "profile version history was not found");
    }
    const globalScopeChanged =
      stableJson(prior.regions) !== stableJson(next.regions) ||
      stableJson(prior.complianceRegimes) !== stableJson(next.complianceRegimes) ||
      stableJson(prior.deployments) !== stableJson(next.deployments);
    const priorModules = new Set(prior.modules);
    const nextModules = new Set(next.modules);
    const changedModules = new Set<string>([
      ...[...priorModules].filter((mod) => !nextModules.has(mod)),
      ...[...nextModules].filter((mod) => !priorModules.has(mod)),
    ]);
    const invalidated: string[] = [];
    const retained: string[] = [];
    for (const [batchId, batchModules] of Object.entries(completedBatches)) {
      if (globalScopeChanged || batchModules.some((mod) => changedModules.has(mod))) {
        invalidated.push(batchId);
      } else {
        retained.push(batchId);
      }
    }
    invalidated.sort();
    retained.sort();
    return Object.freeze({
      profileChanged: globalScopeChanged || changedModules.size > 0,
      globalScopeChanged,
      invalidatedBatches: Object.freeze(invalidated),
      retainedBatches: Object.freeze(retained),
    });
  }

  executionPlan(
    profileId: string,
    availableBatches: Readonly<Record<string, readonly string[]>>,
    options: {
      readonly batchDependencies?: Readonly<Record<string, readonly string[]>>;
      readonly requiredBatches?: readonly string[];
      readonly excludedBatches?: readonly string[];
    } = {},
  ): Readonly<{
    profileSha256: string;
    selectedBatches: readonly string[];
    excluded: Readonly<Record<string, string>>;
    certificationScope: readonly string[];
    replaySha256: string;
  }> {
    const profile = this.#profiles.get(profileId);
    if (profile === undefined) throw new ExperienceError("NOT_FOUND", "project profile does not exist");

    const knownBatches = new Set(Object.keys(availableBatches));
    for (const requiredBatch of options.requiredBatches ?? []) {
      if (!knownBatches.has(requiredBatch)) {
        throw new ExperienceError("VALIDATION", `execution plan references unknown required batch: ${requiredBatch}`);
      }
    }
    const statutoryBatches = new Set<string>(MANDATORY_STATUTORY_BATCHES);
    const explicitExcluded = new Set<string>();
    for (const excludedBatch of options.excludedBatches ?? []) {
      if (!knownBatches.has(excludedBatch)) {
        throw new ExperienceError("VALIDATION", `execution plan references unknown excluded batch: ${excludedBatch}`);
      }
      if (statutoryBatches.has(excludedBatch)) {
        throw new ExperienceError("VALIDATION", `statutory batch ${excludedBatch} cannot be excluded`);
      }
      explicitExcluded.add(excludedBatch);
    }
    const batchDependencies = options.batchDependencies ?? {};
    for (const [batchId, deps] of Object.entries(batchDependencies)) {
      if (!knownBatches.has(batchId)) {
        throw new ExperienceError("VALIDATION", `batchDependencies references unknown batch: ${batchId}`);
      }
      for (const dep of deps) {
        if (!knownBatches.has(dep)) {
          throw new ExperienceError("VALIDATION", `batch ${batchId} depends on unknown batch: ${dep}`);
        }
      }
    }

    const selectedSet = new Set<string>(options.requiredBatches ?? []);
    for (const [batch, modules] of Object.entries(availableBatches)) {
      if (!explicitExcluded.has(batch) && modules.some((module) => profile.modules.includes(module))) {
        selectedSet.add(batch);
      }
    }

    let changed = true;
    while (changed) {
      changed = false;
      for (const batchId of [...selectedSet]) {
        for (const dep of batchDependencies[batchId] ?? []) {
          if (explicitExcluded.has(dep)) {
            throw new ExperienceError(
              "VALIDATION",
              `excluded batch ${dep} is required by dependency closure of ${batchId}`,
            );
          }
          if (!selectedSet.has(dep)) {
            selectedSet.add(dep);
            changed = true;
          }
        }
      }
    }

    const selected = [...selectedSet].sort();
    const excluded = Object.fromEntries(
      Object.keys(availableBatches)
        .filter((batch) => !selectedSet.has(batch))
        .sort()
        .map((batch) => [
          batch,
          explicitExcluded.has(batch) ? "explicitly_excluded_by_profile" : "module_not_selected_by_profile",
        ]),
    );
    const unsigned = {
      profileSha256: sha256(stableJson(profile)),
      selectedBatches: selected,
      excluded,
      certificationScope: [...profile.regions, ...profile.clients, ...profile.complianceRegimes].sort(),
    };
    return Object.freeze({ ...unsigned, replaySha256: sha256(stableJson(unsigned)) });
  }

  #dependencyRecord(): Readonly<Record<string, readonly string[]>> {
    return Object.fromEntries(
      [...this.#moduleDependencies.entries()].sort(([a], [b]) => a.localeCompare(b)),
    );
  }
}

export type PersonaKind =
  | "consumer"
  | "family"
  | "minor_guardian"
  | "studio"
  | "gift"
  | "insurance_retirement"
  | "support"
  | "operations";

export const MANDATORY_PERSONA_KINDS: readonly PersonaKind[] = Object.freeze([
  "consumer",
  "family",
  "minor_guardian",
  "studio",
  "gift",
  "insurance_retirement",
  "support",
  "operations",
]);

export interface Persona {
  readonly id: string;
  readonly kind: PersonaKind;
  readonly goals: readonly string[];
  readonly contexts: readonly string[];
  readonly accessibilityNeeds: readonly string[];
  readonly prohibitedInferences: readonly string[];
  readonly automatedDecisioningAllowed?: boolean;
}

export type BlueprintJourney =
  | "first_generation"
  | "family_invite"
  | "gift_purchase"
  | "annual_update"
  | "refund"
  | "data_deletion"
  | "partner_onboarding"
  | "failure_recovery";

export const MANDATORY_BLUEPRINT_JOURNEYS: readonly BlueprintJourney[] = Object.freeze([
  "first_generation",
  "family_invite",
  "gift_purchase",
  "annual_update",
  "refund",
  "data_deletion",
  "partner_onboarding",
  "failure_recovery",
]);

export interface BlueprintStep {
  readonly id: string;
  readonly actor: string;
  readonly frontstage: string;
  readonly backstage: string;
  readonly systems: readonly string[];
  readonly risk: "low" | "medium" | "high";
  readonly productRequirementId: string;
  readonly eventId: string;
  readonly remedy: string;
  readonly sloMinutes: number;
  readonly owner: string;
}

export interface ServiceBlueprint {
  readonly journey: BlueprintJourney;
  readonly steps: readonly BlueprintStep[];
}

export type ResearchEvidenceMethod =
  | "interview"
  | "usability_test"
  | "diary_study"
  | "survey"
  | "telemetry_experiment";

export type ResearchParticipantCohort =
  | "external_consumer"
  | "external_family"
  | "external_partner"
  | "minor_with_guardian"
  | "internal_employee";

export interface ResearchStudyInput {
  readonly id: string;
  readonly scriptSha256: string;
  readonly recruitmentCriteria: readonly string[];
  readonly anonymizedRecordReferences: readonly string[];
  readonly sampleSize: number;
  readonly claimType: "qualitative" | "statistical";
  readonly insightIds: readonly string[];
  readonly evidenceMethod?: ResearchEvidenceMethod;
  readonly participantCohorts?: readonly ResearchParticipantCohort[];
  readonly internalEmployeeCount?: number;
  readonly includesMinorParticipants?: boolean;
  readonly guardianConsentArtifactSha256?: string;
  readonly containsRealFaceMedia?: boolean;
  readonly faceAuthorizationArtifactSha256?: string;
}

export interface ResearchTraceRecord {
  readonly insightId: string;
  readonly requirementId: string;
  readonly batchId: string;
  readonly experimentId: string;
  readonly assumptionVersion: number;
  readonly state: "current" | "revalidate";
}

const PROHIBITED_AUTOMATED_GOAL =
  /\b(?:automated\s+underwriting|credit\s+scoring|insurance\s+pricing|claim\s+denial|employment\s+screening|medical\s+diagnosis|eligibility\s+scoring)\b/iu;
const QUALITATIVE_ONLY_METHODS = new Set<ResearchEvidenceMethod>([
  "interview",
  "usability_test",
  "diary_study",
]);
const BATCH_ID_PATTERN = /^B(?:0[0-9]|[1-9][0-9]|1[01][0-9]|12[0-7])$/u;

export class ResearchBlueprintRepository {
  readonly #personas = new Map<string, Persona>();
  readonly #blueprints = new Map<BlueprintJourney, ServiceBlueprint>();
  readonly #studies = new Map<string, Readonly<ResearchStudyInput>>();
  readonly #traces = new Map<string, Readonly<ResearchTraceRecord>>();

  addPersona(value: Persona): void {
    if (value.automatedDecisioningAllowed === true || value.goals.some((goal) => PROHIBITED_AUTOMATED_GOAL.test(goal))) {
      throw new ExperienceError(
        "AUTHORIZATION",
        "personas are for UX and service design only and cannot drive automated high-impact decisions",
      );
    }
    if (
      value.id.trim() === "" ||
      !(MANDATORY_PERSONA_KINDS as readonly string[]).includes(value.kind) ||
      value.goals.length === 0 ||
      value.contexts.length === 0 ||
      value.accessibilityNeeds.length === 0 ||
      value.prohibitedInferences.length === 0 ||
      !value.prohibitedInferences.some((item) =>
        /health|wealth|race|religion|sexual|insurance|credit|longevity|lifespan/iu.test(item),
      )
    ) {
      throw new ExperienceError("VALIDATION", "persona lacks goals, contexts, accessibility needs, or sensitive-inference boundaries");
    }
    this.#personas.set(value.id, Object.freeze(structuredClone(value)));
  }

  assertCoverage(): void {
    const kinds = new Set([...this.#personas.values()].map((value) => value.kind));
    for (const kind of MANDATORY_PERSONA_KINDS) {
      if (!kinds.has(kind)) throw new ExperienceError("VALIDATION", `persona coverage lacks ${kind}`);
    }
    const journeys = new Set(this.#blueprints.keys());
    for (const journey of MANDATORY_BLUEPRINT_JOURNEYS) {
      if (!journeys.has(journey)) throw new ExperienceError("VALIDATION", `blueprint coverage lacks ${journey}`);
    }
    for (const criticalRecoveryJourney of ["refund", "data_deletion", "failure_recovery"] as const) {
      const bp = this.#blueprints.get(criticalRecoveryJourney);
      if (bp === undefined || !bp.steps.some((step) => step.risk === "high")) {
        throw new ExperienceError(
          "VALIDATION",
          `critical recovery blueprint ${criticalRecoveryJourney} must model at least one high-risk node`,
        );
      }
    }
  }

  publishBlueprint(value: ServiceBlueprint): void {
    if (
      !(MANDATORY_BLUEPRINT_JOURNEYS as readonly string[]).includes(value.journey) ||
      value.steps.length === 0 ||
      !value.steps.some((step) => step.risk === "high" || step.risk === "medium") ||
      value.steps.some(
        (step) =>
          step.id.trim() === "" ||
          step.actor.trim() === "" ||
          step.frontstage.trim() === "" ||
          step.backstage.trim() === "" ||
          step.systems.length === 0 ||
          step.productRequirementId.trim() === "" ||
          step.eventId.trim() === "" ||
          step.remedy.trim() === "" ||
          !Number.isSafeInteger(step.sloMinutes) ||
          step.sloMinutes < 1 ||
          step.owner.trim() === "",
      )
    ) {
      throw new ExperienceError(
        "VALIDATION",
        "service blueprint lacks valid journey, steps, risk-node requirement, event, remedy, SLO, or owner",
      );
    }
    this.#blueprints.set(value.journey, Object.freeze(structuredClone(value)));
  }

  recordStudy(value: ResearchStudyInput): void {
    if (
      value.containsRealFaceMedia === true &&
      !digest(value.faceAuthorizationArtifactSha256)
    ) {
      throw new ExperienceError(
        "AUTHORIZATION",
        "research materials cannot contain unauthorized real human faces",
      );
    }
    const requiresMinorGuardianConsent =
      value.includesMinorParticipants === true ||
      (value.participantCohorts?.includes("minor_with_guardian") ?? false);
    if (requiresMinorGuardianConsent && !digest(value.guardianConsentArtifactSha256)) {
      throw new ExperienceError(
        "AUTHORIZATION",
        "minor research requires verified guardian consent evidence",
      );
    }
    const allInternalByCount =
      value.internalEmployeeCount !== undefined &&
      (!Number.isSafeInteger(value.internalEmployeeCount) ||
        value.internalEmployeeCount < 0 ||
        value.internalEmployeeCount >= value.sampleSize);
    const allInternalByCohort =
      value.participantCohorts !== undefined &&
      (value.participantCohorts.length === 0 ||
        value.participantCohorts.every((cohort) => cohort === "internal_employee"));
    const allInternalByCriteria =
      value.recruitmentCriteria.length > 0 &&
      value.recruitmentCriteria.every((criterion) =>
        /\binternal\s+(?:employees?|staff|team)(?:\s+only)?\b|^内部员工$/iu.test(criterion.trim()),
      );
    if (allInternalByCount || allInternalByCohort || allInternalByCriteria) {
      throw new ExperienceError(
        "VALIDATION",
        "research study sample cannot consist solely of internal employees",
      );
    }
    const qualitativeMethodOverclaim =
      value.claimType === "statistical" &&
      value.evidenceMethod !== undefined &&
      QUALITATIVE_ONLY_METHODS.has(value.evidenceMethod);
    if (
      value.id.trim() === "" ||
      !digest(value.scriptSha256) ||
      value.recruitmentCriteria.length === 0 ||
      value.anonymizedRecordReferences.length === 0 ||
      value.anonymizedRecordReferences.some((item) => !/^anon_research_ref_[A-Za-z0-9_-]+$/u.test(item)) ||
      !Number.isSafeInteger(value.sampleSize) ||
      value.sampleSize < 1 ||
      (value.claimType === "statistical" && value.sampleSize < 100) ||
      qualitativeMethodOverclaim ||
      value.insightIds.length === 0 ||
      value.insightIds.some((id) => id.trim() === "")
    ) {
      throw new ExperienceError("VALIDATION", "research study is unsafe, incomplete, or overclaims a small/qualitative sample");
    }
    this.#studies.set(value.id, Object.freeze(structuredClone(value)));
  }

  trace(input: {
    readonly insightId: string;
    readonly requirementId: string;
    readonly batchId: string;
    readonly experimentId: string;
    readonly assumptionVersion: number;
  }): void {
    if (
      input.insightId.trim() === "" ||
      input.requirementId.trim() === "" ||
      !BATCH_ID_PATTERN.test(input.batchId) ||
      input.experimentId.trim() === "" ||
      !Number.isSafeInteger(input.assumptionVersion) ||
      input.assumptionVersion < 1
    ) {
      throw new ExperienceError("VALIDATION", "research trace fields or assumption version are invalid");
    }
    if (
      this.#studies.size > 0 &&
      ![...this.#studies.values()].some((study) => study.insightIds.includes(input.insightId))
    ) {
      throw new ExperienceError("NOT_FOUND", `insight ${input.insightId} is not backed by any recorded study`);
    }
    this.#traces.set(input.insightId, Object.freeze({ ...input, state: "current" }));
  }

  invalidateForScopeChange(requirementIds: readonly string[]): number {
    let changed = 0;
    for (const [id, trace] of this.#traces) {
      if (requirementIds.includes(trace.requirementId)) {
        this.#traces.set(id, Object.freeze({ ...trace, state: "revalidate" }));
        changed += 1;
      }
    }
    return changed;
  }

  invalidateForBatchChange(batchIds: readonly string[]): number {
    let changed = 0;
    for (const [id, trace] of this.#traces) {
      if (batchIds.includes(trace.batchId)) {
        this.#traces.set(id, Object.freeze({ ...trace, state: "revalidate" }));
        changed += 1;
      }
    }
    return changed;
  }

  revalidateTrace(input: {
    readonly insightId: string;
    readonly experimentId: string;
    readonly nextAssumptionVersion: number;
  }): ResearchTraceRecord {
    const current = this.#traces.get(input.insightId);
    if (current === undefined) {
      throw new ExperienceError("NOT_FOUND", `trace ${input.insightId} does not exist`);
    }
    if (
      input.experimentId.trim() === "" ||
      !Number.isSafeInteger(input.nextAssumptionVersion) ||
      input.nextAssumptionVersion <= current.assumptionVersion
    ) {
      throw new ExperienceError("CONFLICT", "revalidation must advance assumptionVersion monotonically");
    }
    const updated: ResearchTraceRecord = Object.freeze({
      ...current,
      experimentId: input.experimentId,
      assumptionVersion: input.nextAssumptionVersion,
      state: "current",
    });
    this.#traces.set(input.insightId, updated);
    return updated;
  }

  exportSnapshot(): Readonly<{
    readonly personas: readonly Persona[];
    readonly blueprints: readonly ServiceBlueprint[];
    readonly studies: readonly Readonly<ResearchStudyInput>[];
    readonly traces: readonly Readonly<ResearchTraceRecord>[];
    readonly snapshotSha256: string;
  }> {
    this.assertCoverage();
    const personas = [...this.#personas.values()].sort((a, b) => a.id.localeCompare(b.id));
    const blueprints = [...this.#blueprints.values()].sort((a, b) => a.journey.localeCompare(b.journey));
    const studies = [...this.#studies.values()].sort((a, b) => a.id.localeCompare(b.id));
    const traces = [...this.#traces.values()].sort((a, b) => a.insightId.localeCompare(b.insightId));
    const unsigned = { personas, blueprints, studies, traces };
    return Object.freeze({
      personas: Object.freeze(personas),
      blueprints: Object.freeze(blueprints),
      studies: Object.freeze(studies),
      traces: Object.freeze(traces),
      snapshotSha256: sha256(stableJson(unsigned)),
    });
  }
}

function dependencyClosure(
  initial: readonly string[],
  dependencies: Readonly<Record<string, readonly string[]>>,
): readonly string[] {
  const selected = new Set(initial);
  let changed = true;
  while (changed) {
    changed = false;
    for (const module of [...selected]) {
      for (const dependency of dependencies[module] ?? []) {
        if (!selected.has(dependency)) {
          selected.add(dependency);
          changed = true;
        }
      }
    }
  }
  return Object.freeze([...selected].sort());
}
