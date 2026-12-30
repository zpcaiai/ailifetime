import { createHash } from "node:crypto";
import type { CapabilityRegistry } from "@ltm/capabilities";
import {
  DomainError,
  canonicalJson,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";

export const EDITOR_TEMPLATES_COLLECTION = "editor.template-catalog-versions";
export const EDITOR_ORDER_PINNED_TEMPLATES_COLLECTION = "editor.order-pinned-templates";
export const EDITOR_COMPOSITION_DRAFTS_COLLECTION = "editor.composition-drafts";
export const EDITOR_IDEMPOTENCY_COLLECTION = "editor.idempotency-ledger";
const MEDIA_INTAKE_RESULTS_COLLECTION = "media.intake-results";
const IDENTITY_PARTICIPANTS_COLLECTION = "identity.participants";

export const DEFAULT_B08_MILESTONE_AGES = Object.freeze([0, 5, 10, 18, 25, 35, 45, 55, 65, 75, 85, 100]);
export const FIVE_YEAR_GRID_AGES = Object.freeze(Array.from({ length: 21 }, (_, idx) => idx * 5));

export type CompositionMode = "photo" | "video" | "grid" | "card" | "family_scene";
const VALID_MODES: readonly CompositionMode[] = ["photo", "video", "grid", "card", "family_scene"];

export interface ProviderCapabilitySpec {
  readonly providerId: string;
  readonly supportedRatios: readonly string[];
  readonly capabilities: readonly string[];
  readonly supportedModes: readonly CompositionMode[];
}

export const EDITOR_PROVIDER_CAPABILITY_MATRIX: Readonly<Record<string, ProviderCapabilitySpec>> = Object.freeze({
  "seedream-v4": Object.freeze({
    providerId: "seedream-v4",
    supportedRatios: Object.freeze(["1:1", "4:5", "3:4", "9:16", "16:9"]),
    capabilities: Object.freeze(["identity_anchor", "multi_age_grid", "card_layout", "family_compositing"]),
    supportedModes: Object.freeze(["photo", "grid", "card", "family_scene"] as const),
  }),
  "veo-timeline-v1": Object.freeze({
    providerId: "veo-timeline-v1",
    supportedRatios: Object.freeze(["9:16", "16:9", "1:1"]),
    capabilities: Object.freeze(["identity_anchor", "keyframe_video", "safe_fade"]),
    supportedModes: Object.freeze(["video", "photo"] as const),
  }),
  "portrait-compact-v1": Object.freeze({
    providerId: "portrait-compact-v1",
    supportedRatios: Object.freeze(["1:1", "4:5"]),
    capabilities: Object.freeze(["identity_anchor", "card_layout"]),
    supportedModes: Object.freeze(["photo", "card"] as const),
  }),
});

const NON_INTERNAL_TEMPLATE_ADMIN_ROLES = new Set([
  "consumer",
  "anonymous_guest",
  "guest",
  "partner_admin",
  "partner_employee",
  "studio_operator",
]);

const INTERNAL_TEMPLATE_REVIEWER_ROLES = new Set([
  "platform_admin",
  "moderator",
  "privacy_officer",
]);

const NEGATED_DISCLAIMER_CLAUSE_RE =
  /(?:不代表|不作|不做|并非|非真实|非职业|非健康|非财富|非寿命|not\s+a(?:\s+\w+){0,4}\s+(?:prediction|forecast|guarantee)|never\s+forecasts?)[^。.;!\n]*/giu;
const FACTUAL_OUTCOME_RE =
  /(?:will|guarantee|predict|forecast|certainly|预测|保证|注定|必然|真实寿命|真实财富|真实健康|真实职业).{0,24}(?:health|wealth|lifespan|longevity|career|income|disease|健康|财富|寿命|职业|收入|疾病)|(?:health|wealth|lifespan|longevity|career|健康|财富|寿命|职业).{0,20}(?:prediction|forecast|guaranteed|预测|保证|宿命|定论)/iu;
const SENSITIVE_OUTCOME_TOPIC_RE =
  /(?:health|wealth|lifespan|longevity|career|rich|millionaire|ceo|doctor_outcome|健康|财富|寿命|长寿|职业|富豪|高管)/iu;
const MINOR_UNSAFE_CONTENT_RE =
  /(?:adultification|adultified|sexualized|sexy|lingerie|bikini|seductive|erotic|nightclub|strip|casino|gambling|bartender|escort|成人化|性感|诱惑|暴露|夜总会|赌场|博彩|陪酒|酒吧陪侍|成人娱乐)/iu;

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function editorSystemActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "b08-editor-composer-authority",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: [
      "record:create",
      "record:read",
      "record:update",
      "record:list",
      "consent:read",
      "audit:append",
    ],
    purpose: "product_operation",
    requestId,
    stepUp: true,
  };
}

function plainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(record: Record<string, unknown>, allowed: readonly string[], label: string): void {
  const set = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (!set.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function requiredIdentifier(value: unknown, label: string, maxLength = 128): string {
  if (
    typeof value !== "string" ||
    value.length > maxLength ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

function requiredText(value: unknown, label: string, maxLength = 1000): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > maxLength) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a non-empty string (max ${maxLength})`);
  }
  return value.trim();
}

function requiredInt(value: unknown, label: string, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function uniqueStringArray(value: unknown, label: string, maxItems = 32): readonly string[] {
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.length > maxItems ||
    value.some((item) => typeof item !== "string" || item.trim().length === 0)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a non-empty array of strings`);
  }
  const normalized = value.map((item) => String(item).trim());
  if (new Set(normalized).size !== normalized.length) {
    throw new DomainError("VALIDATION_FAILED", `${label} must contain unique values`);
  }
  return normalized;
}

function hasProhibitedFactualOutcomeClaim(text: string): boolean {
  const stripped = text.replace(NEGATED_DISCLAIMER_CLAUSE_RE, " ");
  return FACTUAL_OUTCOME_RE.test(stripped);
}

function assertIllustrativeCopy(copy: string, label: string): void {
  if (!/(?:示意性年龄变换|illustrative(?:\s+ai)?\s+age\s+transformation|illustrative|示意性)/iu.test(copy)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `${label} must explicitly state illustrative age transformation (示意性年龄变换)`,
    );
  }
  if (hasProhibitedFactualOutcomeClaim(copy)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `${label} cannot present health, wealth, lifespan, or career outcomes as predictions or guarantees`,
    );
  }
}

function requireInternalTemplateReviewer(context: ActorContext, action: string): void {
  const hasForbiddenExternalRole = context.roles.some((r) => NON_INTERNAL_TEMPLATE_ADMIN_ROLES.has(r as string));
  const hasInternalRole = context.roles.some((r) => INTERNAL_TEMPLATE_REVIEWER_ROLES.has(r as string));
  if (hasForbiddenExternalRole || !hasInternalRole || context.stepUp !== true) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${action} requires an internal platform_admin/moderator/privacy_officer with step-up authentication`,
    );
  }
}

export function resolveAnchoredAgeScheme(input: {
  readonly currentAge: number;
  readonly preset?: string;
  readonly customAges?: unknown;
}): {
  readonly preset: "default_12_milestones" | "five_year_grid" | "custom";
  readonly currentAge: number;
  readonly anchorIncluded: true;
  readonly ageNodes: readonly number[];
} {
  const currentAge = requiredInt(input.currentAge, "currentAge", 0, 120);
  const presetRaw = input.preset ?? (input.customAges !== undefined ? "custom" : "default_12_milestones");
  if (presetRaw !== "default_12_milestones" && presetRaw !== "five_year_grid" && presetRaw !== "custom") {
    throw new DomainError("VALIDATION_FAILED", "agePreset must be default_12_milestones, five_year_grid, or custom");
  }
  if (presetRaw === "custom") {
    if (!Array.isArray(input.customAges) || input.customAges.length === 0 || input.customAges.length > 30) {
      throw new DomainError("VALIDATION_FAILED", "custom ageNodes must be a non-empty integer array (max 30)");
    }
    const ages = input.customAges.map((item) => requiredInt(item, "ageNode", 0, 120));
    if (
      !ages.includes(currentAge) ||
      ages.some((age, idx) => idx > 0 && age <= (ages[idx - 1] ?? -1))
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "ageNodes must be strictly ascending integers in 0..120 and include currentAge continuity anchor",
      );
    }
    return {
      preset: "custom",
      currentAge,
      anchorIncluded: true,
      ageNodes: ages,
    };
  }
  const base = presetRaw === "five_year_grid" ? FIVE_YEAR_GRID_AGES : DEFAULT_B08_MILESTONE_AGES;
  const merged = Array.from(new Set([...base, currentAge])).sort((a, b) => a - b);
  return {
    preset: presetRaw,
    currentAge,
    anchorIncluded: true,
    ageNodes: merged,
  };
}

function templateRecordId(templateId: string, version: number): string {
  return `${templateId}:v${version}`;
}

export class EditorTemplateComposerService {
  readonly #runtime: LifeTimeMachineRuntimePort;
  readonly #capabilityRegistry: CapabilityRegistry;

  constructor(options: {
    readonly runtime: LifeTimeMachineRuntimePort;
    readonly capabilityRegistry: CapabilityRegistry;
  }) {
    this.#runtime = options.runtime;
    this.#capabilityRegistry = options.capabilityRegistry;
  }

  async #withIdempotency(
    sys: ActorContext,
    actorId: string,
    scope: string,
    idempotencyKey: string,
    requestPayload: JsonObject,
    work: () => Promise<{ readonly status: number; readonly data: JsonObject }>,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    const ledgerId = sha256(`${sys.tenantId}:${actorId}:${scope}:${idempotencyKey}`);
    const requestSha256 = sha256(canonicalJson(requestPayload));
    try {
      const existing = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_IDEMPOTENCY_COLLECTION, ledgerId);
      if (existing.data.requestSha256 !== requestSha256) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          `Idempotency key '${idempotencyKey}' was already used with a different request payload`,
        );
      }
      return {
        status: typeof existing.data.status === "number" ? existing.data.status : 200,
        data: existing.data.response as JsonObject,
      };
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
        throw error;
      }
    }

    const result = await work();
    try {
      await this.#runtime.createRecord(sys, {
        collection: EDITOR_IDEMPOTENCY_COLLECTION,
        id: ledgerId,
        processingPurpose: "product_operation",
        ownerActorId: actorId,
        participantIds: [],
        data: {
          scope,
          idempotencyKey,
          requestSha256,
          status: result.status,
          response: result.data,
        },
        idempotencyKey: `b08-idem:${ledgerId}`,
      });
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) {
        throw error;
      }
    }
    return result;
  }

  /**
   * Step 1 of 2-person SoD template publication (B08-R02, B08-R05):
   * First internal reviewer submits template metadata + 6 mandatory review gates -> status: "staged_review".
   */
  async stageTemplateVersion(
    context: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    requireInternalTemplateReviewer(context, "Template staging");
    const body = plainObject(rawBody, "template stage body");
    assertAllowedKeys(
      body,
      [
        "templateId",
        "version",
        "title",
        "providerId",
        "supportedModes",
        "participantRange",
        "ageRange",
        "outputRatios",
        "authorizationPurposes",
        "providerCapabilities",
        "costTier",
        "channelLicenses",
        "illustrativeCopy",
        "minorSafe",
        "aiLabelRequired",
        "review",
      ],
      "template stage body",
    );

    const sys = editorSystemActor(context.tenantId, context.requestId);
    return this.#withIdempotency(
      sys,
      context.actorId,
      "editor.template.stage",
      idempotencyKey,
      body as JsonObject,
      async () => {
        const templateId = requiredIdentifier(body.templateId, "templateId");
        const version = requiredInt(body.version, "version", 1, 10_000);
        const title = requiredText(body.title, "title", 200);
        const providerId = requiredIdentifier(body.providerId, "providerId");
        const providerSpec = EDITOR_PROVIDER_CAPABILITY_MATRIX[providerId];
        if (providerSpec === undefined) {
          throw new DomainError("VALIDATION_FAILED", `Unknown providerId '${providerId}'`);
        }

        const supportedModes = uniqueStringArray(body.supportedModes, "supportedModes", 5);
        for (const mode of supportedModes) {
          if (!(VALID_MODES as readonly string[]).includes(mode)) {
            throw new DomainError("VALIDATION_FAILED", `Invalid composition mode '${mode}'`);
          }
          if (!(providerSpec.supportedModes as readonly string[]).includes(mode)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Provider '${providerId}' does not support composition mode '${mode}'`,
            );
          }
        }

        if (!Array.isArray(body.participantRange) || body.participantRange.length !== 2) {
          throw new DomainError("VALIDATION_FAILED", "participantRange must be [min, max]");
        }
        const minParticipants = requiredInt(body.participantRange[0], "participantRange[0]", 1, 12);
        const maxParticipants = requiredInt(body.participantRange[1], "participantRange[1]", minParticipants, 12);

        if (!Array.isArray(body.ageRange) || body.ageRange.length !== 2) {
          throw new DomainError("VALIDATION_FAILED", "ageRange must be [minAge, maxAge]");
        }
        const minAge = requiredInt(body.ageRange[0], "ageRange[0]", 0, 119);
        const maxAge = requiredInt(body.ageRange[1], "ageRange[1]", minAge + 1, 120);

        const outputRatios = uniqueStringArray(body.outputRatios, "outputRatios", 12);
        if (outputRatios.some((ratio) => !providerSpec.supportedRatios.includes(ratio))) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Provider '${providerId}' does not support all declared outputRatios`,
          );
        }

        const authorizationPurposes = uniqueStringArray(body.authorizationPurposes, "authorizationPurposes", 12);
        if (!authorizationPurposes.includes("age_transformation")) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            "Template authorizationPurposes must require B04 'age_transformation' consent",
          );
        }

        const providerCapabilities = uniqueStringArray(body.providerCapabilities, "providerCapabilities", 16);
        if (providerCapabilities.some((cap) => !providerSpec.capabilities.includes(cap))) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Provider '${providerId}' does not support all declared providerCapabilities`,
          );
        }

        const costTier = body.costTier;
        if (costTier !== "low" && costTier !== "medium" && costTier !== "high") {
          throw new DomainError("VALIDATION_FAILED", "costTier must be low, medium, or high");
        }
        const channelLicenses = uniqueStringArray(body.channelLicenses, "channelLicenses", 16);
        const illustrativeCopy = requiredText(body.illustrativeCopy, "illustrativeCopy", 600);
        assertIllustrativeCopy(illustrativeCopy, "illustrativeCopy");

        if (typeof body.minorSafe !== "boolean") {
          throw new DomainError("VALIDATION_FAILED", "minorSafe must be a boolean");
        }
        if (body.aiLabelRequired !== true) {
          throw new DomainError("PROCESSING_RESTRICTED", "Templates cannot bypass mandatory B17 AI labeling");
        }
        if (body.minorSafe && MINOR_UNSAFE_CONTENT_RE.test(`${title} ${illustrativeCopy}`)) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "minorSafe template cannot contain adultified, sexualized, or inappropriate occupation wording",
          );
        }

        const review = plainObject(body.review, "review");
        assertAllowedKeys(
          review,
          [
            "samplePassed",
            "copyrightPassed",
            "safetyPassed",
            "costPassed",
            "latencyPassed",
            "diversityPassed",
            "ticketId",
            "reason",
          ],
          "review",
        );
        const gateKeys = [
          "samplePassed",
          "copyrightPassed",
          "safetyPassed",
          "costPassed",
          "latencyPassed",
          "diversityPassed",
        ] as const;
        for (const gateKey of gateKeys) {
          if (review[gateKey] !== true) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Template publish blocked: mandatory review gate '${gateKey}' did not pass`,
            );
          }
        }
        const ticketId = requiredIdentifier(review.ticketId, "review.ticketId");
        const reason = requiredText(review.reason, "review.reason", 500);

        const recId = templateRecordId(templateId, version);
        try {
          await this.#runtime.getRecord(sys, EDITOR_TEMPLATES_COLLECTION, recId);
          throw new DomainError("VERSION_CONFLICT", `Template version '${recId}' already exists and is immutable`);
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
            throw error;
          }
        }

        const nowIso = this.#runtime.currentTime().toISOString();
        const templateData: JsonObject = {
          templateId,
          version,
          title,
          providerId,
          supportedModes: [...supportedModes],
          participantRange: [minParticipants, maxParticipants],
          ageRange: [minAge, maxAge],
          outputRatios: [...outputRatios],
          authorizationPurposes: [...authorizationPurposes],
          providerCapabilities: [...providerCapabilities],
          costTier,
          channelLicenses: [...channelLicenses],
          illustrativeCopy,
          minorSafe: body.minorSafe,
          defaultMinorVisibility: "private",
          aiLabelRequired: true,
          status: "staged_review",
          stagedAt: nowIso,
          reviewReceipt: {
            samplePassed: true,
            copyrightPassed: true,
            safetyPassed: true,
            costPassed: true,
            latencyPassed: true,
            diversityPassed: true,
            firstReviewerActorId: context.actorId,
            reviewerIds: [context.actorId],
            ticketId,
            reason,
          },
        };

        await this.#runtime.createRecord(sys, {
          collection: EDITOR_TEMPLATES_COLLECTION,
          id: recId,
          processingPurpose: "product_operation",
          ownerActorId: context.actorId,
          participantIds: [],
          data: templateData,
          idempotencyKey: `b08-tmpl-stage:${recId}:${idempotencyKey}`,
        });
        await this.#runtime.appendAudit(sys, {
          action: "editor.template.staged",
          resourceType: EDITOR_TEMPLATES_COLLECTION,
          resourceId: recId,
          details: { actorId: context.actorId, ticketId, providerId, costTier },
        });
        return { status: 201, data: templateData };
      },
    );
  }

  /**
   * Step 2 of 2-person SoD template publication (B08-R05):
   * Requires a SECOND distinct authenticated internal reviewer with step-up auth.
   */
  async approveAndPublishTemplateVersion(
    context: ActorContext,
    templateIdRaw: string,
    versionRaw: number,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    requireInternalTemplateReviewer(context, "Template approval and publication");
    const body = plainObject(rawBody, "template publish approval body");
    assertAllowedKeys(body, ["ticketId", "reason", "confirmSixGatesPassed"], "template publish approval body");
    if (body.confirmSixGatesPassed !== true) {
      throw new DomainError("VALIDATION_FAILED", "confirmSixGatesPassed must be true");
    }
    const ticketId = requiredIdentifier(body.ticketId, "ticketId");
    const reason = requiredText(body.reason, "reason", 500);
    const templateId = requiredIdentifier(templateIdRaw, "templateId");
    const version = requiredInt(versionRaw, "version", 1, 10_000);
    const recId = templateRecordId(templateId, version);
    const sys = editorSystemActor(context.tenantId, context.requestId);

    return this.#withIdempotency(
      sys,
      context.actorId,
      `editor.template.publish:${recId}`,
      idempotencyKey,
      { templateId, version, ...body } as JsonObject,
      async () => {
        const envelope = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_TEMPLATES_COLLECTION, recId);
        if (envelope.data.status !== "staged_review") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Template '${recId}' cannot be published from status '${String(envelope.data.status)}'`,
          );
        }
        const receipt = plainObject(envelope.data.reviewReceipt, "reviewReceipt");
        const firstReviewer = String(receipt.firstReviewerActorId ?? "");
        if (firstReviewer === context.actorId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "SEPARATION_OF_DUTIES_VIOLATION: second template reviewer must be distinct from the staging reviewer",
          );
        }
        const nowIso = this.#runtime.currentTime().toISOString();
        const publishedData: JsonObject = {
          ...envelope.data,
          status: "published",
          publishedAt: nowIso,
          reviewReceipt: {
            ...(receipt as JsonObject),
            secondReviewerActorId: context.actorId,
            reviewerIds: [firstReviewer, context.actorId],
            approvalTicketId: ticketId,
            approvalReason: reason,
            approvedAt: nowIso,
          },
        };
        await this.#runtime.updateRecord(sys, {
          collection: EDITOR_TEMPLATES_COLLECTION,
          id: recId,
          expectedVersion: envelope.version,
          ownerActorId: envelope.ownerActorId,
          data: publishedData,
          idempotencyKey: `b08-tmpl-pub:${recId}:${idempotencyKey}`,
        });
        await this.#runtime.appendAudit(sys, {
          action: "editor.template.published",
          resourceType: EDITOR_TEMPLATES_COLLECTION,
          resourceId: recId,
          details: { firstReviewer, secondReviewer: context.actorId, ticketId },
        });
        return { status: 200, data: publishedData };
      },
    );
  }

  async delistTemplateVersion(
    context: ActorContext,
    templateIdRaw: string,
    versionRaw: number,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    requireInternalTemplateReviewer(context, "Template delisting");
    const body = plainObject(rawBody, "template delist body");
    assertAllowedKeys(body, ["ticketId", "reason"], "template delist body");
    const ticketId = requiredIdentifier(body.ticketId, "ticketId");
    const reason = requiredText(body.reason, "reason", 500);
    const templateId = requiredIdentifier(templateIdRaw, "templateId");
    const version = requiredInt(versionRaw, "version", 1, 10_000);
    const recId = templateRecordId(templateId, version);
    const sys = editorSystemActor(context.tenantId, context.requestId);

    return this.#withIdempotency(
      sys,
      context.actorId,
      `editor.template.delist:${recId}`,
      idempotencyKey,
      { templateId, version, ...body } as JsonObject,
      async () => {
        const envelope = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_TEMPLATES_COLLECTION, recId);
        if (envelope.data.status !== "published") {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Only published templates may be delisted (current status: '${String(envelope.data.status)}')`,
          );
        }
        const nowIso = this.#runtime.currentTime().toISOString();
        const delistedData: JsonObject = {
          ...envelope.data,
          status: "delisted",
          delistedAt: nowIso,
          delistedByActorId: context.actorId,
          delistTicketId: ticketId,
          delistReason: reason,
        };
        await this.#runtime.updateRecord(sys, {
          collection: EDITOR_TEMPLATES_COLLECTION,
          id: recId,
          expectedVersion: envelope.version,
          ownerActorId: envelope.ownerActorId,
          data: delistedData,
          idempotencyKey: `b08-tmpl-delist:${recId}:${idempotencyKey}`,
        });
        await this.#runtime.appendAudit(sys, {
          action: "editor.template.delisted",
          resourceType: EDITOR_TEMPLATES_COLLECTION,
          resourceId: recId,
          details: { actorId: context.actorId, ticketId, reason },
        });
        return { status: 200, data: delistedData };
      },
    );
  }

  async listTemplates(context: ActorContext, includeAllStatuses: boolean): Promise<JsonObject> {
    if (includeAllStatuses) {
      const canInspectInternal = context.roles.some((r) =>
        ["platform_admin", "moderator", "privacy_officer", "auditor"].includes(r as string),
      );
      if (!canInspectInternal) {
        throw new DomainError("AUTH_FORBIDDEN", "Listing non-published template versions requires internal admin or auditor role");
      }
    }
    const sys = editorSystemActor(context.tenantId, context.requestId);
    const rows = await this.#runtime.listRecords<JsonObject>(sys, {
      collection: EDITOR_TEMPLATES_COLLECTION,
      limit: 200,
    });
    const templates = rows
      .map((row) => row.data)
      .filter((item) => includeAllStatuses || item.status === "published");
    return {
      templates,
      count: templates.length,
      defaultMilestoneAges: [...DEFAULT_B08_MILESTONE_AGES],
    };
  }

  /**
   * Deterministic constraint #3: Pins an immutable template snapshot onto a purchased order so subsequent
   * template version publications or delistings never silently rewrite a purchased order.
   */
  async pinOrderTemplateVersion(
    context: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    const body = plainObject(rawBody, "pin order template body");
    assertAllowedKeys(body, ["orderId", "templateId", "templateVersion"], "pin order template body");
    const orderId = requiredIdentifier(body.orderId, "orderId");
    const templateId = requiredIdentifier(body.templateId, "templateId");
    const templateVersion = requiredInt(body.templateVersion, "templateVersion", 1, 10_000);
    const sys = editorSystemActor(context.tenantId, context.requestId);
    const ageSys: ActorContext = { ...sys, purpose: "age_transformation" };

    return this.#withIdempotency(
      sys,
      context.actorId,
      `editor.order.pin:${orderId}`,
      idempotencyKey,
      body as JsonObject,
      async () => {
        try {
          const existing = await this.#runtime.getRecord<JsonObject>(
            ageSys,
            EDITOR_ORDER_PINNED_TEMPLATES_COLLECTION,
            orderId,
          );
          if (
            existing.ownerActorId !== context.actorId ||
            existing.data.templateId !== templateId ||
            existing.data.templateVersion !== templateVersion
          ) {
            throw new DomainError(
              "VERSION_CONFLICT",
              "ORDER_TEMPLATE_VERSION_IMMUTABLE: purchased order template binding cannot be silently rewritten",
            );
          }
          return { status: 200, data: existing.data };
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
            throw error;
          }
        }

        const recId = templateRecordId(templateId, templateVersion);
        const templateEnvelope = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_TEMPLATES_COLLECTION, recId);
        if (templateEnvelope.data.status !== "published") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Template '${recId}' is not published and cannot be pinned to a new purchased order`,
          );
        }
        const snapshot = structuredClone(templateEnvelope.data);
        const templateSha256 = sha256(canonicalJson(snapshot));
        const pinnedData: JsonObject = {
          orderId,
          ownerActorId: context.actorId,
          templateId,
          templateVersion,
          templateSha256,
          pinnedAt: this.#runtime.currentTime().toISOString(),
          snapshot,
        };
        await this.#runtime.createRecord(ageSys, {
          collection: EDITOR_ORDER_PINNED_TEMPLATES_COLLECTION,
          id: orderId,
          processingPurpose: "age_transformation",
          ownerActorId: context.actorId,
          participantIds: [],
          data: pinnedData,
          idempotencyKey: `b08-order-pin:${orderId}:${idempotencyKey}`,
        });
        await this.#runtime.appendAudit(sys, {
          action: "editor.order.template_pinned",
          resourceType: EDITOR_ORDER_PINNED_TEMPLATES_COLLECTION,
          resourceId: orderId,
          details: { actorId: context.actorId, templateId, templateVersion, templateSha256 },
        });
        return { status: 201, data: pinnedData };
      },
    );
  }

  async #detectAnyMinorParticipant(
    sys: ActorContext,
    participantIds: readonly string[],
    currentAge: number,
  ): Promise<boolean> {
    if (currentAge < 18) return true;
    for (const participantId of participantIds) {
      const consents = await this.#runtime.listConsents(sys, participantId);
      if (consents.some((c) => c.isMinor === true)) return true;
      try {
        const record = await this.#runtime.getRecord<JsonObject>(
          sys,
          IDENTITY_PARTICIPANTS_COLLECTION,
          participantId,
        );
        if (record.data.minorStatus === "minor") return true;
      } catch (error) {
        if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
          throw error;
        }
      }
    }
    return false;
  }

  /**
   * Saves a new versioned composition draft (B08-R01..R04) enforcing B07 accepted intake,
   * live B04 consent, B17 AI labeling, minor safeguards, provider aspect ratios, and order pinning.
   */
  async saveCompositionDraft(
    context: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<{ readonly status: number; readonly data: JsonObject }> {
    const body = plainObject(rawBody, "composition draft body");
    assertAllowedKeys(
      body,
      [
        "draftId",
        "sourceAssetId",
        "kind",
        "templateId",
        "templateVersion",
        "pinnedOrderId",
        "providerId",
        "outputRatio",
        "currentAge",
        "agePreset",
        "ageNodes",
        "participantIds",
        "visualStyle",
        "relationshipScene",
        "layoutPreset",
        "content",
        "illustrativeDisclosure",
        "fictionalScenarios",
        "visibility",
        "aiLabelEnabled",
      ],
      "composition draft body",
    );

    const draftId = requiredIdentifier(body.draftId, "draftId");
    const sys = editorSystemActor(context.tenantId, context.requestId);
    const ageSys: ActorContext = { ...sys, purpose: "age_transformation" };

    return this.#withIdempotency(
      sys,
      context.actorId,
      `editor.composition.save:${draftId}`,
      idempotencyKey,
      body as JsonObject,
      async () => {
        const sourceAssetId = requiredIdentifier(body.sourceAssetId, "sourceAssetId");
        const kind = body.kind;
        if (typeof kind !== "string" || !(VALID_MODES as readonly string[]).includes(kind)) {
          throw new DomainError("VALIDATION_FAILED", "kind must be photo, video, grid, card, or family_scene");
        }
        const templateId = requiredIdentifier(body.templateId, "templateId");
        const templateVersion = requiredInt(body.templateVersion, "templateVersion", 1, 10_000);
        const outputRatio = requiredText(body.outputRatio, "outputRatio", 16);
        const participantIds = uniqueStringArray(body.participantIds, "participantIds", 12).map((id) =>
          requiredIdentifier(id, "participantId"),
        );
        const visualStyle = requiredText(body.visualStyle, "visualStyle", 120);
        const relationshipScene = requiredText(body.relationshipScene, "relationshipScene", 120);
        const layoutPreset = requiredText(body.layoutPreset, "layoutPreset", 120);
        const content = requiredText(body.content, "content", 2000);

        if (body.aiLabelEnabled === false) {
          throw new DomainError("PROCESSING_RESTRICTED", "Composition cannot disable mandatory B17 AI labeling");
        }

        // 1. Verify B07 media.intake-results prerequisite & exact participant binding
        let intakeEnvelope;
        try {
          intakeEnvelope = await this.#runtime.getRecord<JsonObject>(
            ageSys,
            MEDIA_INTAKE_RESULTS_COLLECTION,
            sourceAssetId,
          );
        } catch (error) {
          if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") {
            throw new DomainError(
              "VALIDATION_FAILED",
              `SOURCE_MEDIA_NOT_ACCEPTED: sourceAssetId '${sourceAssetId}' has not passed B07 photo intake`,
            );
          }
          throw error;
        }
        const intakeParticipants = Array.isArray(intakeEnvelope.data.participantIds)
          ? (intakeEnvelope.data.participantIds as string[])
          : [];
        if (
          intakeEnvelope.data.malwareState !== "clean" ||
          intakeEnvelope.data.magicVerified !== true ||
          intakeParticipants.length !== participantIds.length ||
          participantIds.some((pid) => !intakeParticipants.includes(pid))
        ) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            "Composition participantIds must exactly match the accepted B07 photo intake participants",
          );
        }

        // 2. Verify live B04 age_transformation consent (Deterministic constraint #1: template cannot bypass B04 consent)
        await this.#runtime.assertConsent(context, {
          participantIds,
          purpose: "age_transformation",
          scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
        });
        const verifiedConsents = await this.#runtime.requireConsent(
          { ...sys, purpose: "age_transformation" },
          {
            participantIds,
            purpose: "age_transformation",
            scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
          },
        );
        const verifiedConsentIds = verifiedConsents.map((c) => c.id);

        // 3. Resolve template version (either from pinned purchased order snapshot or live catalog)
        let templateSnapshot: JsonObject;
        let pinnedOrderId: string | undefined;
        if (body.pinnedOrderId !== undefined) {
          pinnedOrderId = requiredIdentifier(body.pinnedOrderId, "pinnedOrderId");
          const pinnedEnvelope = await this.#runtime.getRecord<JsonObject>(
            ageSys,
            EDITOR_ORDER_PINNED_TEMPLATES_COLLECTION,
            pinnedOrderId,
          );
          if (pinnedEnvelope.ownerActorId !== context.actorId) {
            throw new DomainError("AUTH_FORBIDDEN", "Pinned order belongs to another account");
          }
          if (
            pinnedEnvelope.data.templateId !== templateId ||
            pinnedEnvelope.data.templateVersion !== templateVersion
          ) {
            throw new DomainError(
              "VERSION_CONFLICT",
              "ORDER_TEMPLATE_VERSION_IMMUTABLE: purchased order is locked to its pinned template version",
            );
          }
          templateSnapshot = pinnedEnvelope.data.snapshot as JsonObject;
        } else {
          const recId = templateRecordId(templateId, templateVersion);
          const tmplEnvelope = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_TEMPLATES_COLLECTION, recId);
          if (tmplEnvelope.data.status !== "published") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `TEMPLATE_DELISTED: template '${recId}' is '${String(tmplEnvelope.data.status)}' and cannot be referenced by unpurchased drafts`,
            );
          }
          templateSnapshot = tmplEnvelope.data;
        }

        // 4. Validate participantRange, supportedModes, provider capabilities & outputRatio
        const range = templateSnapshot.participantRange as [number, number];
        if (participantIds.length < range[0] || participantIds.length > range[1]) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `PARTICIPANT_COUNT_EXCEEDED: participant count ${participantIds.length} is outside template participantRange [${range[0]}, ${range[1]}]`,
          );
        }
        const supportedModes = templateSnapshot.supportedModes as string[];
        if (!supportedModes.includes(kind)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Template '${templateId}@v${templateVersion}' does not support mode '${kind}'`,
          );
        }

        const providerId =
          body.providerId !== undefined
            ? requiredIdentifier(body.providerId, "providerId")
            : String(templateSnapshot.providerId);
        const providerSpec = EDITOR_PROVIDER_CAPABILITY_MATRIX[providerId];
        if (providerSpec === undefined) {
          throw new DomainError("VALIDATION_FAILED", `Unknown providerId '${providerId}'`);
        }
        if (!providerSpec.supportedRatios.includes(outputRatio)) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `UNSUPPORTED_PROVIDER_ASPECT_RATIO: provider '${providerId}' does not support outputRatio '${outputRatio}'`,
          );
        }
        const templateRatios = templateSnapshot.outputRatios as string[];
        if (!templateRatios.includes(outputRatio)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Template '${templateId}@v${templateVersion}' does not declare outputRatio '${outputRatio}'`,
          );
        }
        if (!(providerSpec.supportedModes as readonly string[]).includes(kind)) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Provider '${providerId}' does not support composition mode '${kind}'`,
          );
        }

        // 5. Validate age milestones & currentAge continuity anchor (B08-R01)
        const ageScheme = resolveAnchoredAgeScheme({
          currentAge: requiredInt(body.currentAge, "currentAge", 0, 120),
          ...(typeof body.agePreset === "string" ? { preset: body.agePreset } : {}),
          ...(body.ageNodes !== undefined ? { customAges: body.ageNodes } : {}),
        });
        const ageRange = templateSnapshot.ageRange as [number, number];
        if (ageScheme.ageNodes.some((age) => age < ageRange[0] || age > ageRange[1])) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `ageNodes must fall within template ageRange [${ageRange[0]}, ${ageRange[1]}]`,
          );
        }

        // 6. Enforce minor safeguards (Deterministic constraint #2) BEFORE generic content checks
        const containsMinor = await this.#detectAnyMinorParticipant(sys, participantIds, ageScheme.currentAge);
        const visibilityRaw = body.visibility ?? "private";
        if (visibilityRaw !== "private" && visibilityRaw !== "link" && visibilityRaw !== "public") {
          throw new DomainError("VALIDATION_FAILED", "visibility must be private, link, or public");
        }
        const scenariosRaw = body.fictionalScenarios === undefined ? [] : body.fictionalScenarios;
        if (!Array.isArray(scenariosRaw) || scenariosRaw.length > 10) {
          throw new DomainError("VALIDATION_FAILED", "fictionalScenarios must be an array (max 10)");
        }
        const parsedScenarios: JsonObject[] = scenariosRaw.map((item, idx) => {
          const obj = plainObject(item, `fictionalScenarios[${idx}]`);
          assertAllowedKeys(obj, ["category", "summary", "fictionalDisclosure", "isFictionalScenario"], "fictionalScenario");
          if (!["health", "wealth", "lifespan", "career"].includes(String(obj.category))) {
            throw new DomainError("VALIDATION_FAILED", "fictionalScenario.category must be health, wealth, lifespan, or career");
          }
          const summary = requiredText(obj.summary, "fictionalScenario.summary", 400);
          const fictionalDisclosure = requiredText(obj.fictionalDisclosure, "fictionalScenario.fictionalDisclosure", 400);
          if (obj.isFictionalScenario !== true || !/(?:虚构情景|虚构设定|fictional\s+scenario)/iu.test(fictionalDisclosure)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "Health, wealth, lifespan, and career scenarios must carry explicit fictional scenario labels (虚构情景)",
            );
          }
          if (hasProhibitedFactualOutcomeClaim(summary)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "Fictional scenario summary cannot make predictive or guaranteed claims",
            );
          }
          return {
            category: String(obj.category),
            summary,
            fictionalDisclosure,
            isFictionalScenario: true,
          };
        });

        if (containsMinor) {
          if (templateSnapshot.minorSafe !== true) {
            throw new DomainError("PROCESSING_RESTRICTED", "Template is not approved for minor participants");
          }
          if (visibilityRaw !== "private") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "MINOR_PRIVATE_ONLY: minor compositions default to private and cannot use link or public visibility",
            );
          }
          const combinedMinorText = `${visualStyle} ${relationshipScene} ${layoutPreset} ${content} ${parsedScenarios.map((s) => String(s.summary)).join(" ")}`;
          if (MINOR_UNSAFE_CONTENT_RE.test(combinedMinorText)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "MINOR_SAFETY_BLOCKED: minor compositions prohibit adultification, sexualization, and inappropriate occupation scenarios",
            );
          }
        }

        // 7. Enforce B08-R04 illustrative wording & fictional scenario labels
        const illustrativeDisclosure =
          body.illustrativeDisclosure !== undefined
            ? requiredText(body.illustrativeDisclosure, "illustrativeDisclosure", 600)
            : "示意性年龄变换（Illustrative AI Age Transformation）：所有输出仅为艺术化虚构情景呈现，不代表真实外貌、健康、财富、寿命或职业预测。";
        assertIllustrativeCopy(illustrativeDisclosure, "illustrativeDisclosure");
        if (hasProhibitedFactualOutcomeClaim(content)) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "Composition content cannot present health, wealth, lifespan, or career outcomes as predictions or facts",
          );
        }
        if (SENSITIVE_OUTCOME_TOPIC_RE.test(content) && parsedScenarios.length === 0) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "Content referencing health, wealth, lifespan, or career requires explicit fictionalScenarios annotations",
          );
        }

        // 8. Persist versioned composition draft in PG17 FORCE RLS
        const nowIso = this.#runtime.currentTime().toISOString();
        let existingDraftEnvelope: { version: number; ownerActorId: string | null; data: JsonObject } | undefined;
        try {
          const found = await this.#runtime.getRecord<JsonObject>(
            ageSys,
            EDITOR_COMPOSITION_DRAFTS_COLLECTION,
            draftId,
          );
          if (found.ownerActorId !== context.actorId) {
            throw new DomainError("AUTH_FORBIDDEN", "Composition draft belongs to another account");
          }
          existingDraftEnvelope = found;
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
            throw error;
          }
        }

        const priorVersions = Array.isArray(existingDraftEnvelope?.data.versions)
          ? (existingDraftEnvelope.data.versions as JsonObject[])
          : [];
        const draftVersion = priorVersions.length + 1;
        const versionSnapshot: JsonObject = {
          draftId,
          version: draftVersion,
          ownerActorId: context.actorId,
          sourceAssetId,
          kind,
          templateId,
          templateVersion,
          ...(pinnedOrderId !== undefined ? { pinnedOrderId } : {}),
          providerId,
          outputRatio,
          currentAge: ageScheme.currentAge,
          agePreset: ageScheme.preset,
          ageNodes: [...ageScheme.ageNodes],
          participantIds: [...participantIds],
          consentIds: verifiedConsentIds,
          containsMinor: containsMinor || verifiedConsents.some((c) => c.isMinor === true),
          visibility: visibilityRaw,
          visualStyle,
          relationshipScene,
          layoutPreset,
          content,
          illustrativeDisclosure,
          fictionalScenarios: parsedScenarios,
          aiLabelEnabled: true,
          aiLabelText: "AI 示意性年龄变换 · 虚构情景模拟",
          savedAt: nowIso,
        };

        const containerData: JsonObject = {
          draftId,
          ownerActorId: context.actorId,
          latestVersion: draftVersion,
          latest: versionSnapshot,
          versions: [...priorVersions, versionSnapshot],
          updatedAt: nowIso,
        };

        if (existingDraftEnvelope === undefined) {
          await this.#runtime.createRecord(ageSys, {
            collection: EDITOR_COMPOSITION_DRAFTS_COLLECTION,
            id: draftId,
            processingPurpose: "age_transformation",
            ownerActorId: context.actorId,
            participantIds: [],
            data: containerData,
            idempotencyKey: `b08-draft-create:${draftId}:${idempotencyKey}`,
          });
          // Sync initial draft with canonical B08 capability collection when targetAges in 0..100
          const boundedAges = ageScheme.ageNodes.filter((a) => a >= 0 && a <= 100);
          if (boundedAges.length > 0) {
            try {
              await this.#capabilityRegistry.execute(this.#runtime, "B08", {
                actor: {
                  ...context,
                  purpose: "age_transformation",
                  operationId: `B08:${draftId}:${idempotencyKey}`,
                },
                idempotencyKey: `b08-cap-sync:${draftId}:${idempotencyKey}`,
                input: {
                  draftId,
                  sourceAssetId,
                  templateId: `${templateId}:v${templateVersion}`,
                  participantIds: [...participantIds],
                  targetAges: boundedAges,
                  composition: {
                    kind,
                    outputRatio,
                    providerId,
                    visualStyle,
                    relationshipScene,
                    layoutPreset,
                    visibility: visibilityRaw,
                  },
                  illustrativeLabel: true,
                },
              });
            } catch (error) {
              if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) {
                throw error;
              }
            }
          }
        } else {
          await this.#runtime.updateRecord(ageSys, {
            collection: EDITOR_COMPOSITION_DRAFTS_COLLECTION,
            id: draftId,
            expectedVersion: existingDraftEnvelope.version,
            ownerActorId: context.actorId,
            data: containerData,
            idempotencyKey: `b08-draft-upd:${draftId}:v${draftVersion}:${idempotencyKey}`,
          });
        }

        await this.#runtime.appendAudit(sys, {
          action: "editor.composition.saved",
          resourceType: EDITOR_COMPOSITION_DRAFTS_COLLECTION,
          resourceId: draftId,
          details: {
            actorId: context.actorId,
            version: draftVersion,
            kind,
            templateId,
            templateVersion,
            outputRatio,
            containsMinor,
          },
        });

        return {
          status: draftVersion === 1 ? 201 : 200,
          data: versionSnapshot,
        };
      },
    );
  }

  async resumeCompositionDraft(
    context: ActorContext,
    draftIdRaw: string,
    versionQuery?: number,
  ): Promise<JsonObject> {
    const draftId = requiredIdentifier(draftIdRaw, "draftId");
    const sys: ActorContext = { ...editorSystemActor(context.tenantId, context.requestId), purpose: "age_transformation" };
    const envelope = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_COMPOSITION_DRAFTS_COLLECTION, draftId);
    const isAdminOrAuditor = context.roles.some((r) => ["platform_admin", "auditor"].includes(r as string));
    if (envelope.ownerActorId !== context.actorId && !isAdminOrAuditor) {
      throw new DomainError("AUTH_FORBIDDEN", "Composition draft belongs to another account");
    }
    const versions = Array.isArray(envelope.data.versions) ? (envelope.data.versions as JsonObject[]) : [];
    const target =
      versionQuery === undefined
        ? (envelope.data.latest as JsonObject)
        : versions.find((v) => v.version === versionQuery);
    if (target === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Composition draft '${draftId}' version '${String(versionQuery)}' not found`);
    }
    return target;
  }

  async listCompositionDraftVersions(context: ActorContext, draftIdRaw: string): Promise<JsonObject> {
    const draftId = requiredIdentifier(draftIdRaw, "draftId");
    const sys: ActorContext = { ...editorSystemActor(context.tenantId, context.requestId), purpose: "age_transformation" };
    const envelope = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_COMPOSITION_DRAFTS_COLLECTION, draftId);
    const isAdminOrAuditor = context.roles.some((r) => ["platform_admin", "auditor"].includes(r as string));
    if (envelope.ownerActorId !== context.actorId && !isAdminOrAuditor) {
      throw new DomainError("AUTH_FORBIDDEN", "Composition draft belongs to another account");
    }
    const versions = Array.isArray(envelope.data.versions) ? (envelope.data.versions as JsonObject[]) : [];
    return {
      draftId,
      latestVersion: envelope.data.latestVersion ?? versions.length,
      versions,
    };
  }

  async buildPreviewManifest(context: ActorContext, draftIdRaw: string): Promise<JsonObject> {
    const latest = await this.resumeCompositionDraft(context, draftIdRaw);
    const sys = editorSystemActor(context.tenantId, context.requestId);
    const participantIds = latest.participantIds as string[];
    const sourceAssetId = String(latest.sourceAssetId);

    // Re-verify live B04 consent at preview/handoff time (revoked consent blocks preview!)
    await this.#runtime.assertConsent(context, {
      participantIds,
      purpose: "age_transformation",
      scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
    });

    // Unpurchased drafts fail closed if the referenced template version was delisted after draft creation
    if (latest.pinnedOrderId === undefined) {
      const recId = templateRecordId(String(latest.templateId), Number(latest.templateVersion));
      const tmpl = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_TEMPLATES_COLLECTION, recId);
      if (tmpl.data.status !== "published") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `TEMPLATE_DELISTED: referenced template '${recId}' has been delisted; select an active template before preview`,
        );
      }
    }

    const scenarios = Array.isArray(latest.fictionalScenarios) ? (latest.fictionalScenarios as JsonObject[]) : [];
    const baseManifest: JsonObject = {
      draftId: latest.draftId ?? String(draftIdRaw),
      draftVersion: latest.version ?? 1,
      ownerActorId: latest.ownerActorId ?? context.actorId,
      sourceAssetId: latest.sourceAssetId ?? sourceAssetId,
      kind: latest.kind ?? "photo",
      templateId: latest.templateId ?? "",
      templateVersion: latest.templateVersion ?? 1,
      ...(latest.pinnedOrderId !== undefined ? { pinnedOrderId: latest.pinnedOrderId } : {}),
      providerId: latest.providerId ?? "",
      outputRatio: latest.outputRatio ?? "1:1",
      currentAge: latest.currentAge ?? 0,
      ageNodes: latest.ageNodes ?? [],
      participantIds: latest.participantIds ?? [],
      consentIds: latest.consentIds ?? [],
      visibility: latest.visibility ?? "private",
      aiLabelText: latest.aiLabelText ?? "AI 示意性年龄变换 · 虚构情景模拟",
      illustrativeDisclosure: latest.illustrativeDisclosure ?? "",
      fictionalScenarioBadges: scenarios.map(
        (s) => `${String(s.category)}:虚构情景:${String(s.fictionalDisclosure)}`,
      ),
      generatedAt: this.#runtime.currentTime().toISOString(),
    };
    return {
      ...baseManifest,
      manifestSha256: sha256(canonicalJson(baseManifest)),
    };
  }

  /**
   * Hardens legacy POST /v1/capabilities/B08 against delisted catalog templates, minor safety violations,
   * predictive outcome claims, and unsupported provider aspect ratios while preserving classic-timeline compatibility.
   */
  async enforceLegacyCapabilityB08(context: ActorContext, rawInput: unknown): Promise<void> {
    const input = plainObject(rawInput, "B08 capability input");
    const participantIds = Array.isArray(input.participantIds)
      ? input.participantIds.filter((v): v is string => typeof v === "string")
      : [];
    const composition =
      input.composition !== null && typeof input.composition === "object" && !Array.isArray(input.composition)
        ? (input.composition as Record<string, unknown>)
        : {};
    const sys = editorSystemActor(context.tenantId, context.requestId);

    const serializedComposition = JSON.stringify(composition);
    if (hasProhibitedFactualOutcomeClaim(serializedComposition)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B08 composition cannot present health, wealth, lifespan, or career outcomes as predictions or facts",
      );
    }

    const containsMinor = await this.#detectAnyMinorParticipant(sys, participantIds, 18);
    if (containsMinor) {
      if (composition.visibility !== undefined && composition.visibility !== "private") {
        throw new DomainError("PROCESSING_RESTRICTED", "Minor B08 compositions must remain private");
      }
      if (MINOR_UNSAFE_CONTENT_RE.test(serializedComposition)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          "Minor B08 compositions prohibit adultification, sexualization, and inappropriate occupation scenarios",
        );
      }
    }

    if (typeof composition.providerId === "string" && typeof composition.outputRatio === "string") {
      const provider = EDITOR_PROVIDER_CAPABILITY_MATRIX[composition.providerId];
      if (provider === undefined || !provider.supportedRatios.includes(composition.outputRatio)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Provider '${composition.providerId}' does not support outputRatio '${composition.outputRatio}'`,
        );
      }
    }

    if (typeof input.templateId === "string") {
      const match = /^([A-Za-z0-9._-]+)[@:]v?(\d+)$/.exec(input.templateId);
      if (match?.[1] !== undefined && match[2] !== undefined) {
        const recId = templateRecordId(match[1], Number(match[2]));
        try {
          const tmpl = await this.#runtime.getRecord<JsonObject>(sys, EDITOR_TEMPLATES_COLLECTION, recId);
          if (tmpl.data.status !== "published") {
            throw new DomainError("PROCESSING_RESTRICTED", `Template '${recId}' is not published`);
          }
          const range = tmpl.data.participantRange as [number, number];
          if (participantIds.length < range[0] || participantIds.length > range[1]) {
            throw new DomainError("VALIDATION_FAILED", "Participant count exceeds template participantRange");
          }
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
            throw error;
          }
        }
      }
    }
  }
}
