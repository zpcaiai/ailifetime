import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import {
  DomainError,
  IdentitySessionAuthority,
  type ActorContext,
  type IssuedInteractiveSession,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";

export type AcquisitionExperienceKind =
  | "future_at_80"
  | "family_ages_together"
  | "letter_to_future_self";

export type AcquisitionAccessibilityMode =
  | "standard"
  | "large_text"
  | "screen_reader"
  | "reduced_motion"
  | "low_bandwidth";

export type ProtectedConsumerAction =
  | "cross_device_save"
  | "payment"
  | "family_collaboration";

export interface CampaignAttribution {
  readonly source: string;
  readonly creative: string;
  readonly experiment: string;
  readonly partner?: string;
  readonly referralCode?: string;
}

export interface PreUploadDisclosures {
  readonly illustrativeAging: true;
  readonly aiGeneratedLabel: true;
  readonly participantAuthorization: true;
  readonly retentionDays: number;
  readonly pricingTerms: true;
  readonly refundBoundary: true;
  readonly acceptedAt: string;
}

export interface GuestAcquisitionJourneyRecord {
  readonly sessionId: string;
  readonly guestActorId: string;
  readonly tenantId: string;
  readonly experience: AcquisitionExperienceKind;
  readonly accessibilityMode: AcquisitionAccessibilityMode;
  readonly attribution: CampaignAttribution;
  readonly retentionHours: number;
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly disclosures?: PreUploadDisclosures;
  readonly serverMilestones: readonly string[];
  readonly lastCheckpoint?: {
    readonly step: "landing" | "disclosure" | "upload_preflight" | "preview_ready" | "upgrade_prompt";
    readonly draftId?: string;
    readonly networkProfile: "standard" | "low_bandwidth" | "mobile_cellular";
    readonly adBlockerDetected: boolean;
    readonly updatedAt: string;
  };
  readonly upgradedAccountId?: string;
  readonly upgradedAt?: string;
}

const JOURNEY_COLLECTION = "consumer.acquisition-journeys";
const FUNNEL_EVENTS_COLLECTION = "consumer.acquisition-funnel-events";
const EMAIL_INDEX_COLLECTION = "identity.consumer-email-index";

const EXPERIENCES: Readonly<
  Record<
    AcquisitionExperienceKind,
    {
      readonly titleZh: string;
      readonly subtitleZh: string;
      readonly ctaTextZh: string;
      readonly illustrativeDisclosure: string;
    }
  >
> = Object.freeze({
  future_at_80: {
    titleZh: "看见 80 岁的自己",
    subtitleZh: "与岁月温柔相遇的 AI 艺术时光示意体验",
    ctaTextZh: "阅读授权告知并开始体验",
    illustrativeDisclosure:
      "AI 生成艺术示意变换（Illustrative AI transformation）：仅作创意视觉表达，绝不预测真实未来容貌、寿命或健康状况。",
  },
  family_ages_together: {
    titleZh: "一家人一起变老",
    subtitleZh: "每位入镜家人都需独立可撤回授权的家庭时光合影示意",
    ctaTextZh: "确认家庭成员授权并体验",
    illustrativeDisclosure:
      "AI 生成艺术示意变换（Illustrative AI transformation）：每位可识别人物均须单独授权，绝不代表真实未来相貌或寿命预测。",
  },
  letter_to_future_self: {
    titleZh: "给未来自己的信",
    subtitleZh: "封存此刻心愿与示意性岁月影像的时间胶囊",
    ctaTextZh: "阅读隐私与删除期限说明后开启",
    illustrativeDisclosure:
      "AI 生成艺术示意变换（Illustrative AI transformation）：所有生成结果带显式 AI 标识并按保留期可验证删除，非科学寿命或健康预测。",
  },
});

const PROHIBITED_PREDICTIVE_COPY_REGEX =
  /(?:scientifically\s+predict|guaranteed?\s+future\s+face|predicts?\s+(?:lifespan|longevity|health|disease|wealth)|科学预测(?:寿命|健康|真实容貌)|预测真实寿命|测算寿命|保证真实未来容貌)/iu;

const PROHIBITED_SENSITIVE_KEY_REGEX =
  /(?:photo|rawmedia|imagebytes|jpeg|base64|face|biometric|embedding|birthday|dob|health|medical|income|wealth|longevity|creditscore|ssn|idcard)/iu;

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function canonicalize(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
}

function systemActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "system-b06-acquisition-authority",
    tenantId,
    roles: ["platform_admin"],
    permissions: ["record:create", "record:read", "record:update", "record:list"],
    purpose: "product_operation",
    requestId,
    stepUp: true,
  };
}

function requireIdentifier(value: unknown, label: string, maxLength = 128): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/u.test(value) || value.length > maxLength) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

function normalizeEmail(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", "email is required");
  }
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length < 5 || trimmed.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", "email must be a valid address");
  }
  return trimmed;
}

function assertExperience(raw: unknown): AcquisitionExperienceKind {
  if (raw === "future_at_80" || raw === "family_ages_together" || raw === "letter_to_future_self") {
    return raw;
  }
  throw new DomainError(
    "VALIDATION_FAILED",
    "experience must be future_at_80, family_ages_together, or letter_to_future_self",
  );
}

function assertAccessibilityMode(raw: unknown): AcquisitionAccessibilityMode {
  if (
    raw === "standard" ||
    raw === "large_text" ||
    raw === "screen_reader" ||
    raw === "reduced_motion" ||
    raw === "low_bandwidth"
  ) {
    return raw;
  }
  throw new DomainError(
    "VALIDATION_FAILED",
    "accessibilityMode must be standard, large_text, screen_reader, reduced_motion, or low_bandwidth",
  );
}

function assertNoSensitiveOrRawPhotoFields(payload: Record<string, unknown>, contextLabel: string): void {
  for (const [key, val] of Object.entries(payload)) {
    if (PROHIBITED_SENSITIVE_KEY_REGEX.test(key)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `${contextLabel} must not include raw media or pre-consent sensitive profile field '${key}'`,
      );
    }
    if (typeof val === "string") {
      if (/^data:image\//iu.test(val.trim()) || val.length > 2_048) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `${contextLabel} field '${key}' must not contain raw image data URIs or oversized payloads`,
        );
      }
    } else if (val !== null && typeof val === "object") {
      throw new DomainError("VALIDATION_FAILED", `${contextLabel} field '${key}' must be a flat primitive`);
    }
  }
}

export function issueSignedAcquisitionShareToken(input: {
  readonly secret: string;
  readonly tenantId: string;
  readonly experience: AcquisitionExperienceKind;
  readonly source: string;
  readonly creative: string;
  readonly experiment: string;
  readonly partner?: string;
  readonly referralCode?: string;
  readonly expiresAt: string;
}): string {
  if (input.secret.length < 24) {
    throw new DomainError("CONFIGURATION_INVALID", "share link signing secret must be at least 24 characters");
  }
  const claims = {
    v: "ltm.b06.share.v1",
    tenantId: requireIdentifier(input.tenantId, "tenantId"),
    experience: assertExperience(input.experience),
    source: requireIdentifier(input.source, "source"),
    creative: requireIdentifier(input.creative, "creative"),
    experiment: requireIdentifier(input.experiment, "experiment"),
    ...(input.partner === undefined ? {} : { partner: requireIdentifier(input.partner, "partner") }),
    ...(input.referralCode === undefined ? {} : { referralCode: requireIdentifier(input.referralCode, "referralCode") }),
    expiresAt: new Date(Date.parse(input.expiresAt)).toISOString(),
  };
  const encoded = Buffer.from(canonicalize(claims), "utf8").toString("base64url");
  const mac = createHmac("sha256", input.secret).update(encoded, "ascii").digest("base64url");
  return `${encoded}.${mac}`;
}

export function verifySignedAcquisitionShareToken(input: {
  readonly token: string;
  readonly secret: string;
  readonly expectedTenantId: string;
  readonly now: Date;
}): {
  readonly experience: AcquisitionExperienceKind;
  readonly attribution: CampaignAttribution;
  readonly expiresAt: string;
} {
  const parts = input.token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1] || input.secret.length < 24) {
    throw new DomainError("AUTH_FORBIDDEN", "SHARE_LINK_INVALID: malformed share link token");
  }
  const expectedMac = createHmac("sha256", input.secret).update(parts[0], "ascii").digest();
  const actualMac = Buffer.from(parts[1], "base64url");
  if (expectedMac.byteLength !== actualMac.byteLength || !timingSafeEqual(expectedMac, actualMac)) {
    throw new DomainError("AUTH_FORBIDDEN", "SHARE_LINK_INVALID: share link signature verification failed");
  }
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    throw new DomainError("AUTH_FORBIDDEN", "SHARE_LINK_INVALID: share link payload is unreadable");
  }
  if (parsed.v !== "ltm.b06.share.v1" || parsed.tenantId !== input.expectedTenantId) {
    throw new DomainError("AUTH_FORBIDDEN", "SHARE_LINK_INVALID: share link tenant binding mismatch");
  }
  const expiresAt = typeof parsed.expiresAt === "string" ? parsed.expiresAt : "";
  const expiresMs = Date.parse(expiresAt);
  if (!Number.isFinite(expiresMs) || expiresMs <= input.now.getTime()) {
    throw new DomainError("AUTH_FORBIDDEN", "SHARE_LINK_EXPIRED: share or deep link has expired");
  }
  return {
    experience: assertExperience(parsed.experience),
    attribution: {
      source: requireIdentifier(parsed.source, "source"),
      creative: requireIdentifier(parsed.creative, "creative"),
      experiment: requireIdentifier(parsed.experiment, "experiment"),
      ...(parsed.partner === undefined ? {} : { partner: requireIdentifier(parsed.partner, "partner") }),
      ...(parsed.referralCode === undefined ? {} : { referralCode: requireIdentifier(parsed.referralCode, "referralCode") }),
    },
    expiresAt,
  };
}

export class ConsumerGuestAcquisitionService {
  readonly #runtime: LifeTimeMachineRuntimePort;
  readonly #shareLinkSecret: string;

  constructor(options: {
    readonly runtime: LifeTimeMachineRuntimePort;
    readonly shareLinkSecret: string;
  }) {
    if (typeof options.shareLinkSecret !== "string" || options.shareLinkSecret.length < 24) {
      throw new DomainError(
        "CONFIGURATION_INVALID",
        "ConsumerGuestAcquisitionService requires an explicit shareLinkSecret of at least 24 characters",
      );
    }
    this.#runtime = options.runtime;
    this.#shareLinkSecret = options.shareLinkSecret;
  }

  resolveLandingPage(input: {
    readonly tenantId: string;
    readonly experience: unknown;
    readonly accessibilityMode?: unknown;
    readonly experiment?: unknown;
    readonly customHeadline?: unknown;
    readonly weakenPrivacyDisclosure?: unknown;
    readonly shareToken?: unknown;
  }) {
    const now = this.#runtime.currentTime();
    let resolvedShare: ReturnType<typeof verifySignedAcquisitionShareToken> | undefined;
    if (input.shareToken !== undefined && input.shareToken !== null && input.shareToken !== "") {
      if (typeof input.shareToken !== "string") {
        throw new DomainError("VALIDATION_FAILED", "shareToken must be a string");
      }
      resolvedShare = verifySignedAcquisitionShareToken({
        token: input.shareToken,
        secret: this.#shareLinkSecret,
        expectedTenantId: input.tenantId,
        now,
      });
    }
    if (input.weakenPrivacyDisclosure === true) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "experiments cannot alter or weaken mandatory privacy disclosures or safety gates",
      );
    }
    const experience = resolvedShare?.experience ?? assertExperience(input.experience);
    const accessibilityMode =
      input.accessibilityMode === undefined ? "standard" : assertAccessibilityMode(input.accessibilityMode);
    const experiment =
      input.experiment === undefined
        ? resolvedShare?.attribution.experiment ?? "control"
        : requireIdentifier(input.experiment, "experiment");

    const base = EXPERIENCES[experience];
    let headline = base.titleZh;
    if (input.customHeadline !== undefined) {
      if (typeof input.customHeadline !== "string" || input.customHeadline.trim().length === 0 || input.customHeadline.length > 160) {
        throw new DomainError("VALIDATION_FAILED", "customHeadline must be 1..160 characters");
      }
      if (PROHIBITED_PREDICTIVE_COPY_REGEX.test(input.customHeadline)) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "landing page must never claim scientific prediction of lifespan, health, or real future appearance",
        );
      }
      headline = input.customHeadline.trim();
    }

    const lowBandwidth = accessibilityMode === "low_bandwidth";
    const reducedMotion = accessibilityMode === "reduced_motion" || lowBandwidth;
    const screenReader = accessibilityMode === "screen_reader";

    return Object.freeze({
      experience,
      experiment,
      accessibilityMode,
      headline,
      subtitle: base.subtitleZh,
      ctaText: base.ctaTextZh,
      mandatoryDisclosures: Object.freeze({
        illustrativeAiNotice: base.illustrativeDisclosure,
        aiGeneratedBadgeRequired: true,
        participantConsentRequired: true,
        guestRetentionMaxHours: 24,
        rawMediaRetentionPolicyDisclosed: true,
        pricingAndRefundBoundaryDisclosed: true,
      }),
      deliveryProfile: Object.freeze({
        animationsEnabled: !reducedMotion,
        preloadHeavyMedia: !lowBandwidth,
        ariaLandmarksEnhanced: screenReader || accessibilityMode === "large_text",
        fontScale: accessibilityMode === "large_text" ? 1.25 : 1.0,
        maxInitialPayloadKb: lowBandwidth ? 48 : 256,
      }),
      ...(resolvedShare === undefined ? {} : { verifiedShareAttribution: resolvedShare.attribution }),
    });
  }

  async startJourney(
    context: ActorContext,
    input: {
      readonly experience: unknown;
      readonly accessibilityMode?: unknown;
      readonly attribution?: unknown;
      readonly shareToken?: unknown;
      readonly retentionHours?: unknown;
      readonly idempotencyKey: string;
    },
  ): Promise<GuestAcquisitionJourneyRecord> {
    if (context.identityKind !== "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Guest acquisition journey requires a session-scoped anonymous_guest token");
    }
    const now = this.#runtime.currentTime();
    let shareAttribution: CampaignAttribution | undefined;
    let shareExperience: AcquisitionExperienceKind | undefined;
    if (input.shareToken !== undefined) {
      if (typeof input.shareToken !== "string") {
        throw new DomainError("VALIDATION_FAILED", "shareToken must be a string");
      }
      const verified = verifySignedAcquisitionShareToken({
        token: input.shareToken,
        secret: this.#shareLinkSecret,
        expectedTenantId: context.tenantId,
        now,
      });
      shareAttribution = verified.attribution;
      shareExperience = verified.experience;
    }

    const experience = input.experience === undefined && shareExperience !== undefined
      ? shareExperience
      : assertExperience(input.experience);
    const accessibilityMode =
      input.accessibilityMode === undefined ? "standard" : assertAccessibilityMode(input.accessibilityMode);
    const retentionHours = input.retentionHours === undefined ? 24 : Number(input.retentionHours);
    if (!Number.isSafeInteger(retentionHours) || retentionHours < 1 || retentionHours > 24) {
      throw new DomainError("VALIDATION_FAILED", "guest session retentionHours must be an integer between 1 and 24");
    }

    let attribution: CampaignAttribution;
    if (input.attribution !== undefined) {
      if (input.attribution === null || typeof input.attribution !== "object" || Array.isArray(input.attribution)) {
        throw new DomainError("VALIDATION_FAILED", "attribution must be an object");
      }
      const rawAttr = input.attribution as Record<string, unknown>;
      assertNoSensitiveOrRawPhotoFields(rawAttr, "pre-consent attribution");
      const allowedKeys = new Set(["source", "creative", "experiment", "partner", "referralCode"]);
      for (const key of Object.keys(rawAttr)) {
        if (!allowedKeys.has(key)) {
          throw new DomainError("VALIDATION_FAILED", `unsupported pre-consent attribution field '${key}'`);
        }
      }
      attribution = {
        source: requireIdentifier(rawAttr.source, "attribution.source"),
        creative: requireIdentifier(rawAttr.creative, "attribution.creative"),
        experiment: requireIdentifier(rawAttr.experiment, "attribution.experiment"),
        ...(rawAttr.partner === undefined ? {} : { partner: requireIdentifier(rawAttr.partner, "attribution.partner") }),
        ...(rawAttr.referralCode === undefined
          ? {}
          : { referralCode: requireIdentifier(rawAttr.referralCode, "attribution.referralCode") }),
      };
    } else if (shareAttribution !== undefined) {
      attribution = shareAttribution;
    } else {
      throw new DomainError("VALIDATION_FAILED", "attribution or shareToken is required");
    }

    const record: GuestAcquisitionJourneyRecord = {
      sessionId: context.sessionId ?? context.actorId,
      guestActorId: context.actorId,
      tenantId: context.tenantId,
      experience,
      accessibilityMode,
      attribution,
      retentionHours,
      createdAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + retentionHours * 3_600_000).toISOString(),
      serverMilestones: ["journey_started"],
    };

    const sys = systemActor(context.tenantId, context.requestId);
    const created = await this.#runtime.createRecord<JsonObject>(sys, {
      collection: JOURNEY_COLLECTION,
      id: context.actorId,
      processingPurpose: "product_operation",
      ownerActorId: context.actorId,
      data: record as unknown as JsonObject,
      idempotencyKey: `b06-journey-start:${context.actorId}:${input.idempotencyKey}`,
    });
    return created.value.data as unknown as GuestAcquisitionJourneyRecord;
  }

  async getOwnJourney(context: ActorContext): Promise<GuestAcquisitionJourneyRecord> {
    const sys = systemActor(context.tenantId, context.requestId);
    const envelope = await this.#runtime.getRecord<JsonObject>(sys, JOURNEY_COLLECTION, context.actorId);
    if (envelope.ownerActorId !== context.actorId || envelope.tenantId !== context.tenantId) {
      throw new DomainError("AUTH_FORBIDDEN", "guest token may only access its own session journey");
    }
    const journey = envelope.data as unknown as GuestAcquisitionJourneyRecord;
    if (Date.parse(journey.expiresAt) <= this.#runtime.currentTime().getTime() && journey.upgradedAccountId === undefined) {
      throw new DomainError("AUTH_FORBIDDEN", "GUEST_SESSION_EXPIRED: anonymous guest journey has expired");
    }
    return journey;
  }

  async getJourneyByGuestId(context: ActorContext, targetGuestActorId: string): Promise<GuestAcquisitionJourneyRecord> {
    if (targetGuestActorId !== context.actorId) {
      throw new DomainError("AUTH_FORBIDDEN", "guest token is strictly restricted to its own session resources");
    }
    return this.getOwnJourney(context);
  }

  async acceptDisclosures(
    context: ActorContext,
    input: {
      readonly illustrativeAging: unknown;
      readonly aiGeneratedLabel: unknown;
      readonly participantAuthorization: unknown;
      readonly retentionDays: unknown;
      readonly pricingTerms: unknown;
      readonly refundBoundary: unknown;
      readonly idempotencyKey: string;
    },
  ): Promise<GuestAcquisitionJourneyRecord> {
    const sys = systemActor(context.tenantId, context.requestId);
    const envelope = await this.#runtime.getRecord<JsonObject>(sys, JOURNEY_COLLECTION, context.actorId);
    if (envelope.ownerActorId !== context.actorId) {
      throw new DomainError("AUTH_FORBIDDEN", "guest token may only mutate its own session disclosures");
    }
    const current = envelope.data as unknown as GuestAcquisitionJourneyRecord;
    const now = this.#runtime.currentTime();
    if (Date.parse(current.expiresAt) <= now.getTime()) {
      throw new DomainError("AUTH_FORBIDDEN", "GUEST_SESSION_EXPIRED: anonymous guest journey has expired");
    }
    if (
      input.illustrativeAging !== true ||
      input.aiGeneratedLabel !== true ||
      input.participantAuthorization !== true ||
      input.pricingTerms !== true ||
      input.refundBoundary !== true
    ) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        "Upload requires explicit acceptance of illustrative aging, AI label, participant authorization, pricing, and refund disclosures",
      );
    }
    const retentionDays = Number(input.retentionDays);
    if (!Number.isSafeInteger(retentionDays) || retentionDays < 1 || retentionDays > 365) {
      throw new DomainError("VALIDATION_FAILED", "retentionDays disclosure must be an integer between 1 and 365");
    }
    const disclosures: PreUploadDisclosures = {
      illustrativeAging: true,
      aiGeneratedLabel: true,
      participantAuthorization: true,
      retentionDays,
      pricingTerms: true,
      refundBoundary: true,
      acceptedAt: now.toISOString(),
    };
    const milestones = [...new Set([...current.serverMilestones, "disclosures_accepted"])];
    const updatedRecord: GuestAcquisitionJourneyRecord = {
      ...current,
      disclosures,
      serverMilestones: milestones,
    };
    const updated = await this.#runtime.updateRecord<JsonObject>(sys, {
      collection: JOURNEY_COLLECTION,
      id: context.actorId,
      expectedVersion: envelope.version,
      ownerActorId: context.actorId,
      data: updatedRecord as unknown as JsonObject,
      idempotencyKey: `b06-disclosures:${context.actorId}:${input.idempotencyKey}`,
    });
    return updated.value.data as unknown as GuestAcquisitionJourneyRecord;
  }

  async preflightUploadAndCreateDraft(
    context: ActorContext,
    input: {
      readonly draftId: unknown;
      readonly templateId: unknown;
      readonly targetAges: unknown;
      readonly idempotencyKey: string;
    },
  ): Promise<{
    readonly uploadAllowed: true;
    readonly draftId: string;
    readonly serverMilestones: readonly string[];
  }> {
    const sys = systemActor(context.tenantId, context.requestId);
    const envelope = await this.#runtime.getRecord<JsonObject>(sys, JOURNEY_COLLECTION, context.actorId);
    if (envelope.ownerActorId !== context.actorId) {
      throw new DomainError("AUTH_FORBIDDEN", "guest token may only preflight its own session");
    }
    const journey = envelope.data as unknown as GuestAcquisitionJourneyRecord;
    const now = this.#runtime.currentTime();
    if (Date.parse(journey.expiresAt) <= now.getTime()) {
      throw new DomainError("AUTH_FORBIDDEN", "GUEST_SESSION_EXPIRED: anonymous guest journey has expired");
    }
    if (journey.disclosures === undefined) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        "Pre-upload illustrative AI, participant authorization, retention, pricing, and refund disclosures must be accepted before upload",
      );
    }
    const draftId = requireIdentifier(input.draftId, "draftId");
    const templateId = requireIdentifier(input.templateId, "templateId");
    if (
      !Array.isArray(input.targetAges) ||
      input.targetAges.length < 1 ||
      input.targetAges.length > 21 ||
      input.targetAges.some((age) => !Number.isSafeInteger(age) || (age as number) < 0 || (age as number) > 100)
    ) {
      throw new DomainError("VALIDATION_FAILED", "targetAges must be 1..21 integer ages between 0 and 100");
    }

    const guestWriteActor: ActorContext = { ...context, purpose: "age_transformation" };
    await this.#runtime.createRecord<JsonObject>(guestWriteActor, {
      collection: "timeline.drafts",
      id: draftId,
      processingPurpose: "age_transformation",
      ownerActorId: context.actorId,
      data: {
        draftId,
        templateId,
        experience: journey.experience,
        targetAges: input.targetAges as number[],
        illustrativeAiLabel: true,
        createdAt: now.toISOString(),
      },
      idempotencyKey: `b06-draft:${context.actorId}:${input.idempotencyKey}`,
    });

    const milestones = [...new Set([...journey.serverMilestones, "upload_preflight_passed", "preview_draft_saved"])];
    await this.#runtime.updateRecord<JsonObject>(sys, {
      collection: JOURNEY_COLLECTION,
      id: context.actorId,
      expectedVersion: envelope.version,
      ownerActorId: context.actorId,
      data: {
        ...journey,
        serverMilestones: milestones,
      } as unknown as JsonObject,
      idempotencyKey: `b06-preflight-milestone:${context.actorId}:${input.idempotencyKey}`,
    });

    return {
      uploadAllowed: true,
      draftId,
      serverMilestones: milestones,
    };
  }

  assertProtectedActionAllowed(
    context: ActorContext,
    action: unknown,
  ): { readonly allowed: true; readonly action: ProtectedConsumerAction; readonly actorId: string } {
    if (action !== "cross_device_save" && action !== "payment" && action !== "family_collaboration") {
      throw new DomainError(
        "VALIDATION_FAILED",
        "action must be cross_device_save, payment, or family_collaboration",
      );
    }
    if (context.identityKind === "anonymous_guest") {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `ACCOUNT_UPGRADE_REQUIRED: ${action} requires upgrading the anonymous guest session to a consumer account`,
        {
          details: {
            upgradeRequired: true,
            blockedAction: action,
            upgradeEndpoint: "/v1/consumer/acquisition/upgrade",
          },
        },
      );
    }
    return { allowed: true, action, actorId: context.actorId };
  }

  async recordFunnelEvent(
    context: ActorContext,
    input: {
      readonly eventId: unknown;
      readonly name: unknown;
      readonly occurredAt: unknown;
      readonly properties?: unknown;
      readonly idempotencyKey: string;
    },
  ): Promise<{ readonly accepted: true; readonly deduplicated: boolean; readonly eventId: string }> {
    const journey = await this.getOwnJourney(context);
    const eventId = requireIdentifier(input.eventId, "eventId");
    const name = requireIdentifier(input.name, "name");
    if (typeof input.occurredAt !== "string" || !Number.isFinite(Date.parse(input.occurredAt))) {
      throw new DomainError("VALIDATION_FAILED", "occurredAt must be a valid ISO-8601 timestamp");
    }
    const rawProps =
      input.properties === undefined
        ? {}
        : input.properties !== null && typeof input.properties === "object" && !Array.isArray(input.properties)
          ? (input.properties as Record<string, unknown>)
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "properties must be an object");
            })();
    assertNoSensitiveOrRawPhotoFields(rawProps, "funnel event properties");

    const normalizedPayload = {
      eventId,
      sessionId: journey.sessionId,
      guestActorId: context.actorId,
      name,
      occurredAt: new Date(Date.parse(input.occurredAt)).toISOString(),
      properties: rawProps,
    };
    const payloadSha256 = sha256Hex(canonicalize(normalizedPayload));
    const recordId = `fev-${sha256Hex(`${context.tenantId}:${eventId}`).slice(0, 32)}`;
    const sys = systemActor(context.tenantId, context.requestId);

    try {
      const existing = await this.#runtime.getRecord<JsonObject>(sys, FUNNEL_EVENTS_COLLECTION, recordId);
      if (existing.data.payloadSha256 !== payloadSha256) {
        throw new DomainError("IDEMPOTENCY_CONFLICT", "Funnel eventId was replayed with a different payload");
      }
      return { accepted: true, deduplicated: true, eventId };
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
        throw error;
      }
    }

    await this.#runtime.createRecord<JsonObject>(sys, {
      collection: FUNNEL_EVENTS_COLLECTION,
      id: recordId,
      processingPurpose: "product_operation",
      ownerActorId: context.actorId,
      data: {
        ...normalizedPayload,
        payloadSha256,
      } as unknown as JsonObject,
      idempotencyKey: `b06-funnel:${recordId}:${input.idempotencyKey}`,
    });
    return { accepted: true, deduplicated: false, eventId };
  }

  async saveRecoveryCheckpoint(
    context: ActorContext,
    input: {
      readonly step: unknown;
      readonly draftId?: unknown;
      readonly networkProfile?: unknown;
      readonly adBlockerDetected?: unknown;
      readonly idempotencyKey: string;
    },
  ): Promise<GuestAcquisitionJourneyRecord> {
    const sys = systemActor(context.tenantId, context.requestId);
    const envelope = await this.#runtime.getRecord<JsonObject>(sys, JOURNEY_COLLECTION, context.actorId);
    if (envelope.ownerActorId !== context.actorId) {
      throw new DomainError("AUTH_FORBIDDEN", "guest token may only save checkpoints for its own session");
    }
    const current = envelope.data as unknown as GuestAcquisitionJourneyRecord;
    const validSteps = ["landing", "disclosure", "upload_preflight", "preview_ready", "upgrade_prompt"] as const;
    if (!validSteps.includes(input.step as (typeof validSteps)[number])) {
      throw new DomainError("VALIDATION_FAILED", "invalid recovery checkpoint step");
    }
    const validProfiles = ["standard", "low_bandwidth", "mobile_cellular"] as const;
    const networkProfile =
      input.networkProfile === undefined
        ? "standard"
        : validProfiles.includes(input.networkProfile as (typeof validProfiles)[number])
          ? (input.networkProfile as (typeof validProfiles)[number])
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "invalid networkProfile");
            })();
    const adBlockerDetected = input.adBlockerDetected === true;
    const draftId = input.draftId === undefined ? undefined : requireIdentifier(input.draftId, "draftId");
    const updatedRecord: GuestAcquisitionJourneyRecord = {
      ...current,
      lastCheckpoint: {
        step: input.step as (typeof validSteps)[number],
        ...(draftId === undefined ? {} : { draftId }),
        networkProfile,
        adBlockerDetected,
        updatedAt: this.#runtime.currentTime().toISOString(),
      },
      serverMilestones: [
        ...new Set([
          ...current.serverMilestones,
          `checkpoint:${String(input.step)}`,
          ...(adBlockerDetected ? ["server_side_funnel_fallback_active"] : []),
        ]),
      ],
    };
    const updated = await this.#runtime.updateRecord<JsonObject>(sys, {
      collection: JOURNEY_COLLECTION,
      id: context.actorId,
      expectedVersion: envelope.version,
      ownerActorId: context.actorId,
      data: updatedRecord as unknown as JsonObject,
      idempotencyKey: `b06-checkpoint:${context.actorId}:${input.idempotencyKey}`,
    });
    return updated.value.data as unknown as GuestAcquisitionJourneyRecord;
  }

  async registerExistingEmailAccount(input: {
    readonly tenantId: string;
    readonly email: string;
    readonly password: string;
    readonly actorId?: string;
    readonly idempotencyKey: string;
  }): Promise<{ readonly actorId: string; readonly emailSha256: string }> {
    const normalized = normalizeEmail(input.email);
    const emailSha256 = sha256Hex(`${input.tenantId}:${normalized}`);
    const indexId = `email-${emailSha256.slice(0, 32)}`;
    const actorId = input.actorId ?? `consumer-${emailSha256.slice(0, 24)}`;
    const sys = systemActor(input.tenantId, `reg-${input.idempotencyKey}`);
    const authority = new IdentitySessionAuthority(this.#runtime);
    await authority.registerPrincipal({
      tenantId: input.tenantId,
      actorId,
      identityKind: "consumer",
      roles: ["consumer"],
      allowedPurposes: ["*"],
      password: input.password,
      idempotencyKey: `b06-reg-principal:${input.idempotencyKey}`,
    });
    await this.#runtime.createRecord<JsonObject>(sys, {
      collection: EMAIL_INDEX_COLLECTION,
      id: indexId,
      processingPurpose: "product_operation",
      ownerActorId: actorId,
      data: {
        emailSha256,
        actorId,
        registeredAt: this.#runtime.currentTime().toISOString(),
      },
      idempotencyKey: `b06-reg-email:${input.idempotencyKey}`,
    });
    return { actorId, emailSha256 };
  }

  async upgradeGuestWithEmail(input: {
    readonly tenantId: string;
    readonly guestContext: ActorContext;
    readonly guestAccessToken: string;
    readonly email: unknown;
    readonly password: unknown;
    readonly idempotencyKey: string;
  }): Promise<{
    readonly session: IssuedInteractiveSession;
    readonly migratedRecordIds: readonly string[];
    readonly upgradedAccountId: string;
  }> {
    if (input.guestContext.identityKind !== "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Consumer upgrade requires an active anonymous guest session");
    }
    const normalizedEmail = normalizeEmail(input.email);
    if (typeof input.password !== "string" || input.password.trim().length < 12 || input.password.length > 256) {
      throw new DomainError("VALIDATION_FAILED", "password must be 12..256 characters");
    }
    const emailSha256 = sha256Hex(`${input.tenantId}:${normalizedEmail}`);
    const indexId = `email-${emailSha256.slice(0, 32)}`;
    const sys = systemActor(input.tenantId, input.guestContext.requestId);

    const targetConsumerActorId = `consumer-${sha256Hex(`${input.tenantId}:${input.guestContext.actorId}:${emailSha256}`).slice(0, 24)}`;
    const authority = new IdentitySessionAuthority(this.#runtime);
    const requestKey = sha256Hex(JSON.stringify([input.guestContext.actorId, normalizedEmail, input.idempotencyKey]));

    // Atomically reserve EMAIL_INDEX_COLLECTION BEFORE retiring guestAccessToken or migrating guest drafts (D4 concurrency safety)
    let createdReservation = false;
    try {
      await this.#runtime.createRecord<JsonObject>(sys, {
        collection: EMAIL_INDEX_COLLECTION,
        id: indexId,
        processingPurpose: "product_operation",
        ownerActorId: targetConsumerActorId,
        data: {
          emailSha256,
          actorId: targetConsumerActorId,
          upgradedFromGuestActorId: input.guestContext.actorId,
          registeredAt: this.#runtime.currentTime().toISOString(),
        },
        idempotencyKey: `b06-email-index:${requestKey}`,
      });
      createdReservation = true;
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) {
        throw error;
      }
      const existing = await this.#runtime.getRecord<JsonObject>(sys, EMAIL_INDEX_COLLECTION, indexId);
      if (existing.data.upgradedFromGuestActorId !== input.guestContext.actorId) {
        throw new DomainError(
          "VERSION_CONFLICT",
          "EMAIL_ALREADY_REGISTERED: email is already associated with an existing account; sign in to merge or use another email",
          {
            details: {
              conflictReason: "EMAIL_ALREADY_REGISTERED",
              guestDraftsPreserved: true,
            },
          },
        );
      }
    }

    let upgraded: Awaited<ReturnType<IdentitySessionAuthority["upgradeAnonymousGuestToConsumer"]>>;
    try {
      upgraded = await authority.upgradeAnonymousGuestToConsumer({
        tenantId: input.tenantId,
        guestAccessToken: input.guestAccessToken,
        targetConsumerActorId,
        draftCollections: ["timeline.drafts"],
        draftPurpose: "age_transformation",
        password: input.password,
        idempotencyKey: `b06-email-upgrade:${requestKey}`,
      });
    } catch (error) {
      if (createdReservation) {
        try {
          const reserved = await this.#runtime.getRecord<JsonObject>(sys, EMAIL_INDEX_COLLECTION, indexId);
          await this.#runtime.deleteRecord(sys, {
            collection: EMAIL_INDEX_COLLECTION,
            id: indexId,
            expectedVersion: reserved.version,
            idempotencyKey: `b06-email-index-rollback:${requestKey}`,
          });
        } catch {
          // Best-effort reservation cleanup; preserve primary upgrade error
        }
      }
      throw error;
    }

    // Mark acquisition journey upgraded & transfer ownership to the new consumer account
    try {
      const journeyEnv = await this.#runtime.getRecord<JsonObject>(sys, JOURNEY_COLLECTION, input.guestContext.actorId);
      const currentJourney = journeyEnv.data as unknown as GuestAcquisitionJourneyRecord;
      await this.#runtime.updateRecord<JsonObject>(sys, {
        collection: JOURNEY_COLLECTION,
        id: input.guestContext.actorId,
        expectedVersion: journeyEnv.version,
        ownerActorId: targetConsumerActorId,
        data: {
          ...currentJourney,
          upgradedAccountId: targetConsumerActorId,
          upgradedAt: this.#runtime.currentTime().toISOString(),
          serverMilestones: [...new Set([...currentJourney.serverMilestones, "account_upgraded_and_merged"])],
        } as unknown as JsonObject,
        idempotencyKey: `b06-journey-upgraded:${requestKey}`,
      });
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
        throw error;
      }
    }

    return {
      session: upgraded,
      migratedRecordIds: upgraded.migratedRecordIds,
      upgradedAccountId: targetConsumerActorId,
    };
  }
}
