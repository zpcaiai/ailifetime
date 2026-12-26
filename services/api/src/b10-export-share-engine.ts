import {
  createHash,
  createHmac,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from "node:crypto";
import { DomainError, canonicalJson, type JsonValue } from "@ltm/core";
import {
  B17_EMBEDDED_PROVENANCE_URN,
  B17_SYNTHETIC_LABEL_STANDARD,
  isValidB17TraceId,
  validateB17VisibleAiLabel,
  verifyB17ProvenanceManifest,
  type B17PlanTier,
  type B17SignedProvenanceManifest,
} from "./b17-safety-provenance-engine.js";

export const B10_SUPPORTED_POLICY_VERSIONS = [
  "ltm.b10-export-share-policy.v1",
  "ltm.b10-export-share-policy.v2",
] as const;
export type B10PolicyVersion = (typeof B10_SUPPORTED_POLICY_VERSIONS)[number];

export const B10_PLAN_TIERS = [
  "free",
  "plus",
  "pro",
  "studio_enterprise",
  "white_label_partner",
] as const;
export type B10PlanTier = (typeof B10_PLAN_TIERS)[number];

export const B10_EXPORT_FORMATS = [
  "single_image",
  "grid",
  "short_video",
  "captioned_video",
  "print",
] as const;
export type B10ExportFormat = (typeof B10_EXPORT_FORMATS)[number];

export const B10_CONTAINER_FORMATS = [
  "jpeg",
  "png",
  "webp",
  "mp4",
  "webm",
  "tiff",
  "pdf_print",
  "png_300dpi",
] as const;
export type B10ContainerFormat = (typeof B10_CONTAINER_FORMATS)[number];

export const B10_EXPORT_RESOLUTIONS = [
  "sd_720p",
  "hd_1080p",
  "uhd_4k",
  "print_300dpi",
] as const;
export type B10ExportResolution = (typeof B10_EXPORT_RESOLUTIONS)[number];

export const B10_BRAND_WATERMARK_MODES = [
  "standard_ltm_watermark",
  "minimal_corner_brand",
  "partner_co_branded",
] as const;
export type B10BrandWatermarkMode = (typeof B10_BRAND_WATERMARK_MODES)[number];

export const B10_SHARE_VISIBILITIES = [
  "private",
  "link",
  "public",
] as const;
export type B10ShareVisibility = (typeof B10_SHARE_VISIBILITIES)[number];

export const B10_SHARE_ACCESS_MODES = [
  "owner_only",
  "anyone_with_link",
  "passcode_protected",
  "allowed_actors",
] as const;
export type B10ShareAccessMode = (typeof B10_SHARE_ACCESS_MODES)[number];

export const B10_SHARE_EVENT_TYPES = [
  "open",
  "save",
  "conversion",
  "report",
  "revoke",
] as const;
export type B10ShareEventType = (typeof B10_SHARE_EVENT_TYPES)[number];

export const B10_IMPLICIT_WATERMARK_BAND_COUNT = 8;
export const B10_IMPLICIT_WATERMARK_QUORUM = 5;
export const B10_REVOCATION_SLO_SECONDS = 60;
export const B10_MAX_SHARE_LIFETIME_MS = 30 * 24 * 60 * 60 * 1_000;
export const B10_STATUTORY_SERVICE_PROVIDER_ID = "ltm-official-service";
export const B10_STATUTORY_SERVICE_PROVIDER_NAME = "AI 人生时光机官方服务";

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/u;
const HEX_SHA256_PATTERN = /^[a-f0-9]{64}$/u;

const PROHIBITED_AI_LABEL_REMOVAL_KEYS = new Set([
  "removeAiLabel",
  "removeMandatoryAiLabel",
  "removeAiWatermark",
  "removeWatermark",
  "stripWatermark",
  "stripMetadata",
  "stripAiMetadata",
  "stripProvenance",
  "disableAiLabel",
  "disableVisibleAiLabel",
  "disableImplicitWatermark",
  "disableProvenance",
  "hideAiLabel",
  "hideSyntheticDisclosure",
  "paidNoAiLabel",
]);

const PROHIBITED_PREDICTIVE_COPY_PATTERN =
  /(?:scientifically\s+predict|guaranteed?\s+future\s+face|predicts?\s+(?:lifespan|longevity|health|disease|wealth)|科学预测(?:寿命|健康|真实容貌)|预测真实寿命|保证真实未来容貌)/iu;

const EMAIL_PII_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/u;
const PHONE_PII_PATTERN = /(?:^|[^A-Za-z0-9])\+?[0-9]{11,15}(?:$|[^A-Za-z0-9])/u;
const EXACT_BIRTHDATE_TEXT_PATTERN =
  /(?:(?:birth(?:day|date)?|dob|出生(?:日期|年月日)?|生日)\s*[:：=]?\s*\d{4}[-/.年]\d{1,2}[-/.月]\d{1,2})/iu;
const STANDALONE_YMD_BIRTH_PATTERN = /\b(?:19\d{2}|20[0-2]\d)-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b/u;

const INTERNAL_B17_TRACE_ID_PATTERN = /\bb17trc_[a-f0-9]{48}\b/iu;

const PROHIBITED_PUBLIC_SHARE_KEYS = new Set([
  "sourceAssetId",
  "sourceSha256",
  "canonicalSha256",
  "lineageSha256",
  "rawPhoto",
  "rawPhotoUrl",
  "originalImage",
  "originalImageUrl",
  "ownerActorId",
  "accountId",
  "accountEmail",
  "email",
  "phone",
  "phoneNumber",
  "birthDate",
  "birthday",
  "dob",
  "exactBirthday",
  "exactBirthDate",
  "generationJobId",
  "jobId",
  "internalTaskId",
  "upstreamRefId",
  "upstreamProjectOrRenderId",
  "participantId",
  "participantIds",
  "familyMembers",
  "familyMemberProfiles",
  "householdId",
  "consentIds",
  "tenantId",
  "workId",
  "shareId",
  "exportId",
  "traceId",
  "shortCode",
  "shortLinkInvalidated",
  "cdnCacheTagsPurged",
  "tokenMacHex",
  "tokenLookupId",
  "passcodeHashHex",
  "passcodeSaltHex",
]);

export interface B10PlanTierPolicySpec {
  readonly planTier: B10PlanTier;
  readonly allowedFormats: readonly B10ExportFormat[];
  readonly maxResolutionRank: number;
  readonly maxResolution: B10ExportResolution;
  readonly decorativeBrandWatermarkRequired: boolean;
  readonly allowedBrandWatermarkModes: readonly B10BrandWatermarkMode[];
  readonly maxExportTtlSeconds: number;
  readonly maxShareTtlSeconds: number;
  readonly mandatoryVisibleAiLabelRequired: true;
  readonly embeddedProvenanceRequired: true;
  readonly implicitWatermarkRequired: true;
}

const RESOLUTION_RANK: Readonly<Record<B10ExportResolution, number>> = Object.freeze({
  sd_720p: 1,
  hd_1080p: 2,
  uhd_4k: 3,
  print_300dpi: 4,
});

const RESOLUTION_DIMENSIONS: Readonly<
  Record<B10ExportResolution, { readonly width: number; readonly height: number; readonly dpi: number }>
> = Object.freeze({
  sd_720p: Object.freeze({ width: 1280, height: 720, dpi: 72 }),
  hd_1080p: Object.freeze({ width: 1920, height: 1080, dpi: 96 }),
  uhd_4k: Object.freeze({ width: 3840, height: 2160, dpi: 150 }),
  print_300dpi: Object.freeze({ width: 4961, height: 3508, dpi: 300 }),
});

const FORMAT_CONTAINERS: Readonly<Record<B10ExportFormat, readonly B10ContainerFormat[]>> = Object.freeze({
  single_image: Object.freeze(["jpeg", "png", "webp"] as const),
  grid: Object.freeze(["jpeg", "png", "webp"] as const),
  short_video: Object.freeze(["mp4", "webm"] as const),
  captioned_video: Object.freeze(["mp4", "webm"] as const),
  print: Object.freeze(["tiff", "pdf_print", "png_300dpi"] as const),
});

export const B10_PLAN_POLICY_TABLE: Readonly<Record<B10PlanTier, B10PlanTierPolicySpec>> = Object.freeze({
  free: Object.freeze({
    planTier: "free",
    allowedFormats: Object.freeze(["single_image", "grid", "short_video"] as const),
    maxResolutionRank: RESOLUTION_RANK.sd_720p,
    maxResolution: "sd_720p",
    decorativeBrandWatermarkRequired: true,
    allowedBrandWatermarkModes: Object.freeze(["standard_ltm_watermark"] as const),
    maxExportTtlSeconds: 24 * 3600,
    maxShareTtlSeconds: 7 * 24 * 3600,
    mandatoryVisibleAiLabelRequired: true,
    embeddedProvenanceRequired: true,
    implicitWatermarkRequired: true,
  }),
  plus: Object.freeze({
    planTier: "plus",
    allowedFormats: Object.freeze(["single_image", "grid", "short_video", "captioned_video"] as const),
    maxResolutionRank: RESOLUTION_RANK.hd_1080p,
    maxResolution: "hd_1080p",
    decorativeBrandWatermarkRequired: false,
    allowedBrandWatermarkModes: Object.freeze(["standard_ltm_watermark", "minimal_corner_brand"] as const),
    maxExportTtlSeconds: 7 * 24 * 3600,
    maxShareTtlSeconds: 14 * 24 * 3600,
    mandatoryVisibleAiLabelRequired: true,
    embeddedProvenanceRequired: true,
    implicitWatermarkRequired: true,
  }),
  pro: Object.freeze({
    planTier: "pro",
    allowedFormats: Object.freeze(["single_image", "grid", "short_video", "captioned_video", "print"] as const),
    maxResolutionRank: RESOLUTION_RANK.print_300dpi,
    maxResolution: "print_300dpi",
    decorativeBrandWatermarkRequired: false,
    allowedBrandWatermarkModes: Object.freeze(["standard_ltm_watermark", "minimal_corner_brand"] as const),
    maxExportTtlSeconds: 30 * 24 * 3600,
    maxShareTtlSeconds: 30 * 24 * 3600,
    mandatoryVisibleAiLabelRequired: true,
    embeddedProvenanceRequired: true,
    implicitWatermarkRequired: true,
  }),
  studio_enterprise: Object.freeze({
    planTier: "studio_enterprise",
    allowedFormats: Object.freeze(["single_image", "grid", "short_video", "captioned_video", "print"] as const),
    maxResolutionRank: RESOLUTION_RANK.print_300dpi,
    maxResolution: "print_300dpi",
    decorativeBrandWatermarkRequired: false,
    allowedBrandWatermarkModes: Object.freeze([
      "standard_ltm_watermark",
      "minimal_corner_brand",
      "partner_co_branded",
    ] as const),
    maxExportTtlSeconds: 30 * 24 * 3600,
    maxShareTtlSeconds: 30 * 24 * 3600,
    mandatoryVisibleAiLabelRequired: true,
    embeddedProvenanceRequired: true,
    implicitWatermarkRequired: true,
  }),
  white_label_partner: Object.freeze({
    planTier: "white_label_partner",
    allowedFormats: Object.freeze(["single_image", "grid", "short_video", "captioned_video", "print"] as const),
    maxResolutionRank: RESOLUTION_RANK.print_300dpi,
    maxResolution: "print_300dpi",
    decorativeBrandWatermarkRequired: false,
    allowedBrandWatermarkModes: Object.freeze([
      "standard_ltm_watermark",
      "minimal_corner_brand",
      "partner_co_branded",
    ] as const),
    maxExportTtlSeconds: 30 * 24 * 3600,
    maxShareTtlSeconds: 30 * 24 * 3600,
    mandatoryVisibleAiLabelRequired: true,
    embeddedProvenanceRequired: true,
    implicitWatermarkRequired: true,
  }),
});

export interface B10ExportEntitlementDecision {
  readonly policyVersion: B10PolicyVersion;
  readonly planTier: B10PlanTier;
  readonly format: B10ExportFormat;
  readonly containerFormat: B10ContainerFormat;
  readonly resolution: B10ExportResolution;
  readonly dimensions: { readonly width: number; readonly height: number; readonly dpi: number };
  readonly gridCellCount: number | null;
  readonly captionLanguage: string | null;
  readonly brandWatermarkMode: B10BrandWatermarkMode;
  readonly decorativeBrandWatermarkApplied: boolean;
  readonly mandatoryVisibleAiLabelApplied: true;
  readonly embeddedProvenanceApplied: true;
  readonly implicitWatermarkApplied: true;
  readonly expiresAt: string;
  readonly ttlSeconds: number;
}

export interface B10VisibleAiOverlay {
  readonly region: "bottom_right_safe_zone" | "bottom_banner_safe_zone";
  readonly labelText: string;
  readonly serviceProviderId: string;
  readonly serviceProviderName: string;
  readonly traceId: string;
  readonly areaRatio: number;
  readonly contrastRatio: number;
  readonly burnedIntoPixels: true;
  readonly memorialAiReconstruction: boolean;
}

export interface B10ContainerMetadata {
  readonly urn: typeof B17_EMBEDDED_PROVENANCE_URN;
  readonly syntheticLabelStandard: typeof B17_SYNTHETIC_LABEL_STANDARD;
  readonly aiGenerated: true;
  readonly illustrativeNonPredictive: true;
  readonly exportId: string;
  readonly workId: string;
  readonly format: B10ExportFormat;
  readonly containerFormat: B10ContainerFormat;
  readonly serviceProviderId: string;
  readonly serviceProviderName: string;
  readonly traceId: string;
  readonly upstreamOutputSha256: string;
  readonly exportArtifactSha256: string;
  readonly exportedAt: string;
  readonly b17ManifestSha256: string;
  readonly b17SigningKeyId: string;
  readonly b17SignatureBase64: string;
  readonly containerMetadataSha256: string;
}

export interface B10ImplicitWatermarkPayload {
  readonly algorithm: "ltm.spread-spectrum-8band-hmac.v1";
  readonly bandCount: number;
  readonly quorumRequired: number;
  readonly bands: readonly string[];
  readonly payloadCommitmentSha256: string;
}

export interface B10ExportArtifactBundle {
  readonly exportId: string;
  readonly workId: string;
  readonly policyVersion: B10PolicyVersion;
  readonly entitlement: B10ExportEntitlementDecision;
  readonly visibleOverlay: B10VisibleAiOverlay;
  readonly containerMetadata: B10ContainerMetadata;
  readonly implicitWatermark: B10ImplicitWatermarkPayload;
  readonly exportArtifactSha256: string;
}

export interface B10ArtifactVerificationResult {
  readonly verified: boolean;
  readonly verificationMode:
    | "verified_full_container_and_implicit"
    | "verified_implicit_watermark_after_transcode"
    | "tampered_or_unverified";
  readonly containerMetadataPresent: boolean;
  readonly containerSignatureValid: boolean;
  readonly implicitWatermarkDetected: boolean;
  readonly matchedBandCount: number;
  readonly requiredQuorum: number;
  readonly recoveredTraceId: string | null;
  readonly recoveredServiceProviderId: string | null;
  readonly reasons: readonly string[];
}

export interface B10MintedShareToken {
  readonly rawShareToken: string;
  readonly tokenLookupId: string;
  readonly tokenMacHex: string;
  readonly shortCode: string;
  readonly shortCodeLookupId: string;
}

export interface B10ShareVisibilityAndCrawlerDecision {
  readonly policyVersion: B10PolicyVersion;
  readonly visibility: B10ShareVisibility;
  readonly accessMode: B10ShareAccessMode;
  readonly expiresAt: string;
  readonly ttlSeconds: number;
  readonly containsMinor: boolean;
  readonly sensitiveScene: boolean;
  readonly memorialAiReconstruction: boolean;
  readonly indexable: boolean;
  readonly robotsDirective: string;
  readonly crawlerCardEnabled: boolean;
  readonly allowedActorIds: readonly string[];
  readonly maxViews: number | null;
}

export interface B10PublicShareCrawlerCard {
  readonly cardSchemaVersion: "ltm.b10-social-card.v1";
  readonly ogTitle: string;
  readonly ogDescription: string;
  readonly ogType: "article" | "video.other";
  readonly aiGeneratedDisclosure: string;
  readonly serviceProviderName: string;
  readonly previewCardSignedPath: string;
  readonly indexable: boolean;
  readonly robotsMetaContent: string;
}

export interface B10SafePublicShareView {
  readonly schemaVersion: "ltm.b10-public-share-view.v1";
  readonly publicShareViewId: string;
  readonly format: B10ExportFormat;
  readonly containerFormat: B10ContainerFormat;
  readonly resolution: B10ExportResolution;
  readonly displayTitle: string;
  readonly illustrativeAgeLabels: readonly string[];
  readonly signedMediaAccessPath: string;
  readonly signedMediaExpiresAt: string;
  readonly visibleAiDisclosure: {
    readonly labelText: string;
    readonly serviceProviderId: string;
    readonly serviceProviderName: string;
    readonly publicTraceRef: string;
    readonly illustrativeDisclaimer: string;
  };
  readonly crawlerPolicy: {
    readonly indexable: boolean;
    readonly robotsDirective: string;
    readonly crawlerCardEnabled: boolean;
  };
  readonly expiresAt: string;
}

function asPlainObject(raw: unknown, label: string): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return raw as Record<string, unknown>;
}

export function assertB10ClosedObjectKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (PROHIBITED_AI_LABEL_REMOVAL_KEYS.has(key)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Paid or custom removal of mandatory AI generation labels/provenance ('${key}') is strictly prohibited`,
        { httpStatus: 422, details: { catalogCode: "MANDATORY_AI_LABEL_NON_REMOVABLE", field: key } },
      );
    }
    if (!allowedSet.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

export function b10Sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function b10CanonicalJson(value: unknown): string {
  return canonicalJson(value as JsonValue);
}

export function requireB10Identifier(raw: unknown, label: string): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (!IDENTIFIER_PATTERN.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier (1..128 chars)`);
  }
  return trimmed;
}

export function requireB10IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", "Idempotency-Key header is required (8..128 chars)");
  }
  const trimmed = raw.trim();
  if (!IDEMPOTENCY_KEY_PATTERN.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", "Idempotency-Key must be 8..128 safe identifier chars");
  }
  return trimmed;
}

export function requireB10Sha256(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !HEX_SHA256_PATTERN.test(raw.trim().toLowerCase())) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a 64-character lowercase hex SHA-256 digest`);
  }
  return raw.trim().toLowerCase();
}

export function parseB10PolicyVersion(raw: unknown): B10PolicyVersion {
  const value = raw === undefined ? "ltm.b10-export-share-policy.v2" : raw;
  if (
    typeof value !== "string" ||
    !(B10_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(value)
  ) {
    throw new DomainError(
      "CONFIGURATION_INVALID",
      `Unknown or unsupported B10 policyVersion '${String(value)}'; failing closed`,
      { httpStatus: 503, details: { catalogCode: "POLICY_VERSION_UNKNOWN" } },
    );
  }
  return value as B10PolicyVersion;
}

export function parseB10PlanTier(raw: unknown): B10PlanTier {
  if (typeof raw !== "string" || !(B10_PLAN_TIERS as readonly string[]).includes(raw)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `planTier must be one of ${B10_PLAN_TIERS.join(", ")}`,
    );
  }
  return raw as B10PlanTier;
}

export function assertB10SafePublicText(raw: unknown, label: string, maxLength: number): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLength || /[\u0000-\u001f\u007f]/u.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be 1..${maxLength} printable characters`);
  }
  if (PROHIBITED_PREDICTIVE_COPY_PATTERN.test(trimmed)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must not claim scientific prediction of future appearance, lifespan, health, or wealth`,
    );
  }
  if (
    EMAIL_PII_PATTERN.test(trimmed) ||
    PHONE_PII_PATTERN.test(trimmed) ||
    EXACT_BIRTHDATE_TEXT_PATTERN.test(trimmed) ||
    STANDALONE_YMD_BIRTH_PATTERN.test(trimmed)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must not contain email, phone number, or exact birth date PII`,
      { httpStatus: 422, details: { catalogCode: "SHARE_PUBLIC_PII_FORBIDDEN", field: label } },
    );
  }
  return trimmed;
}

export function evaluateB10ExportEntitlement(rawInput: unknown): B10ExportEntitlementDecision {
  const obj = asPlainObject(rawInput, "exportEntitlementInput");
  assertB10ClosedObjectKeys(
    obj,
    [
      "policyVersion",
      "verifiedPlanTier",
      "requestedPlanTier",
      "format",
      "containerFormat",
      "resolution",
      "gridCellCount",
      "captionLanguage",
      "brandWatermarkMode",
      "requestedTtlSeconds",
      "consentExpiresAt",
      "nowIso",
    ],
    "exportEntitlementInput",
  );

  const policyVersion = parseB10PolicyVersion(obj.policyVersion);
  const verifiedPlanTier = parseB10PlanTier(obj.verifiedPlanTier as B17PlanTier);
  if (obj.requestedPlanTier !== undefined) {
    const requested = parseB10PlanTier(obj.requestedPlanTier);
    const tierOrder = B10_PLAN_TIERS;
    if (tierOrder.indexOf(requested) > tierOrder.indexOf(verifiedPlanTier)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Requested planTier '${requested}' exceeds verified entitlement '${verifiedPlanTier}'`,
        { details: { catalogCode: "PLAN_ENTITLEMENT_REQUIRED" } },
      );
    }
  }
  const effectivePolicy = B10_PLAN_POLICY_TABLE[verifiedPlanTier];

  if (typeof obj.format !== "string" || !(B10_EXPORT_FORMATS as readonly string[]).includes(obj.format)) {
    throw new DomainError("VALIDATION_FAILED", `format must be one of ${B10_EXPORT_FORMATS.join(", ")}`);
  }
  const format = obj.format as B10ExportFormat;
  if (!effectivePolicy.allowedFormats.includes(format)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Export format '${format}' is not available on plan '${verifiedPlanTier}'`,
      { details: { catalogCode: "PLAN_ENTITLEMENT_REQUIRED", format, planTier: verifiedPlanTier } },
    );
  }

  const allowedContainers = FORMAT_CONTAINERS[format];
  const defaultContainer = allowedContainers[0]!;
  const containerRaw = obj.containerFormat === undefined ? defaultContainer : obj.containerFormat;
  if (typeof containerRaw !== "string" || !(allowedContainers as readonly string[]).includes(containerRaw)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `containerFormat '${String(containerRaw)}' is incompatible with format '${format}' (allowed: ${allowedContainers.join(", ")})`,
    );
  }
  const containerFormat = containerRaw as B10ContainerFormat;

  const defaultRes: B10ExportResolution =
    format === "print" ? "print_300dpi" : effectivePolicy.maxResolution === "print_300dpi" ? "uhd_4k" : effectivePolicy.maxResolution;
  const resRaw = obj.resolution === undefined ? defaultRes : obj.resolution;
  if (typeof resRaw !== "string" || !(B10_EXPORT_RESOLUTIONS as readonly string[]).includes(resRaw)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `resolution must be one of ${B10_EXPORT_RESOLUTIONS.join(", ")}`,
    );
  }
  const resolution = resRaw as B10ExportResolution;
  if (format === "print" && resolution !== "print_300dpi") {
    throw new DomainError("VALIDATION_FAILED", "print exports require resolution 'print_300dpi'");
  }
  if (format !== "print" && resolution === "print_300dpi") {
    throw new DomainError("VALIDATION_FAILED", "print_300dpi resolution is reserved for format 'print'");
  }
  if (RESOLUTION_RANK[resolution] > effectivePolicy.maxResolutionRank) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Resolution '${resolution}' exceeds plan '${verifiedPlanTier}' maximum '${effectivePolicy.maxResolution}'`,
      { details: { catalogCode: "PLAN_ENTITLEMENT_REQUIRED", resolution, planTier: verifiedPlanTier } },
    );
  }

  let gridCellCount: number | null = null;
  if (format === "grid") {
    const rawCells = obj.gridCellCount === undefined ? 4 : obj.gridCellCount;
    if (typeof rawCells !== "number" || !Number.isSafeInteger(rawCells) || rawCells < 2 || rawCells > 12) {
      throw new DomainError("VALIDATION_FAILED", "gridCellCount for grid exports must be an integer in 2..12");
    }
    gridCellCount = rawCells;
  } else if (obj.gridCellCount !== undefined) {
    throw new DomainError("VALIDATION_FAILED", "gridCellCount is only valid when format is 'grid'");
  }

  let captionLanguage: string | null = null;
  if (format === "captioned_video") {
    if (typeof obj.captionLanguage !== "string" || !/^[a-z]{2}(?:-[A-Z]{2})?$/u.test(obj.captionLanguage.trim())) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "captionLanguage (e.g. 'zh-CN' or 'en-US') is required for captioned_video exports",
      );
    }
    captionLanguage = obj.captionLanguage.trim();
  } else if (obj.captionLanguage !== undefined) {
    throw new DomainError("VALIDATION_FAILED", "captionLanguage is only valid when format is 'captioned_video'");
  }

  const brandModeRaw =
    obj.brandWatermarkMode === undefined ? "standard_ltm_watermark" : obj.brandWatermarkMode;
  if (
    typeof brandModeRaw !== "string" ||
    !(B10_BRAND_WATERMARK_MODES as readonly string[]).includes(brandModeRaw)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `brandWatermarkMode must be one of ${B10_BRAND_WATERMARK_MODES.join(", ")}`,
    );
  }
  const brandWatermarkMode = brandModeRaw as B10BrandWatermarkMode;
  if (!effectivePolicy.allowedBrandWatermarkModes.includes(brandWatermarkMode)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `brandWatermarkMode '${brandWatermarkMode}' is not allowed on plan '${verifiedPlanTier}'`,
      { details: { catalogCode: "PLAN_ENTITLEMENT_REQUIRED" } },
    );
  }

  const nowMs = typeof obj.nowIso === "string" ? Date.parse(obj.nowIso) : NaN;
  if (!Number.isFinite(nowMs)) {
    throw new DomainError("VALIDATION_FAILED", "nowIso must be a valid ISO-8601 timestamp");
  }
  const defaultTtl = Math.min(24 * 3600, effectivePolicy.maxExportTtlSeconds);
  const ttlRaw = obj.requestedTtlSeconds === undefined ? defaultTtl : obj.requestedTtlSeconds;
  if (typeof ttlRaw !== "number" || !Number.isSafeInteger(ttlRaw) || ttlRaw < 60) {
    throw new DomainError("VALIDATION_FAILED", "requestedTtlSeconds must be an integer >= 60");
  }
  if (ttlRaw > effectivePolicy.maxExportTtlSeconds) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `requestedTtlSeconds (${ttlRaw}) exceeds plan '${verifiedPlanTier}' max export TTL (${effectivePolicy.maxExportTtlSeconds}s)`,
      { details: { catalogCode: "PLAN_ENTITLEMENT_REQUIRED" } },
    );
  }

  let effectiveExpiresMs = nowMs + ttlRaw * 1_000;
  if (obj.consentExpiresAt !== undefined && obj.consentExpiresAt !== null) {
    const consentExpMs = typeof obj.consentExpiresAt === "string" ? Date.parse(obj.consentExpiresAt) : NaN;
    if (!Number.isFinite(consentExpMs) || consentExpMs <= nowMs) {
      throw new DomainError("CONSENT_REQUIRED", "Participant consent has expired or has an invalid expiry");
    }
    effectiveExpiresMs = Math.min(effectiveExpiresMs, consentExpMs);
  }
  const effectiveTtlSeconds = Math.max(1, Math.floor((effectiveExpiresMs - nowMs) / 1_000));

  return Object.freeze({
    policyVersion,
    planTier: verifiedPlanTier,
    format,
    containerFormat,
    resolution,
    dimensions: RESOLUTION_DIMENSIONS[resolution],
    gridCellCount,
    captionLanguage,
    brandWatermarkMode,
    decorativeBrandWatermarkApplied:
      effectivePolicy.decorativeBrandWatermarkRequired ||
      brandWatermarkMode === "standard_ltm_watermark" ||
      brandWatermarkMode === "partner_co_branded",
    mandatoryVisibleAiLabelApplied: true,
    embeddedProvenanceApplied: true,
    implicitWatermarkApplied: true,
    expiresAt: new Date(nowMs + effectiveTtlSeconds * 1_000).toISOString(),
    ttlSeconds: effectiveTtlSeconds,
  });
}

export function computeB10ImplicitWatermarkBands(input: {
  readonly tenantWatermarkSecret: string;
  readonly tenantId: string;
  readonly exportId: string;
  readonly workId: string;
  readonly traceId: string;
  readonly serviceProviderId: string;
  readonly format: B10ExportFormat;
}): B10ImplicitWatermarkPayload {
  const secret = requireB10Sha256(b10Sha256(input.tenantWatermarkSecret), "tenantWatermarkSecret");
  const bands: string[] = [];
  for (let idx = 0; idx < B10_IMPLICIT_WATERMARK_BAND_COUNT; idx += 1) {
    const bandDigest = createHmac("sha256", secret)
      .update(
        `ltm.b10.implicit-band.v1|${idx}|${input.tenantId}|${input.exportId}|${input.workId}|${input.traceId}|${input.serviceProviderId}|${input.format}`,
        "utf8",
      )
      .digest("hex");
    bands.push(bandDigest);
  }
  const payloadCommitmentSha256 = b10Sha256(
    b10CanonicalJson({
      algorithm: "ltm.spread-spectrum-8band-hmac.v1",
      bands,
      exportId: input.exportId,
      workId: input.workId,
      traceId: input.traceId,
      serviceProviderId: input.serviceProviderId,
    }),
  );
  return Object.freeze({
    algorithm: "ltm.spread-spectrum-8band-hmac.v1",
    bandCount: B10_IMPLICIT_WATERMARK_BAND_COUNT,
    quorumRequired: B10_IMPLICIT_WATERMARK_QUORUM,
    bands: Object.freeze(bands),
    payloadCommitmentSha256,
  });
}

export function buildB10ExportArtifactBundle(input: {
  readonly tenantId: string;
  readonly tenantWatermarkSecret: string;
  readonly exportId: string;
  readonly workId: string;
  readonly entitlement: B10ExportEntitlementDecision;
  readonly visibleLabelText: string;
  readonly memorialAiReconstruction: boolean;
  readonly areaRatio?: number;
  readonly contrastRatio?: number;
  readonly overlayRegion?: "bottom_right_safe_zone" | "bottom_banner_safe_zone";
  readonly serviceProviderId: string;
  readonly serviceProviderName: string;
  readonly traceId: string;
  readonly upstreamOutputSha256: string;
  readonly b17Manifest: B17SignedProvenanceManifest;
  readonly b17PublicKeyPem: string;
  readonly exportedAtIso: string;
}): B10ExportArtifactBundle {
  const tenantId = requireB10Identifier(input.tenantId, "tenantId");
  const exportId = requireB10Identifier(input.exportId, "exportId");
  const workId = requireB10Identifier(input.workId, "workId");
  const serviceProviderId = requireB10Identifier(input.serviceProviderId, "serviceProviderId");
  const serviceProviderName = assertB10SafePublicText(input.serviceProviderName, "serviceProviderName", 120);
  if (!isValidB17TraceId(input.traceId) || input.traceId !== input.b17Manifest.claims.traceId) {
    throw new DomainError("VALIDATION_FAILED", "traceId must be a valid B17 traceId matching the certified work");
  }
  const upstreamOutputSha256 = requireB10Sha256(input.upstreamOutputSha256, "upstreamOutputSha256");
  const exportedAtMs = Date.parse(input.exportedAtIso);
  if (!Number.isFinite(exportedAtMs)) {
    throw new DomainError("VALIDATION_FAILED", "exportedAtIso must be a valid ISO-8601 timestamp");
  }

  const labelText = validateB17VisibleAiLabel(input.visibleLabelText, input.memorialAiReconstruction);
  const areaRatio = input.areaRatio ?? 0.035;
  const contrastRatio = input.contrastRatio ?? 5.2;
  if (typeof areaRatio !== "number" || !Number.isFinite(areaRatio) || areaRatio < 0.025 || areaRatio > 0.5) {
    throw new DomainError("VALIDATION_FAILED", "Visible AI label areaRatio must be within [0.025, 0.5]");
  }
  if (typeof contrastRatio !== "number" || !Number.isFinite(contrastRatio) || contrastRatio < 4.5 || contrastRatio > 21) {
    throw new DomainError("VALIDATION_FAILED", "Visible AI label contrastRatio must be >= 4.5 (WCAG AA)");
  }

  const manifestVerification = verifyB17ProvenanceManifest({
    manifest: input.b17Manifest,
    trustedPublicKeysById: { [input.b17Manifest.keyId]: input.b17PublicKeyPem },
    expectedOutputSha256: upstreamOutputSha256,
    expectedTenantId: tenantId,
  });
  if (!manifestVerification.valid || manifestVerification.workId !== workId) {
    throw new DomainError(
      "EVIDENCE_SIGNATURE_INVALID",
      `Upstream B17 provenance manifest failed verification: ${manifestVerification.reasons.join("; ")}`,
    );
  }

  const overlayRegion = input.overlayRegion ?? "bottom_right_safe_zone";
  const visibleOverlay: B10VisibleAiOverlay = Object.freeze({
    region: overlayRegion,
    labelText,
    serviceProviderId,
    serviceProviderName,
    traceId: input.traceId,
    areaRatio,
    contrastRatio,
    burnedIntoPixels: true,
    memorialAiReconstruction: input.memorialAiReconstruction,
  });

  const implicitWatermark = computeB10ImplicitWatermarkBands({
    tenantWatermarkSecret: input.tenantWatermarkSecret,
    tenantId,
    exportId,
    workId,
    traceId: input.traceId,
    serviceProviderId,
    format: input.entitlement.format,
  });

  const exportArtifactSha256 = b10Sha256(
    b10CanonicalJson({
      tenantId,
      exportId,
      workId,
      format: input.entitlement.format,
      containerFormat: input.entitlement.containerFormat,
      resolution: input.entitlement.resolution,
      brandWatermarkMode: input.entitlement.brandWatermarkMode,
      upstreamOutputSha256,
      visibleOverlay,
      implicitCommitment: implicitWatermark.payloadCommitmentSha256,
    }),
  );

  const containerCore = {
    urn: B17_EMBEDDED_PROVENANCE_URN,
    syntheticLabelStandard: B17_SYNTHETIC_LABEL_STANDARD,
    aiGenerated: true as const,
    illustrativeNonPredictive: true as const,
    exportId,
    workId,
    format: input.entitlement.format,
    containerFormat: input.entitlement.containerFormat,
    serviceProviderId,
    serviceProviderName,
    traceId: input.traceId,
    upstreamOutputSha256,
    exportArtifactSha256,
    exportedAt: new Date(exportedAtMs).toISOString(),
    b17ManifestSha256: input.b17Manifest.manifestSha256,
    b17SigningKeyId: input.b17Manifest.keyId,
    b17SignatureBase64: input.b17Manifest.signatureBase64,
  };
  const containerMetadataSha256 = b10Sha256(b10CanonicalJson(containerCore));
  const containerMetadata: B10ContainerMetadata = Object.freeze({
    ...containerCore,
    containerMetadataSha256,
  });

  return Object.freeze({
    exportId,
    workId,
    policyVersion: input.entitlement.policyVersion,
    entitlement: input.entitlement,
    visibleOverlay,
    containerMetadata,
    implicitWatermark,
    exportArtifactSha256,
  });
}

function constantTimeHexEqual(leftHex: string, rightHex: string): boolean {
  if (!HEX_SHA256_PATTERN.test(leftHex) || !HEX_SHA256_PATTERN.test(rightHex)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(leftHex, "hex"), Buffer.from(rightHex, "hex"));
}

export function verifyB10ArtifactProvenanceAndImplicitWatermark(input: {
  readonly expectedBundle: B10ExportArtifactBundle;
  readonly expectedB17Manifest: B17SignedProvenanceManifest;
  readonly b17PublicKeyPem: string;
  readonly expectedTenantId: string;
  readonly tenantWatermarkSecret: string;
  readonly observedContainerMetadata: Partial<B10ContainerMetadata> | null;
  readonly observedImplicitBands: readonly (string | null)[] | null;
}): B10ArtifactVerificationResult {
  const reasons: string[] = [];
  const expectedImplicit = computeB10ImplicitWatermarkBands({
    tenantWatermarkSecret: input.tenantWatermarkSecret,
    tenantId: input.expectedTenantId,
    exportId: input.expectedBundle.exportId,
    workId: input.expectedBundle.workId,
    traceId: input.expectedBundle.visibleOverlay.traceId,
    serviceProviderId: input.expectedBundle.visibleOverlay.serviceProviderId,
    format: input.expectedBundle.entitlement.format,
  });

  let matchedBandCount = 0;
  if (Array.isArray(input.observedImplicitBands)) {
    const maxLen = Math.min(B10_IMPLICIT_WATERMARK_BAND_COUNT, input.observedImplicitBands.length);
    for (let idx = 0; idx < maxLen; idx += 1) {
      const candidate = input.observedImplicitBands[idx];
      const expected = expectedImplicit.bands[idx]!;
      if (typeof candidate === "string" && constantTimeHexEqual(candidate.trim().toLowerCase(), expected)) {
        matchedBandCount += 1;
      }
    }
  }
  const implicitWatermarkDetected = matchedBandCount >= B10_IMPLICIT_WATERMARK_QUORUM;
  if (!implicitWatermarkDetected) {
    reasons.push(
      `implicit watermark matched ${matchedBandCount}/${B10_IMPLICIT_WATERMARK_BAND_COUNT} bands (quorum ${B10_IMPLICIT_WATERMARK_QUORUM})`,
    );
  }

  const containerMetadataPresent = input.observedContainerMetadata !== null && input.observedContainerMetadata !== undefined;
  let containerSignatureValid = false;
  let containerTampered = false;

  if (containerMetadataPresent) {
    const rawObs = input.observedContainerMetadata;
    const expectedMeta = input.expectedBundle.containerMetadata;
    const expectedContainerKeys = [
      "urn",
      "syntheticLabelStandard",
      "aiGenerated",
      "illustrativeNonPredictive",
      "exportId",
      "workId",
      "format",
      "containerFormat",
      "serviceProviderId",
      "serviceProviderName",
      "traceId",
      "upstreamOutputSha256",
      "exportArtifactSha256",
      "exportedAt",
      "b17ManifestSha256",
      "b17SigningKeyId",
      "b17SignatureBase64",
      "containerMetadataSha256",
    ] as const;
    const isClosedContainerObj =
      rawObs !== null &&
      typeof rawObs === "object" &&
      !Array.isArray(rawObs) &&
      Object.keys(rawObs).length === expectedContainerKeys.length &&
      Object.keys(rawObs).every((k) => (expectedContainerKeys as readonly string[]).includes(k));
    const obs = (isClosedContainerObj ? rawObs : {}) as Partial<B10ContainerMetadata>;
    const recomputedObsDigest = isClosedContainerObj
      ? b10Sha256(
          b10CanonicalJson({
            urn: obs.urn,
            syntheticLabelStandard: obs.syntheticLabelStandard,
            aiGenerated: obs.aiGenerated,
            illustrativeNonPredictive: obs.illustrativeNonPredictive,
            exportId: obs.exportId,
            workId: obs.workId,
            format: obs.format,
            containerFormat: obs.containerFormat,
            serviceProviderId: obs.serviceProviderId,
            serviceProviderName: obs.serviceProviderName,
            traceId: obs.traceId,
            upstreamOutputSha256: obs.upstreamOutputSha256,
            exportArtifactSha256: obs.exportArtifactSha256,
            exportedAt: obs.exportedAt,
            b17ManifestSha256: obs.b17ManifestSha256,
            b17SigningKeyId: obs.b17SigningKeyId,
            b17SignatureBase64: obs.b17SignatureBase64,
          }),
        )
      : "";
    const fieldsMatch =
      isClosedContainerObj &&
      obs.urn === B17_EMBEDDED_PROVENANCE_URN &&
      obs.syntheticLabelStandard === B17_SYNTHETIC_LABEL_STANDARD &&
      obs.aiGenerated === true &&
      obs.illustrativeNonPredictive === true &&
      obs.exportId === expectedMeta.exportId &&
      obs.workId === expectedMeta.workId &&
      obs.format === expectedMeta.format &&
      obs.containerFormat === expectedMeta.containerFormat &&
      obs.serviceProviderId === expectedMeta.serviceProviderId &&
      obs.serviceProviderName === expectedMeta.serviceProviderName &&
      obs.traceId === expectedMeta.traceId &&
      obs.upstreamOutputSha256 === expectedMeta.upstreamOutputSha256 &&
      obs.exportArtifactSha256 === expectedMeta.exportArtifactSha256 &&
      obs.exportedAt === expectedMeta.exportedAt &&
      obs.b17ManifestSha256 === expectedMeta.b17ManifestSha256 &&
      obs.b17SigningKeyId === expectedMeta.b17SigningKeyId &&
      typeof obs.b17SignatureBase64 === "string" &&
      obs.b17SignatureBase64 === expectedMeta.b17SignatureBase64 &&
      typeof obs.containerMetadataSha256 === "string" &&
      constantTimeHexEqual(obs.containerMetadataSha256.toLowerCase(), expectedMeta.containerMetadataSha256) &&
      constantTimeHexEqual(recomputedObsDigest, expectedMeta.containerMetadataSha256);

    if (!fieldsMatch) {
      containerTampered = true;
      reasons.push("container metadata fields or digest mismatch against certified export bundle");
    } else {
      const candidateManifest: B17SignedProvenanceManifest = {
        ...input.expectedB17Manifest,
        signatureBase64: obs.b17SignatureBase64!,
      };
      const b17Verify = verifyB17ProvenanceManifest({
        manifest: candidateManifest,
        trustedPublicKeysById: { [expectedMeta.b17SigningKeyId]: input.b17PublicKeyPem },
        expectedOutputSha256: expectedMeta.upstreamOutputSha256,
        expectedTenantId: input.expectedTenantId,
      });
      if (b17Verify.valid && b17Verify.workId === expectedMeta.workId) {
        containerSignatureValid = true;
      } else {
        containerTampered = true;
        reasons.push(...b17Verify.reasons);
      }
    }
  } else {
    reasons.push("container file metadata absent (stripped during external transcoding/re-encoding)");
  }

  // Fail closed if present container metadata was actively tampered!
  if (containerTampered) {
    return Object.freeze({
      verified: false,
      verificationMode: "tampered_or_unverified",
      containerMetadataPresent,
      containerSignatureValid: false,
      implicitWatermarkDetected,
      matchedBandCount,
      requiredQuorum: B10_IMPLICIT_WATERMARK_QUORUM,
      recoveredTraceId: null,
      recoveredServiceProviderId: null,
      reasons: Object.freeze(reasons),
    });
  }

  if (containerMetadataPresent && containerSignatureValid && implicitWatermarkDetected) {
    return Object.freeze({
      verified: true,
      verificationMode: "verified_full_container_and_implicit",
      containerMetadataPresent: true,
      containerSignatureValid: true,
      implicitWatermarkDetected: true,
      matchedBandCount,
      requiredQuorum: B10_IMPLICIT_WATERMARK_QUORUM,
      recoveredTraceId: input.expectedBundle.visibleOverlay.traceId,
      recoveredServiceProviderId: input.expectedBundle.visibleOverlay.serviceProviderId,
      reasons: Object.freeze([]),
    });
  }

  if (!containerMetadataPresent && implicitWatermarkDetected) {
    return Object.freeze({
      verified: true,
      verificationMode: "verified_implicit_watermark_after_transcode",
      containerMetadataPresent: false,
      containerSignatureValid: false,
      implicitWatermarkDetected: true,
      matchedBandCount,
      requiredQuorum: B10_IMPLICIT_WATERMARK_QUORUM,
      recoveredTraceId: input.expectedBundle.visibleOverlay.traceId,
      recoveredServiceProviderId: input.expectedBundle.visibleOverlay.serviceProviderId,
      reasons: Object.freeze(reasons),
    });
  }

  return Object.freeze({
    verified: false,
    verificationMode: "tampered_or_unverified",
    containerMetadataPresent,
    containerSignatureValid,
    implicitWatermarkDetected,
    matchedBandCount,
    requiredQuorum: B10_IMPLICIT_WATERMARK_QUORUM,
    recoveredTraceId: null,
    recoveredServiceProviderId: null,
    reasons: Object.freeze(reasons),
  });
}

export function mintB10ShareToken(tenantId: string, tenantTokenPepper: string): B10MintedShareToken {
  const validTenant = requireB10Identifier(tenantId, "tenantId");
  const tenantSegment = Buffer.from(validTenant, "utf8").toString("base64url");
  const secretPart = randomBytes(32).toString("base64url");
  const rawShareToken = `b10sh.${tenantSegment}.${secretPart}`;
  const tokenLookupId = b10Sha256(`ltm.b10.token-lookup.v1:${validTenant}:${secretPart}`);
  const tokenMacHex = createHmac("sha256", tenantTokenPepper)
    .update(`ltm.b10.token-mac.v1:${validTenant}:${secretPart}`, "utf8")
    .digest("hex");

  const shortRandom = randomBytes(16).toString("base64url");
  const shortCode = `b10s.${tenantSegment}.${shortRandom}`;
  const shortCodeLookupId = b10Sha256(`ltm.b10.shortcode-lookup.v1:${validTenant}:${shortRandom}`);

  return Object.freeze({
    rawShareToken,
    tokenLookupId,
    tokenMacHex,
    shortCode,
    shortCodeLookupId,
  });
}

export function parseB10PublicTokenEnvelope(
  rawToken: unknown,
  expectedPrefix: "b10sh" | "b10s",
): { readonly tenantId: string; readonly secretPart: string; readonly lookupId: string } | null {
  if (typeof rawToken !== "string" || rawToken.length < 24 || rawToken.length > 512) {
    return null;
  }
  const parts = rawToken.trim().split(".");
  if (parts.length !== 3 || parts[0] !== expectedPrefix) {
    return null;
  }
  const [, tenantB64, secretPart] = parts;
  if (!tenantB64 || !secretPart || !/^[A-Za-z0-9_-]{16,128}$/u.test(secretPart)) {
    return null;
  }
  let tenantId: string;
  try {
    tenantId = Buffer.from(tenantB64, "base64url").toString("utf8");
  } catch {
    return null;
  }
  if (!IDENTIFIER_PATTERN.test(tenantId)) {
    return null;
  }
  const namespace =
    expectedPrefix === "b10sh" ? "ltm.b10.token-lookup.v1" : "ltm.b10.shortcode-lookup.v1";
  const lookupId = b10Sha256(`${namespace}:${tenantId}:${secretPart}`);
  return Object.freeze({ tenantId, secretPart, lookupId });
}

export function verifyB10ShareTokenMac(input: {
  readonly tenantId: string;
  readonly secretPart: string;
  readonly tenantTokenPepper: string;
  readonly expectedMacHex: string;
}): boolean {
  const computed = createHmac("sha256", input.tenantTokenPepper)
    .update(`ltm.b10.token-mac.v1:${input.tenantId}:${input.secretPart}`, "utf8")
    .digest("hex");
  return constantTimeHexEqual(computed, input.expectedMacHex);
}

export function hashB10SharePasscode(passcode: string): {
  readonly passcodeSaltHex: string;
  readonly passcodeHashHex: string;
} {
  if (typeof passcode !== "string" || passcode.trim().length < 6 || passcode.trim().length > 64) {
    throw new DomainError("VALIDATION_FAILED", "Share passcode must be 6..64 non-whitespace-bounded chars");
  }
  const normalized = passcode.trim();
  const salt = randomBytes(16);
  const derived = scryptSync(normalized, salt, 32);
  return Object.freeze({
    passcodeSaltHex: salt.toString("hex"),
    passcodeHashHex: derived.toString("hex"),
  });
}

export function verifyB10SharePasscode(input: {
  readonly candidatePasscode: unknown;
  readonly passcodeSaltHex: string;
  readonly passcodeHashHex: string;
}): boolean {
  if (typeof input.candidatePasscode !== "string" || input.candidatePasscode.trim().length < 6) {
    return false;
  }
  const derived = scryptSync(input.candidatePasscode.trim(), Buffer.from(input.passcodeSaltHex, "hex"), 32);
  return constantTimeHexEqual(derived.toString("hex"), input.passcodeHashHex);
}

export function evaluateB10ShareVisibilityAndCrawlerPolicy(rawInput: unknown): B10ShareVisibilityAndCrawlerDecision {
  const obj = asPlainObject(rawInput, "sharePolicyInput");
  assertB10ClosedObjectKeys(
    obj,
    [
      "policyVersion",
      "verifiedPlanTier",
      "visibility",
      "explicitVisibilityConfirmed",
      "accessMode",
      "allowedActorIds",
      "maxViews",
      "requestedTtlSeconds",
      "consentExpiresAt",
      "exportExpiresAt",
      "containsMinor",
      "guardianVerified",
      "sensitiveScene",
      "memorialAiReconstruction",
      "allowCrawlerIndexing",
      "enableSocialCardPreview",
      "nowIso",
    ],
    "sharePolicyInput",
  );

  const policyVersion = parseB10PolicyVersion(obj.policyVersion);
  const verifiedPlanTier = parseB10PlanTier(obj.verifiedPlanTier);
  const planSpec = B10_PLAN_POLICY_TABLE[verifiedPlanTier];

  // B10-R02: Private by default!
  const visibilityRaw = obj.visibility === undefined ? "private" : obj.visibility;
  if (typeof visibilityRaw !== "string" || !(B10_SHARE_VISIBILITIES as readonly string[]).includes(visibilityRaw)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `visibility must be one of ${B10_SHARE_VISIBILITIES.join(", ")}`,
    );
  }
  const visibility = visibilityRaw as B10ShareVisibility;

  if (typeof obj.containsMinor !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", "containsMinor must be a boolean");
  }
  const containsMinor = obj.containsMinor;
  const guardianVerified = obj.guardianVerified === true;
  const sensitiveScene = obj.sensitiveScene === true;
  const memorialAiReconstruction = obj.memorialAiReconstruction === true;

  const defaultAccessMode: B10ShareAccessMode =
    visibility === "private" ? "owner_only" : "anyone_with_link";
  const accessModeRaw = obj.accessMode === undefined ? defaultAccessMode : obj.accessMode;
  if (
    typeof accessModeRaw !== "string" ||
    !(B10_SHARE_ACCESS_MODES as readonly string[]).includes(accessModeRaw)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `accessMode must be one of ${B10_SHARE_ACCESS_MODES.join(", ")}`,
    );
  }
  const accessMode = accessModeRaw as B10ShareAccessMode;
  if (visibility === "private" && accessMode !== "owner_only") {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Private shares strictly require accessMode 'owner_only'; use visibility 'link' with explicitVisibilityConfirmed: true to share with allowed_actors",
    );
  }
  if ((visibility === "link" || visibility === "public") && accessMode === "owner_only") {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Share visibility '${visibility}' cannot use accessMode 'owner_only'`,
    );
  }

  const isExternalShare = visibility !== "private" || accessMode !== "owner_only";
  if (isExternalShare && obj.explicitVisibilityConfirmed !== true) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "External sharing ('link', 'public', or multi-actor access) requires explicitVisibilityConfirmed: true; shares are private by default",
    );
  }

  if (containsMinor) {
    if (visibility === "public") {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "Works involving minors cannot be published as 'public' discovery shares",
        { httpStatus: 403, details: { catalogCode: "MINOR_PUBLIC_SHARE_FORBIDDEN" } },
      );
    }
    if (isExternalShare && !guardianVerified) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "External sharing of works involving minors requires verified guardian authorization",
        { httpStatus: 403 },
      );
    }
  }

  let allowedActorIds: string[] = [];
  if (accessMode === "allowed_actors") {
    if (!Array.isArray(obj.allowedActorIds) || obj.allowedActorIds.length === 0 || obj.allowedActorIds.length > 50) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "allowedActorIds must be a non-empty array (1..50) when accessMode is 'allowed_actors'",
      );
    }
    allowedActorIds = [...new Set(obj.allowedActorIds.map((item, idx) => requireB10Identifier(item, `allowedActorIds[${idx}]`)))];
  } else if (obj.allowedActorIds !== undefined) {
    throw new DomainError("VALIDATION_FAILED", "allowedActorIds is only valid when accessMode is 'allowed_actors'");
  }

  let maxViews: number | null = null;
  if (obj.maxViews !== undefined && obj.maxViews !== null) {
    if (typeof obj.maxViews !== "number" || !Number.isSafeInteger(obj.maxViews) || obj.maxViews < 1 || obj.maxViews > 1_000_000) {
      throw new DomainError("VALIDATION_FAILED", "maxViews must be an integer in 1..1000000");
    }
    maxViews = obj.maxViews;
  }

  const nowMs = typeof obj.nowIso === "string" ? Date.parse(obj.nowIso) : NaN;
  if (!Number.isFinite(nowMs)) {
    throw new DomainError("VALIDATION_FAILED", "nowIso must be a valid ISO-8601 timestamp");
  }
  const defaultShareTtl = Math.min(7 * 24 * 3600, planSpec.maxShareTtlSeconds);
  const ttlRaw = obj.requestedTtlSeconds === undefined ? defaultShareTtl : obj.requestedTtlSeconds;
  if (typeof ttlRaw !== "number" || !Number.isSafeInteger(ttlRaw) || ttlRaw < 60) {
    throw new DomainError("VALIDATION_FAILED", "requestedTtlSeconds must be an integer >= 60");
  }
  const maxProductSeconds = Math.floor(B10_MAX_SHARE_LIFETIME_MS / 1_000);
  const effectiveMaxTtl = Math.min(planSpec.maxShareTtlSeconds, maxProductSeconds);
  if (ttlRaw > effectiveMaxTtl) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Share TTL (${ttlRaw}s) exceeds plan '${verifiedPlanTier}' / product maximum (${effectiveMaxTtl}s)`,
    );
  }

  let expiresMs = nowMs + ttlRaw * 1_000;
  for (const boundField of ["consentExpiresAt", "exportExpiresAt"] as const) {
    const rawBound = obj[boundField];
    if (rawBound !== undefined && rawBound !== null) {
      const boundMs = typeof rawBound === "string" ? Date.parse(rawBound) : NaN;
      if (!Number.isFinite(boundMs) || boundMs <= nowMs) {
        throw new DomainError("VALIDATION_FAILED", `${boundField} has expired or is invalid`);
      }
      expiresMs = Math.min(expiresMs, boundMs);
    }
  }
  const effectiveTtlSeconds = Math.max(1, Math.floor((expiresMs - nowMs) / 1_000));

  // B10-R05: Crawler indexing is disabled automatically for minors, sensitive/memorial scenes, or non-public shares!
  const forceNoIndex =
    containsMinor ||
    sensitiveScene ||
    memorialAiReconstruction ||
    visibility !== "public" ||
    accessMode !== "anyone_with_link";
  const indexable = !forceNoIndex && obj.allowCrawlerIndexing === true;
  const robotsDirective = indexable
    ? "index, follow, max-image-preview:standard"
    : "noindex, nofollow, noarchive, noimageindex, nosnippet";

  // Social card preview disabled for private shares, passcode/actor-restricted shares, or minor/sensitive/memorial works
  const crawlerCardEnabled =
    visibility !== "private" &&
    accessMode === "anyone_with_link" &&
    !containsMinor &&
    !sensitiveScene &&
    !memorialAiReconstruction &&
    obj.enableSocialCardPreview !== false;

  return Object.freeze({
    policyVersion,
    visibility,
    accessMode,
    expiresAt: new Date(nowMs + effectiveTtlSeconds * 1_000).toISOString(),
    ttlSeconds: effectiveTtlSeconds,
    containsMinor,
    sensitiveScene,
    memorialAiReconstruction,
    indexable,
    robotsDirective,
    crawlerCardEnabled,
    allowedActorIds: Object.freeze(allowedActorIds),
    maxViews,
  });
}

export function assertB10PublicSharePayloadMinimized(payload: unknown): void {
  const visit = (node: unknown, pathLabel: string): void => {
    if (node === null || node === undefined || typeof node === "boolean" || typeof node === "number") {
      return;
    }
    if (typeof node === "string") {
      if (
        EMAIL_PII_PATTERN.test(node) ||
        PHONE_PII_PATTERN.test(node) ||
        EXACT_BIRTHDATE_TEXT_PATTERN.test(node) ||
        INTERNAL_B17_TRACE_ID_PATTERN.test(node)
      ) {
        throw new DomainError(
          "INTERNAL_ERROR",
          `Public share projection leaked PII or internal trace ID in string field '${pathLabel}'`,
        );
      }
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((entry, idx) => visit(entry, `${pathLabel}[${idx}]`));
      return;
    }
    if (typeof node === "object") {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (PROHIBITED_PUBLIC_SHARE_KEYS.has(k)) {
          throw new DomainError(
            "INTERNAL_ERROR",
            `Public share projection attempted to expose prohibited field '${k}' at '${pathLabel}'`,
          );
        }
        visit(v, `${pathLabel}.${k}`);
      }
    }
  };
  visit(payload, "publicShareView");
}

export function projectB10SafePublicShareView(input: {
  readonly publicShareViewId: string;
  readonly format: B10ExportFormat;
  readonly containerFormat: B10ContainerFormat;
  readonly resolution: B10ExportResolution;
  readonly displayTitle: string;
  readonly targetAges: readonly number[];
  readonly signedMediaAccessPath: string;
  readonly signedMediaExpiresAt: string;
  readonly visibleOverlay: B10VisibleAiOverlay;
  readonly crawlerDecision: Pick<
    B10ShareVisibilityAndCrawlerDecision,
    "indexable" | "robotsDirective" | "crawlerCardEnabled" | "expiresAt"
  >;
}): B10SafePublicShareView {
  const safeTitle = assertB10SafePublicText(input.displayTitle, "displayTitle", 120);
  if (!Array.isArray(input.targetAges) || input.targetAges.length === 0 || input.targetAges.length > 24) {
    throw new DomainError("VALIDATION_FAILED", "targetAges must be a non-empty array of ages (0..100)");
  }
  const illustrativeAgeLabels = input.targetAges.map((age) => {
    if (typeof age !== "number" || !Number.isSafeInteger(age) || age < 0 || age > 100) {
      throw new DomainError("VALIDATION_FAILED", "targetAges entries must be integers in 0..100");
    }
    return `${age} 岁 AI 艺术示意`;
  });

  // Derive a public trace reference without exposing internal tenant/owner/job structure
  const publicTraceRef = `trc_pub_${b10Sha256(`ltm.b10.public-trace.v1:${input.visibleOverlay.traceId}`).slice(0, 24)}`;

  const projected: B10SafePublicShareView = Object.freeze({
    schemaVersion: "ltm.b10-public-share-view.v1",
    publicShareViewId: requireB10Identifier(input.publicShareViewId, "publicShareViewId"),
    format: input.format,
    containerFormat: input.containerFormat,
    resolution: input.resolution,
    displayTitle: safeTitle,
    illustrativeAgeLabels: Object.freeze(illustrativeAgeLabels),
    signedMediaAccessPath: input.signedMediaAccessPath,
    signedMediaExpiresAt: input.signedMediaExpiresAt,
    visibleAiDisclosure: Object.freeze({
      labelText: input.visibleOverlay.labelText,
      serviceProviderId: input.visibleOverlay.serviceProviderId,
      serviceProviderName: input.visibleOverlay.serviceProviderName,
      publicTraceRef,
      illustrativeDisclaimer:
        "本内容为 AI 生成合成的示意性年龄艺术模拟，不代表任何真实未来容貌、健康或人生预测。",
    }),
    crawlerPolicy: Object.freeze({
      indexable: input.crawlerDecision.indexable,
      robotsDirective: input.crawlerDecision.robotsDirective,
      crawlerCardEnabled: input.crawlerDecision.crawlerCardEnabled,
    }),
    expiresAt: input.crawlerDecision.expiresAt,
  });

  assertB10PublicSharePayloadMinimized(projected);
  return projected;
}

export function buildB10PublicShareCrawlerCard(input: {
  readonly view: B10SafePublicShareView;
  readonly previewCardSignedPath: string;
}): B10PublicShareCrawlerCard {
  const isVideo = input.view.format === "short_video" || input.view.format === "captioned_video";
  const card: B10PublicShareCrawlerCard = Object.freeze({
    cardSchemaVersion: "ltm.b10-social-card.v1",
    ogTitle: `${input.view.displayTitle}｜AI 艺术示意`,
    ogDescription: `${input.view.visibleAiDisclosure.labelText} — ${input.view.visibleAiDisclosure.illustrativeDisclaimer}`,
    ogType: isVideo ? "video.other" : "article",
    aiGeneratedDisclosure: input.view.visibleAiDisclosure.labelText,
    serviceProviderName: input.view.visibleAiDisclosure.serviceProviderName,
    previewCardSignedPath: input.previewCardSignedPath,
    indexable: input.view.crawlerPolicy.indexable,
    robotsMetaContent: input.view.crawlerPolicy.robotsDirective,
  });
  assertB10PublicSharePayloadMinimized(card);
  return card;
}
