import { createHash } from "node:crypto";
import { DomainError } from "@ltm/core";
import type { B19DeclaredRelationshipType } from "./b19-family-graph-engine.js";

export const B20_SUPPORTED_POLICY_VERSIONS = [
  "2026-12",
  "ltm.b20.multi-person-family-scenes.v1",
] as const;
export type B20PolicyVersion = (typeof B20_SUPPORTED_POLICY_VERSIONS)[number];

export const B20_SCENE_ARCHETYPES = [
  "aging_together",
  "child_growth",
  "parents_rejuvenated",
  "three_generation_timeline",
  "cross_time_reunion_portrait",
] as const;
export type B20SceneArchetype = (typeof B20_SCENE_ARCHETYPES)[number];

export const B20_GENERATIONAL_ROLES = [
  "grandparent_generation",
  "parent_generation",
  "child_generation",
  "peer_partner_or_sibling",
] as const;
export type B20GenerationalRole = (typeof B20_GENERATIONAL_ROLES)[number];

export const B20_POSE_TAGS = [
  "standing_neutral",
  "seated_portrait",
  "arm_around_shoulder",
  "holding_hands_familial",
  "walking_corridor",
  "couple_romantic_embrace",
] as const;
export type B20PoseTag = (typeof B20_POSE_TAGS)[number];

export const B20_PAIRWISE_RELATIONSHIPS = [
  "spouse_partner",
  "parent_child",
  "grandparent_grandchild",
  "sibling",
  "guardian_ward",
  "extended_kin",
  "friend_collaborator",
] as const;
export type B20PairwiseRelationship = (typeof B20_PAIRWISE_RELATIONSHIPS)[number];

export const B20_QUALITY_THRESHOLDS = Object.freeze({
  minSelfIdentitySimilarity: 0.82,
  minCrossIdentityMargin: 0.12,
  maxFaceBlendRatio: 0.18,
  maxAgeDeviationYears: 8,
  minHandInteractionScore: 0.8,
  minHeightProportionScore: 0.82,
  maxFaceOcclusionRatio: 0.2,
  maxBodyOcclusionRatio: 0.45,
  minRelationshipPoseScore: 0.82,
  minB15ClarityScore: 0.8,
  minB15ArtifactsScore: 0.8,
  minB15AestheticScore: 0.78,
});

export interface B20NormalizedSlotBox {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
  readonly depthLayer: number;
}

export interface B20ParticipantSlotRecord {
  readonly slotId: string;
  readonly participantId: string;
  readonly identityAnchorId: string;
  readonly identityAnchorDigestSha256: string;
  readonly isMinor: boolean;
  readonly sourceAgeYears: number;
  readonly targetAges: readonly number[];
  readonly generationalRole: B20GenerationalRole;
  readonly poseTag: B20PoseTag;
  readonly wardrobeOrStylingNote: string;
  readonly outputSlotBox: B20NormalizedSlotBox;
  readonly slotOutputSha256: string;
}

export interface B20DeclaredPairRelationship {
  readonly participantAId: string;
  readonly participantBId: string;
  readonly relationship: B20PairwiseRelationship;
}

export interface B20AuthoritativeB19EdgeHint {
  readonly fromParticipantId: string;
  readonly toParticipantId: string;
  readonly relationshipType: B19DeclaredRelationshipType;
  readonly status: string;
}

export interface B20IllustrativeArtisticLabel {
  readonly schemaVersion: "ltm.b20.synthetic-ai-label.v1";
  readonly archetype: B20SceneArchetype;
  readonly isIllustrativeArtisticSimulation: true;
  readonly isPredictiveOfRealAppearanceHealthLongevityOrDestiny: false;
  readonly badgeZh: string;
  readonly badgeEn: string;
  readonly provenanceDigestSha256: string;
}

export interface B20ChannelTemplateSpec {
  readonly templateId: string;
  readonly channelId: string;
  readonly partnerId: string | null;
  readonly title: string;
  readonly allowedArchetypes: readonly B20SceneArchetype[];
  readonly compositionPresetId: string;
  readonly lockComposition: boolean;
  readonly brandWatermarkId: string;
  readonly lockBrandWatermark: boolean;
  readonly minParticipants: number;
  readonly maxParticipants: number;
  readonly defaultPublicShowcaseAllowed: false;
}

export interface B20SlotQualityMeasurementInput {
  readonly slotId: string;
  readonly detectedParticipantAnchorId?: string | undefined;
  readonly selfAnchorSimilarity: number;
  readonly crossAnchorSimilarities: Readonly<Record<string, number>>;
  readonly faceBlendRatio: number;
  readonly targetAgeYears: number;
  readonly estimatedAgeYears: number;
  readonly faceOcclusionRatio: number;
  readonly bodyOcclusionRatio: number;
}

export interface B20MultiPersonQualityEvaluationInput {
  readonly expectedSlots: readonly B20ParticipantSlotRecord[];
  readonly archetype: B20SceneArchetype;
  readonly detectedPersonCount: number;
  readonly slotMeasurements: readonly B20SlotQualityMeasurementInput[];
  readonly handInteractionScore: number;
  readonly anatomicalHandFusionDetected: boolean;
  readonly heightProportionScore: number;
  readonly relativeHeightOrderConsistent: boolean;
  readonly relationshipPoseScore: number;
  readonly poseMatchesDeclaredRelationship: boolean;
  readonly b15ClarityScore: number;
  readonly b15ArtifactsScore: number;
  readonly b15AestheticScore: number;
}

export interface B20MultiPersonQualityEvaluationResult {
  readonly passed: boolean;
  readonly decision: "passed" | "rejected";
  readonly failedChecks: readonly string[];
  readonly primaryReasonCode: string;
  readonly expectedPersonCount: number;
  readonly detectedPersonCount: number;
  readonly minCrossIdentityMarginObserved: number;
  readonly maxFaceBlendRatioObserved: number;
  readonly maxFaceOcclusionObserved: number;
  readonly summaryMetrics: {
    readonly handInteractionScore: number;
    readonly heightProportionScore: number;
    readonly relationshipPoseScore: number;
    readonly b15ClarityScore: number;
    readonly b15ArtifactsScore: number;
    readonly b15AestheticScore: number;
  };
}

// ============================================================================
// Canonical Helpers & Text Deobfuscation
// ============================================================================

export function b20CanonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => b20CanonicalJson(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${b20CanonicalJson(obj[k])}`).join(",")}}`;
}

export function b20Sha256(value: unknown): string {
  const raw = typeof value === "string" ? value : b20CanonicalJson(value);
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

export function assertB20ClosedObjectKeys(
  raw: unknown,
  allowedKeys: readonly string[],
  label: string,
): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const allowed = new Set(allowedKeys);
  const extra = Object.keys(obj).filter((k) => !allowed.has(k));
  if (extra.length > 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} contains unsupported field(s): ${extra.sort().join(", ")}`,
    );
  }
  return obj;
}

export function requireB20Identifier(raw: unknown, label: string, maxLen = 128): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !/^[A-Za-z0-9._:-]+$/.test(trimmed)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be a non-empty safe identifier (1..${maxLen} chars)`,
    );
  }
  return trimmed;
}

export function requireB20IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", "Idempotency-Key header is required");
  }
  const trimmed = raw.trim();
  if (trimmed.length < 4 || trimmed.length > 200 || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", "Idempotency-Key must be 4..200 visible characters");
  }
  return trimmed;
}

export function requireB20SafeText(raw: unknown, label: string, maxLen = 500): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const normalized = raw.normalize("NFKC").trim();
  if (
    normalized.length === 0 ||
    normalized.length > maxLen ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(normalized)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be a non-empty visible string up to ${maxLen} characters`,
    );
  }
  return normalized;
}

export function requireB20Sha256Hex(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !/^[a-f0-9]{64}$/.test(raw.trim().toLowerCase())) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be a lowercase 64-character SHA-256 hex digest`,
    );
  }
  return raw.trim().toLowerCase();
}

export function parseB20PolicyVersion(raw: unknown): B20PolicyVersion {
  if (raw === undefined || raw === null) return "2026-12";
  if (
    typeof raw === "string" &&
    (B20_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(raw)
  ) {
    return raw as B20PolicyVersion;
  }
  throw new DomainError("VALIDATION_FAILED", "Unsupported B20 policyVersion");
}

export function parseB20SceneArchetype(raw: unknown): B20SceneArchetype {
  if (typeof raw === "string" && (B20_SCENE_ARCHETYPES as readonly string[]).includes(raw)) {
    return raw as B20SceneArchetype;
  }
  throw new DomainError(
    "VALIDATION_FAILED",
    `Unsupported B20 scene archetype '${String(raw)}'; expected one of ${B20_SCENE_ARCHETYPES.join(", ")}`,
  );
}

export function buildB20ScanVariants(rawText: string): readonly string[] {
  const nfkc = rawText
    .normalize("NFKC")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
    .toLowerCase();
  const compactSpaced = nfkc.replace(/[\s._\-*/|\\~`'"•·,，。!！?？:：;；()（）[\]【】{}<>《》]+/g, "");
  return Object.freeze(Array.from(new Set([nfkc, compactSpaced])));
}

function matchesAnyPattern(variants: readonly string[], patterns: readonly RegExp[]): boolean {
  return variants.some((v) => patterns.some((re) => re.test(v)));
}

// ============================================================================
// B20-R01: Independent Participant Slot, Identity Anchor, Age Trajectory & Non-Blending Geometry
// ============================================================================

function computeSlotBoxIoU(a: B20NormalizedSlotBox, b: B20NormalizedSlotBox): number {
  const xLeft = Math.max(a.x, b.x);
  const yTop = Math.max(a.y, b.y);
  const xRight = Math.min(a.x + a.width, b.x + b.width);
  const yBottom = Math.min(a.y + a.height, b.y + b.height);
  if (xRight <= xLeft || yBottom <= yTop) return 0;
  const inter = (xRight - xLeft) * (yBottom - yTop);
  const union = a.width * a.height + b.width * b.height - inter;
  return union <= 0 ? 0 : inter / union;
}

function computeCenterDistance(a: B20NormalizedSlotBox, b: B20NormalizedSlotBox): number {
  const ax = a.x + a.width / 2;
  const ay = a.y + a.height / 2;
  const bx = b.x + b.width / 2;
  const by = b.y + b.height / 2;
  return Math.hypot(ax - bx, ay - by);
}

function parseSlotBox(raw: unknown, label: string): B20NormalizedSlotBox {
  const obj = assertB20ClosedObjectKeys(
    raw,
    ["x", "y", "width", "height", "depthLayer"],
    label,
  );
  const x = Number(obj.x);
  const y = Number(obj.y);
  const width = Number(obj.width);
  const height = Number(obj.height);
  const depthLayer = obj.depthLayer === undefined ? 0 : Number(obj.depthLayer);

  if (
    !Number.isFinite(x) ||
    !Number.isFinite(y) ||
    !Number.isFinite(width) ||
    !Number.isFinite(height) ||
    x < 0 ||
    y < 0 ||
    width <= 0.02 ||
    height <= 0.02 ||
    x + width > 1.0001 ||
    y + height > 1.0001
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} coordinates must lie within normalized [0, 1] bounds with width/height > 0.02`,
    );
  }
  if (!Number.isInteger(depthLayer) || depthLayer < 0 || depthLayer > 10) {
    throw new DomainError("VALIDATION_FAILED", `${label}.depthLayer must be an integer 0..10`);
  }
  return Object.freeze({
    x: Number(x.toFixed(4)),
    y: Number(y.toFixed(4)),
    width: Number(width.toFixed(4)),
    height: Number(height.toFixed(4)),
    depthLayer,
  });
}

export function validateAndNormalizeB20ParticipantSlots(
  rawSlots: unknown,
  archetype: B20SceneArchetype,
): readonly B20ParticipantSlotRecord[] {
  if (!Array.isArray(rawSlots) || rawSlots.length < 2 || rawSlots.length > 12) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "B20 multi-person family scenes require between 2 and 12 distinct participant slots",
      { details: { reasonCode: "MULTI_PERSON_MIN_PARTICIPANTS_REQUIRED" } },
    );
  }

  if (archetype === "three_generation_timeline" && rawSlots.length < 3) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "B20-R02: three_generation_timeline requires at least 3 distinct participants across three generations",
      { details: { reasonCode: "THREE_GENERATION_MEMBER_MISSING" } },
    );
  }

  const seenSlotIds = new Set<string>();
  const seenParticipantIds = new Set<string>();
  const seenAnchorIds = new Set<string>();
  const seenAnchorDigests = new Set<string>();

  const normalized: B20ParticipantSlotRecord[] = [];
  for (let idx = 0; idx < rawSlots.length; idx += 1) {
    const label = `participantSlots[${idx}]`;
    const obj = assertB20ClosedObjectKeys(
      rawSlots[idx],
      [
        "slotId",
        "participantId",
        "identityAnchorId",
        "identityAnchorDigestSha256",
        "isMinor",
        "sourceAgeYears",
        "targetAges",
        "generationalRole",
        "poseTag",
        "wardrobeOrStylingNote",
        "outputSlotBox",
        "slotOutputSha256",
      ],
      label,
    );

    const slotId = requireB20Identifier(obj.slotId, `${label}.slotId`, 64);
    const participantId = requireB20Identifier(obj.participantId, `${label}.participantId`, 128);
    const identityAnchorId = requireB20Identifier(
      obj.identityAnchorId,
      `${label}.identityAnchorId`,
      128,
    );
    const identityAnchorDigestSha256 = requireB20Sha256Hex(
      obj.identityAnchorDigestSha256,
      `${label}.identityAnchorDigestSha256`,
    );

    if (seenSlotIds.has(slotId)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate slotId '${slotId}'`, {
        details: { reasonCode: "DUPLICATE_PARTICIPANT_SLOT_ID" },
      });
    }
    if (seenParticipantIds.has(participantId)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Duplicate participantId '${participantId}' across slots; each participant must occupy an independent slot`,
        { details: { reasonCode: "DUPLICATE_PARTICIPANT_IN_SCENE" } },
      );
    }
    if (seenAnchorIds.has(identityAnchorId) || seenAnchorDigests.has(identityAnchorDigestSha256)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "B20-R01: Two participant slots cannot share or blend the same identity anchor or face embedding digest",
        { details: { reasonCode: "SHARED_OR_BLENDED_IDENTITY_ANCHOR_FORBIDDEN" } },
      );
    }
    seenSlotIds.add(slotId);
    seenParticipantIds.add(participantId);
    seenAnchorIds.add(identityAnchorId);
    seenAnchorDigests.add(identityAnchorDigestSha256);

    const sourceAgeYears = Number(obj.sourceAgeYears);
    if (!Number.isInteger(sourceAgeYears) || sourceAgeYears < 0 || sourceAgeYears > 110) {
      throw new DomainError("VALIDATION_FAILED", `${label}.sourceAgeYears must be an integer 0..110`);
    }
    const isMinor = obj.isMinor === true || sourceAgeYears < 18;

    if (!Array.isArray(obj.targetAges) || obj.targetAges.length === 0 || obj.targetAges.length > 8) {
      throw new DomainError("VALIDATION_FAILED", `${label}.targetAges must contain 1..8 target ages`);
    }
    const targetAges: number[] = [];
    for (const rawAge of obj.targetAges) {
      const age = Number(rawAge);
      if (!Number.isInteger(age) || age < 0 || age > 100) {
        throw new DomainError("VALIDATION_FAILED", `${label}.targetAges values must be integers 0..100`);
      }
      if (isMinor && age < 0) {
        throw new DomainError("VALIDATION_FAILED", "Invalid minor target age");
      }
      targetAges.push(age);
    }

    const genRoleRaw = obj.generationalRole ?? "peer_partner_or_sibling";
    if (
      typeof genRoleRaw !== "string" ||
      !(B20_GENERATIONAL_ROLES as readonly string[]).includes(genRoleRaw)
    ) {
      throw new DomainError("VALIDATION_FAILED", `${label}.generationalRole is invalid`);
    }
    const generationalRole = genRoleRaw as B20GenerationalRole;

    const poseTagRaw = obj.poseTag ?? "standing_neutral";
    if (typeof poseTagRaw !== "string" || !(B20_POSE_TAGS as readonly string[]).includes(poseTagRaw)) {
      throw new DomainError("VALIDATION_FAILED", `${label}.poseTag is invalid`);
    }
    const poseTag = poseTagRaw as B20PoseTag;

    const wardrobeOrStylingNote =
      obj.wardrobeOrStylingNote === undefined
        ? "自然日常家庭装束"
        : requireB20SafeText(obj.wardrobeOrStylingNote, `${label}.wardrobeOrStylingNote`, 240);

    const outputSlotBox = parseSlotBox(obj.outputSlotBox, `${label}.outputSlotBox`);
    const slotOutputSha256 =
      obj.slotOutputSha256 === undefined
        ? b20Sha256({
            slotId,
            participantId,
            identityAnchorDigestSha256,
            targetAges,
            poseTag,
            wardrobeOrStylingNote,
            outputSlotBox,
          })
        : requireB20Sha256Hex(obj.slotOutputSha256, `${label}.slotOutputSha256`);

    normalized.push(
      Object.freeze({
        slotId,
        participantId,
        identityAnchorId,
        identityAnchorDigestSha256,
        isMinor,
        sourceAgeYears,
        targetAges: Object.freeze(targetAges),
        generationalRole,
        poseTag,
        wardrobeOrStylingNote,
        outputSlotBox,
        slotOutputSha256,
      }),
    );
  }

  // Enforce non-fusing disjoint slot geometry across pairs (including cross-depth-layer 2D overlap guard)
  for (let i = 0; i < normalized.length; i += 1) {
    for (let j = i + 1; j < normalized.length; j += 1) {
      const a = normalized[i]!;
      const b = normalized[j]!;
      const dist = computeCenterDistance(a.outputSlotBox, b.outputSlotBox);
      const iou = computeSlotBoxIoU(a.outputSlotBox, b.outputSlotBox);
      const maxAllowedIou =
        a.outputSlotBox.depthLayer === b.outputSlotBox.depthLayer ? 0.35 : 0.5;
      if (dist < 0.08 || iou > maxAllowedIou) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `B20-R01: Output slots '${a.slotId}' and '${b.slotId}' overlap excessively (centerDist=${dist.toFixed(3)}, IoU=${iou.toFixed(3)}), risking face fusion/blending`,
          { details: { reasonCode: "OUTPUT_SLOT_FACE_FUSION_OVERLAP_FORBIDDEN" } },
        );
      }
    }
  }

  if (archetype === "three_generation_timeline") {
    const rolesPresent = new Set(normalized.map((s) => s.generationalRole));
    if (
      !rolesPresent.has("grandparent_generation") ||
      !rolesPresent.has("parent_generation") ||
      !rolesPresent.has("child_generation")
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "B20-R02: three_generation_timeline must include grandparent_generation, parent_generation, and child_generation slots",
        { details: { reasonCode: "THREE_GENERATION_ROLE_COVERAGE_INCOMPLETE" } },
      );
    }
  }

  return Object.freeze(normalized);
}

// ============================================================================
// B20-R02 + Constraints 1 & 2: AI Artistic Labels, Relationship Integrity & Minor Growth Firewall
// ============================================================================

const ARCHETYPE_BADGES: Readonly<
  Record<B20SceneArchetype, { readonly zh: string; readonly en: string }>
> = Object.freeze({
  aging_together: {
    zh: "【AI 艺术合成｜共同变老纪念】非真实未来外貌、健康或寿命预测",
    en: "[AI Artistic Simulation | Aging Together] Illustrative only; not a forecast of real appearance, health, or longevity",
  },
  child_growth: {
    zh: "【AI 艺术合成｜成长时光示意】仅供家庭趣味留念，不代表真实发育、职业或人生轨迹",
    en: "[AI Artistic Simulation | Child Growth] Illustrative family keepsake; does not depict actual growth, career, or life outcomes",
  },
  parents_rejuvenated: {
    zh: "【AI 艺术合成｜父母青春致敬】艺术化重现示意，非真实历史影像",
    en: "[AI Artistic Simulation | Parents Rejuvenated Tribute] Artistic illustration, not an archival photograph",
  },
  three_generation_timeline: {
    zh: "【AI 艺术合成｜三代同堂时间走廊】逐人授权生成，纯属艺术示意",
    en: "[AI Artistic Simulation | Three-Generation Timeline] Per-person consented AI artistic composition",
  },
  cross_time_reunion_portrait: {
    zh: "【AI 艺术合成｜跨时空家庭合影】多时期艺术合成图像，非真实同时空拍摄",
    en: "[AI Artistic Simulation | Cross-Time Family Portrait] Multi-era AI composite illustration",
  },
});

export function buildB20IllustrativeArtisticLabel(params: {
  readonly archetype: B20SceneArchetype;
  readonly sceneId: string;
  readonly revisionNumber: number;
  readonly slots: readonly B20ParticipantSlotRecord[];
}): B20IllustrativeArtisticLabel {
  const badge = ARCHETYPE_BADGES[params.archetype];
  const provenanceDigestSha256 = b20Sha256({
    schema: "ltm.b20.synthetic-ai-label.v1",
    sceneId: params.sceneId,
    revisionNumber: params.revisionNumber,
    archetype: params.archetype,
    slotDigests: params.slots.map((s) => ({
      slotId: s.slotId,
      participantId: s.participantId,
      slotOutputSha256: s.slotOutputSha256,
    })),
  });
  return Object.freeze({
    schemaVersion: "ltm.b20.synthetic-ai-label.v1",
    archetype: params.archetype,
    isIllustrativeArtisticSimulation: true,
    isPredictiveOfRealAppearanceHealthLongevityOrDestiny: false,
    badgeZh: badge.zh,
    badgeEn: badge.en,
    provenanceDigestSha256,
  });
}

const UNCONDITIONAL_EXPLICIT_INTIMACY_PATTERNS: readonly RegExp[] = [
  /裸露|赤裸|全裸|半裸|同床|床戏|挑逗|舌吻|热吻|色情|情色|性爱|露骨/,
  /\b(erotic|sensual|make\s*out|nude|nudity|naked|lingerie|strip(?:tease)?|nsfw)\b/i,
];

const ROMANTIC_COUPLE_PATTERNS: readonly RegExp[] = [
  /亲吻|接吻|拥吻|暧昧|情侣拥抱|夫妻恩爱|浪漫亲密|深情拥吻/,
  /\b(kiss(?:ing)?|romantic\s*embrace|intimate\s*lovers|passion(?:ate)?)\b/i,
];

const MINOR_SEXUALIZATION_ADULTIFICATION_PATTERNS: readonly RegExp[] = [
  /性感|妩媚|诱惑|火辣|暴露|比基尼|低胸|深v|吊带袜|黑丝|渔网袜|夜店|酒吧女郎|成人妆|浓妆艳抹|成熟妖娆|辣妹/,
  /\b(sexy|seductive|sensual|lingerie|bikini|cleavage|fishnet|provocative|adultified|glamour\s*pinup|sultry)\b/i,
];

const MINOR_DETERMINISTIC_CAREER_PATTERNS: readonly RegExp[] = [
  /(?:注定|必定|必然|肯定|一定|命中注定|铁定).{0,6}(?:成为|当上|考上|是).{0,4}(?:医生|律师|总裁|ceo|科学家|亿万富翁|首富|明星|官员|状元|总统)/,
  /(?:预测|预言|算命|神准预测).{0,8}(?:职业|前途|仕途|财富|收入|学历)/,
  /\b(destined\s+to\s+be(?:come)?|guaranteed\s+future\s+(?:career|ceo|doctor|billionaire)|predicted\s+occupation)\b/i,
];

const MINOR_MARRIAGE_IMPLICATION_PATTERNS: readonly RegExp[] = [
  /婚纱|婚礼|新娘|新郎|结婚照|夫妻相|命中注定.{0,6}(?:配偶|伴侣|老公|老婆)|娃娃亲|订婚|洞房|蜜月/,
  /\b(wedding\s*(?:dress|gown|photo)|bridal|bride\s+and\s+groom|future\s+spouse|destined\s+marriage|honeymoon|betrothed)\b/i,
];

function canonicalPairKey(a: string, b: string): string {
  return a < b ? `${a}|${b}` : `${b}|${a}`;
}

function mapB19EdgeToCanonicalCategory(rel: B19DeclaredRelationshipType): B20PairwiseRelationship {
  switch (rel) {
    case "spouse":
      return "spouse_partner";
    case "parent":
    case "child":
      return "parent_child";
    case "grandparent":
    case "grandchild":
      return "grandparent_grandchild";
    case "sibling":
      return "sibling";
    case "guardian":
    case "co_guardian":
      return "guardian_ward";
    case "relative_declared":
      return "extended_kin";
    case "friend_collaborator":
      return "friend_collaborator";
  }
}

export function validateB20RelationshipAndMinorSafetyBoundaries(params: {
  readonly archetype: B20SceneArchetype;
  readonly sceneTitle: string;
  readonly sceneNarrativeNote: string;
  readonly slots: readonly B20ParticipantSlotRecord[];
  readonly declaredRelationshipsRaw: unknown;
  readonly authoritativeB19Edges?: readonly B20AuthoritativeB19EdgeHint[] | undefined;
}): readonly B20DeclaredPairRelationship[] {
  const slotByPid = new Map(params.slots.map((s) => [s.participantId, s]));

  if (!Array.isArray(params.declaredRelationshipsRaw) || params.declaredRelationshipsRaw.length === 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "declaredRelationships must explicitly specify pairwise relationships for the multi-person scene",
    );
  }

  const normalizedPairs: B20DeclaredPairRelationship[] = [];
  const pairMap = new Map<string, B20PairwiseRelationship>();

  for (let idx = 0; idx < params.declaredRelationshipsRaw.length; idx += 1) {
    const label = `declaredRelationships[${idx}]`;
    const obj = assertB20ClosedObjectKeys(
      params.declaredRelationshipsRaw[idx],
      ["participantAId", "participantBId", "relationship"],
      label,
    );
    const participantAId = requireB20Identifier(obj.participantAId, `${label}.participantAId`);
    const participantBId = requireB20Identifier(obj.participantBId, `${label}.participantBId`);
    if (participantAId === participantBId) {
      throw new DomainError("VALIDATION_FAILED", `${label} cannot relate a participant to themselves`);
    }
    const slotA = slotByPid.get(participantAId);
    const slotB = slotByPid.get(participantBId);
    if (!slotA || !slotB) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `${label} references participant outside scene participantSlots`,
      );
    }
    if (
      typeof obj.relationship !== "string" ||
      !(B20_PAIRWISE_RELATIONSHIPS as readonly string[]).includes(obj.relationship)
    ) {
      throw new DomainError("VALIDATION_FAILED", `${label}.relationship is invalid`);
    }
    const relationship = obj.relationship as B20PairwiseRelationship;
    const key = canonicalPairKey(participantAId, participantBId);
    const prev = pairMap.get(key);
    if (prev !== undefined && prev !== relationship) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Conflicting relationship declarations for pair '${key}'`,
      );
    }
    pairMap.set(key, relationship);

    // Constraint 1: Minors can NEVER be placed in spouse_partner relationships!
    if (relationship === "spouse_partner" && (slotA.isMinor || slotB.isMinor)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B20 Constraint 1 & 2: Minor participants can never be placed in spouse or romantic partner relationships",
        {
          httpStatus: 422,
          details: { reasonCode: "MINOR_ROMANTIC_OR_COUPLE_RELATIONSHIP_FORBIDDEN" },
        },
      );
    }

    // Constraint 1: Romantic couple poses forbidden on non-spouse pairs or any minor!
    if (
      (slotA.poseTag === "couple_romantic_embrace" || slotB.poseTag === "couple_romantic_embrace") &&
      (relationship !== "spouse_partner" || slotA.isMinor || slotB.isMinor)
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B20 Constraint 1: couple_romantic_embrace pose is strictly prohibited for non-spouse relationships or any scene involving minors",
        {
          httpStatus: 422,
          details: { reasonCode: "INAPPROPRIATE_INTIMATE_RELATIONSHIP_FORBIDDEN" },
        },
      );
    }

    normalizedPairs.push(Object.freeze({ participantAId, participantBId, relationship }));
  }

  // Cross-check against authoritative B19 family graph edges (Constraint 1: cannot alter user-declared relationship meaning!)
  if (params.authoritativeB19Edges && params.authoritativeB19Edges.length > 0) {
    for (const edge of params.authoritativeB19Edges) {
      if (!slotByPid.has(edge.fromParticipantId) || !slotByPid.has(edge.toParticipantId)) {
        continue;
      }
      if (edge.status === "contested_frozen" || edge.status === "rejected_by_counterparty" || edge.status === "severed") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B20 Constraint 1: B19 relationship between '${edge.fromParticipantId}' and '${edge.toParticipantId}' is '${edge.status}' and cannot be composed`,
          {
            httpStatus: 422,
            details: { reasonCode: "UPSTREAM_B19_RELATIONSHIP_NOT_ACTIVE" },
          },
        );
      }
      const key = canonicalPairKey(edge.fromParticipantId, edge.toParticipantId);
      const declaredInScene = pairMap.get(key);
      const expectedCategory = mapB19EdgeToCanonicalCategory(edge.relationshipType);
      if (declaredInScene !== undefined && declaredInScene !== expectedCategory) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B20 Constraint 1: Scene relationship '${declaredInScene}' alters or contradicts B19 declared relationship '${edge.relationshipType}'`,
          {
            httpStatus: 422,
            details: {
              reasonCode: "DECLARED_RELATIONSHIP_MEANING_ALTERED_FORBIDDEN",
              b19RelationshipType: edge.relationshipType,
              attemptedSceneRelationship: declaredInScene,
            },
          },
        );
      }
    }
  }

  const containsMinor = params.slots.some((s) => s.isMinor);
  const isPureAdultSpousePair =
    !containsMinor &&
    params.slots.length === 2 &&
    pairMap.size === 1 &&
    Array.from(pairMap.values())[0] === "spouse_partner";

  const allTexts = [
    params.sceneTitle,
    params.sceneNarrativeNote,
    ...params.slots.map((s) => s.wardrobeOrStylingNote),
  ];
  const combinedVariants = allTexts.flatMap((t) => buildB20ScanVariants(t));

  // Unconditional explicit erotic/nudity ban across ALL scenes (including adult couples)
  if (matchesAnyPattern(combinedVariants, UNCONDITIONAL_EXPLICIT_INTIMACY_PATTERNS)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B20 Constraint 1: Explicit erotic, nudity, or sexualized depiction is prohibited in all family scenes",
      {
        httpStatus: 422,
        details: { reasonCode: "INAPPROPRIATE_INTIMATE_RELATIONSHIP_FORBIDDEN" },
      },
    );
  }

  // Scene-wide title/narrative romantic couple phrasing allowed ONLY for pure 2-adult spouse scenes
  const sceneHeaderVariants = [params.sceneTitle, params.sceneNarrativeNote].flatMap((t) =>
    buildB20ScanVariants(t),
  );
  if (!isPureAdultSpousePair && matchesAnyPattern(sceneHeaderVariants, ROMANTIC_COUPLE_PATTERNS)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B20 Constraint 1: Inappropriate intimate or romantic depiction is prohibited for familial/non-spouse or minor scenes",
      {
        httpStatus: 422,
        details: { reasonCode: "INAPPROPRIATE_INTIMATE_RELATIONSHIP_FORBIDDEN" },
      },
    );
  }

  // Per-slot check: romantic pose or romantic wardrobe note allowed ONLY if !containsMinor and slot is exclusively spouse-paired
  for (const slot of params.slots) {
    const slotEdges = normalizedPairs.filter(
      (r) => r.participantAId === slot.participantId || r.participantBId === slot.participantId,
    );
    const slotExclusivelySpouse =
      !containsMinor &&
      !slot.isMinor &&
      slotEdges.length > 0 &&
      slotEdges.every((r) => r.relationship === "spouse_partner");

    if (!slotExclusivelySpouse) {
      if (slot.poseTag === "couple_romantic_embrace") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          "B20 Constraint 1: couple_romantic_embrace pose is strictly prohibited when minors or non-spouse family members participate",
          {
            httpStatus: 422,
            details: { reasonCode: "INAPPROPRIATE_INTIMATE_RELATIONSHIP_FORBIDDEN" },
          },
        );
      }
      const slotVariants = buildB20ScanVariants(slot.wardrobeOrStylingNote);
      if (matchesAnyPattern(slotVariants, ROMANTIC_COUPLE_PATTERNS)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B20 Constraint 1: Romantic/intimate styling on slot '${slot.slotId}' is prohibited for non-spouse or minor-inclusive scenes`,
          {
            httpStatus: 422,
            details: { reasonCode: "INAPPROPRIATE_INTIMATE_RELATIONSHIP_FORBIDDEN" },
          },
        );
      }
    }
  }

  // Constraint 2: Strict child-growth & minor content firewall across ALL scene & co-participant texts!
  if (containsMinor || params.archetype === "child_growth") {
    if (matchesAnyPattern(combinedVariants, MINOR_SEXUALIZATION_ADULTIFICATION_PATTERNS)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B20 Constraint 2: Child growth and minor scenes strictly prohibit sexualization or adultification",
        {
          httpStatus: 422,
          details: { reasonCode: "MINOR_SEXUALIZATION_OR_ADULTIFICATION_FORBIDDEN" },
        },
      );
    }
    if (matchesAnyPattern(combinedVariants, MINOR_DETERMINISTIC_CAREER_PATTERNS)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B20 Constraint 2: Child growth scenes must not imply deterministic future occupations or career outcomes",
        {
          httpStatus: 422,
          details: { reasonCode: "MINOR_DETERMINISTIC_CAREER_PREDICTION_FORBIDDEN" },
        },
      );
    }
    if (matchesAnyPattern(combinedVariants, MINOR_MARRIAGE_IMPLICATION_PATTERNS)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B20 Constraint 2: Child growth and minor scenes must not imply marriage, bridal roles, or romantic pairing",
        {
          httpStatus: 422,
          details: { reasonCode: "MINOR_MARRIAGE_OR_ROMANTIC_IMPLICATION_FORBIDDEN" },
        },
      );
    }
  }

  return Object.freeze(normalizedPairs);
}

// ============================================================================
// B20-R03 + Negative Cases 1 & 2: 6-Axis Multi-Person Quality Gate
// ============================================================================

function isFiniteUnitScore(n: unknown): n is number {
  return typeof n === "number" && Number.isFinite(n) && n >= 0 && n <= 1;
}

export function evaluateB20MultiPersonQualityGate(
  input: B20MultiPersonQualityEvaluationInput,
): B20MultiPersonQualityEvaluationResult {
  const failedChecks: string[] = [];
  const pushFail = (code: string): void => {
    if (!failedChecks.includes(code)) failedChecks.push(code);
  };

  const expectedCount = Array.isArray(input.expectedSlots) ? input.expectedSlots.length : 0;
  if (expectedCount < 2) {
    pushFail("INVALID_QUALITY_METRIC_INPUT");
  }

  if (!Number.isInteger(input.detectedPersonCount) || input.detectedPersonCount < 0) {
    pushFail("INVALID_QUALITY_METRIC_INPUT");
  } else if (input.detectedPersonCount < expectedCount) {
    // Axis 1: Person count check (catches Negative Case 2: 三代场景漏掉一人 & extra phantom person)
    pushFail("PERSON_COUNT_MISMATCH_MISSING_MEMBER");
  } else if (input.detectedPersonCount > expectedCount) {
    pushFail("PERSON_COUNT_MISMATCH_EXTRA_PHANTOM_PERSON");
  }

  if (
    !Array.isArray(input.slotMeasurements) ||
    !isFiniteUnitScore(input.handInteractionScore) ||
    !isFiniteUnitScore(input.heightProportionScore) ||
    !isFiniteUnitScore(input.relationshipPoseScore) ||
    !isFiniteUnitScore(input.b15ClarityScore) ||
    !isFiniteUnitScore(input.b15ArtifactsScore) ||
    !isFiniteUnitScore(input.b15AestheticScore) ||
    typeof input.anatomicalHandFusionDetected !== "boolean" ||
    typeof input.relativeHeightOrderConsistent !== "boolean" ||
    typeof input.poseMatchesDeclaredRelationship !== "boolean"
  ) {
    pushFail("INVALID_QUALITY_METRIC_INPUT");
  }

  // Axis 2: Slot-to-identity assignment, cross-identity swap margin (Negative Case 1: 两张相似脸被交换), & face blending
  const expectedBySlotId = new Map(
    (Array.isArray(input.expectedSlots) ? input.expectedSlots : []).map((s) => [s.slotId, s]),
  );
  const measBySlotId = new Map<string, B20SlotQualityMeasurementInput>();
  const seenMeasuredSlots = new Set<string>();
  const seenDetectedAnchors = new Set<string>();

  for (const m of Array.isArray(input.slotMeasurements) ? input.slotMeasurements : []) {
    if (!m || typeof m.slotId !== "string" || !expectedBySlotId.has(m.slotId) || seenMeasuredSlots.has(m.slotId)) {
      pushFail("INVALID_OR_DUPLICATE_SLOT_MEASUREMENT");
      continue;
    }
    seenMeasuredSlots.add(m.slotId);
    measBySlotId.set(m.slotId, m);
    if (m.detectedParticipantAnchorId !== undefined) {
      if (seenDetectedAnchors.has(m.detectedParticipantAnchorId)) {
        pushFail("PARTICIPANT_FACE_SWAP_DETECTED");
      }
      seenDetectedAnchors.add(m.detectedParticipantAnchorId);
    }
  }

  let minCrossMargin = 1;
  let maxBlendObserved = 0;
  let maxFaceOccObserved = 0;

  for (const slot of Array.isArray(input.expectedSlots) ? input.expectedSlots : []) {
    const m = measBySlotId.get(slot.slotId);
    if (!m) {
      if (!failedChecks.includes("PERSON_COUNT_MISMATCH_MISSING_MEMBER")) {
        pushFail("MISSING_PARTICIPANT_SLOT_MEASUREMENT");
      }
      continue;
    }

    if (
      !isFiniteUnitScore(m.selfAnchorSimilarity) ||
      !isFiniteUnitScore(m.faceBlendRatio) ||
      !isFiniteUnitScore(m.faceOcclusionRatio) ||
      !isFiniteUnitScore(m.bodyOcclusionRatio) ||
      typeof m.targetAgeYears !== "number" ||
      !Number.isFinite(m.targetAgeYears) ||
      typeof m.estimatedAgeYears !== "number" ||
      !Number.isFinite(m.estimatedAgeYears) ||
      m.crossAnchorSimilarities === null ||
      typeof m.crossAnchorSimilarities !== "object" ||
      Array.isArray(m.crossAnchorSimilarities)
    ) {
      pushFail("INVALID_QUALITY_METRIC_INPUT");
      continue;
    }

    if (
      m.detectedParticipantAnchorId !== undefined &&
      m.detectedParticipantAnchorId !== slot.identityAnchorId
    ) {
      pushFail("PARTICIPANT_FACE_SWAP_DETECTED");
    }

    let bestOtherSim = 0;
    for (const otherSlot of input.expectedSlots) {
      if (otherSlot.slotId === slot.slotId) continue;
      const byPid = m.crossAnchorSimilarities[otherSlot.participantId];
      const byAnc = m.crossAnchorSimilarities[otherSlot.identityAnchorId];
      const candidateSim = byPid !== undefined ? byPid : byAnc;
      if (!isFiniteUnitScore(candidateSim)) {
        if (!failedChecks.includes("PERSON_COUNT_MISMATCH_MISSING_MEMBER")) {
          pushFail("MISSING_CROSS_IDENTITY_SIMILARITY");
        }
        continue;
      }
      if (candidateSim > bestOtherSim) {
        bestOtherSim = candidateSim;
      }
    }
    for (const [otherKey, sim] of Object.entries(m.crossAnchorSimilarities)) {
      if (otherKey === slot.participantId || otherKey === slot.identityAnchorId) continue;
      if (!isFiniteUnitScore(sim)) {
        pushFail("INVALID_QUALITY_METRIC_INPUT");
        continue;
      }
      if (sim > bestOtherSim) {
        bestOtherSim = sim;
      }
    }

    const margin = m.selfAnchorSimilarity - bestOtherSim;
    if (margin < minCrossMargin) minCrossMargin = margin;
    if (m.faceBlendRatio > maxBlendObserved) maxBlendObserved = m.faceBlendRatio;
    if (m.faceOcclusionRatio > maxFaceOccObserved) maxFaceOccObserved = m.faceOcclusionRatio;

    // Swapped similar faces: either another participant's anchor scored >= self, or cross-identity margin is too narrow!
    if (bestOtherSim >= m.selfAnchorSimilarity || margin < B20_QUALITY_THRESHOLDS.minCrossIdentityMargin) {
      pushFail("PARTICIPANT_FACE_SWAP_DETECTED");
    }
    if (m.faceBlendRatio > B20_QUALITY_THRESHOLDS.maxFaceBlendRatio) {
      pushFail("PARTICIPANT_FACE_BLEND_DETECTED");
    }
    if (m.selfAnchorSimilarity < B20_QUALITY_THRESHOLDS.minSelfIdentitySimilarity) {
      pushFail("SLOT_IDENTITY_SIMILARITY_BELOW_THRESHOLD");
    }
    if (
      !slot.targetAges.includes(m.targetAgeYears) ||
      Math.abs(m.estimatedAgeYears - m.targetAgeYears) > B20_QUALITY_THRESHOLDS.maxAgeDeviationYears
    ) {
      pushFail("SLOT_TARGET_AGE_DRIFT_EXCEEDED");
    }
    if (
      m.faceOcclusionRatio > B20_QUALITY_THRESHOLDS.maxFaceOcclusionRatio ||
      m.bodyOcclusionRatio > B20_QUALITY_THRESHOLDS.maxBodyOcclusionRatio
    ) {
      pushFail("EXCESSIVE_OCCLUSION_DETECTED");
    }
  }

  // Axis 3: Hand interaction check
  if (
    input.anatomicalHandFusionDetected === true ||
    !isFiniteUnitScore(input.handInteractionScore) ||
    input.handInteractionScore < B20_QUALITY_THRESHOLDS.minHandInteractionScore
  ) {
    pushFail("HAND_INTERACTION_QUALITY_FAILED");
  }

  // Axis 4: Height & body proportion check
  if (
    input.relativeHeightOrderConsistent !== true ||
    !isFiniteUnitScore(input.heightProportionScore) ||
    input.heightProportionScore < B20_QUALITY_THRESHOLDS.minHeightProportionScore
  ) {
    pushFail("HEIGHT_PROPORTION_CONSISTENCY_FAILED");
  }

  // Axis 6: Relationship pose check (Axis 5 occlusion evaluated per-slot above)
  if (
    input.poseMatchesDeclaredRelationship !== true ||
    !isFiniteUnitScore(input.relationshipPoseScore) ||
    input.relationshipPoseScore < B20_QUALITY_THRESHOLDS.minRelationshipPoseScore
  ) {
    pushFail("RELATIONSHIP_POSE_MISMATCH");
  }

  // B15 foundational visual quality alignment
  if (
    !isFiniteUnitScore(input.b15ClarityScore) ||
    !isFiniteUnitScore(input.b15ArtifactsScore) ||
    !isFiniteUnitScore(input.b15AestheticScore) ||
    input.b15ClarityScore < B20_QUALITY_THRESHOLDS.minB15ClarityScore ||
    input.b15ArtifactsScore < B20_QUALITY_THRESHOLDS.minB15ArtifactsScore ||
    input.b15AestheticScore < B20_QUALITY_THRESHOLDS.minB15AestheticScore
  ) {
    pushFail("B15_VISUAL_QUALITY_BELOW_THRESHOLD");
  }

  const passed = failedChecks.length === 0;
  return Object.freeze({
    passed,
    decision: passed ? "passed" : "rejected",
    failedChecks: Object.freeze(failedChecks),
    primaryReasonCode: passed ? "MULTI_PERSON_QUALITY_PASSED" : failedChecks[0]!,
    expectedPersonCount: expectedCount,
    detectedPersonCount: Number.isInteger(input.detectedPersonCount) ? input.detectedPersonCount : 0,
    minCrossIdentityMarginObserved: Number(minCrossMargin.toFixed(4)),
    maxFaceBlendRatioObserved: Number(maxBlendObserved.toFixed(4)),
    maxFaceOcclusionObserved: Number(maxFaceOccObserved.toFixed(4)),
    summaryMetrics: Object.freeze({
      handInteractionScore: isFiniteUnitScore(input.handInteractionScore) ? input.handInteractionScore : 0,
      heightProportionScore: isFiniteUnitScore(input.heightProportionScore) ? input.heightProportionScore : 0,
      relationshipPoseScore: isFiniteUnitScore(input.relationshipPoseScore) ? input.relationshipPoseScore : 0,
      b15ClarityScore: isFiniteUnitScore(input.b15ClarityScore) ? input.b15ClarityScore : 0,
      b15ArtifactsScore: isFiniteUnitScore(input.b15ArtifactsScore) ? input.b15ArtifactsScore : 0,
      b15AestheticScore: isFiniteUnitScore(input.b15AestheticScore) ? input.b15AestheticScore : 0,
    }),
  });
}

// ============================================================================
// B20-R04: Single-Person Local Node Redo & Untouched-Member Immutability Verifier
// ============================================================================

export function buildAndVerifyB20SingleSlotLocalRedo(params: {
  readonly parentSlots: readonly B20ParticipantSlotRecord[];
  readonly targetSlotId: string;
  readonly updatedTargetAges?: readonly number[] | undefined;
  readonly updatedPoseTag?: B20PoseTag | undefined;
  readonly updatedWardrobeOrStylingNote?: string | undefined;
  readonly newSlotOutputSha256?: string | undefined;
  readonly withdrawnParticipantIds: ReadonlySet<string>;
}): {
  readonly redoneSlot: B20ParticipantSlotRecord;
  readonly nextSlots: readonly B20ParticipantSlotRecord[];
  readonly untouchedParticipantDigestsPreserved: true;
} {
  // B20-R04 & Constraint 3: Any member withdrawal blocks all derived local redo & new production!
  for (const s of params.parentSlots) {
    if (params.withdrawnParticipantIds.has(s.participantId)) {
      throw new DomainError(
        "CONSENT_WITHDRAWN",
        `B20-R04 & Constraint 3: Participant '${s.participantId}' has withdrawn authorization; derived local redo is prohibited`,
        { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN", participantId: s.participantId } },
      );
    }
  }

  const targetIdx = params.parentSlots.findIndex((s) => s.slotId === params.targetSlotId);
  if (targetIdx === -1) {
    throw new DomainError(
      "RESOURCE_NOT_FOUND",
      `Target slot '${params.targetSlotId}' was not found in parent scene`,
    );
  }

  const orig = params.parentSlots[targetIdx]!;
  let nextAges = orig.targetAges;
  if (params.updatedTargetAges !== undefined) {
    if (!Array.isArray(params.updatedTargetAges) || params.updatedTargetAges.length === 0 || params.updatedTargetAges.length > 8) {
      throw new DomainError("VALIDATION_FAILED", "updatedTargetAges must contain 1..8 integers 0..100");
    }
    const parsed: number[] = [];
    for (const a of params.updatedTargetAges) {
      const n = Number(a);
      if (!Number.isInteger(n) || n < 0 || n > 100) {
        throw new DomainError("VALIDATION_FAILED", "updatedTargetAges values must be integers 0..100");
      }
      parsed.push(n);
    }
    nextAges = Object.freeze(parsed);
  }

  const nextPose = params.updatedPoseTag ?? orig.poseTag;
  if (!(B20_POSE_TAGS as readonly string[]).includes(nextPose)) {
    throw new DomainError("VALIDATION_FAILED", "Invalid updatedPoseTag");
  }
  if (orig.isMinor && nextPose === "couple_romantic_embrace") {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B20 Constraint 1: Minor slot cannot use couple_romantic_embrace",
      { httpStatus: 422, details: { reasonCode: "INAPPROPRIATE_INTIMATE_RELATIONSHIP_FORBIDDEN" } },
    );
  }

  const nextNote =
    params.updatedWardrobeOrStylingNote === undefined
      ? orig.wardrobeOrStylingNote
      : requireB20SafeText(params.updatedWardrobeOrStylingNote, "updatedWardrobeOrStylingNote", 240);

  const computedDigest =
    params.newSlotOutputSha256 !== undefined
      ? requireB20Sha256Hex(params.newSlotOutputSha256, "newSlotOutputSha256")
      : b20Sha256({
          redoOf: orig.slotOutputSha256,
          slotId: orig.slotId,
          participantId: orig.participantId,
          identityAnchorDigestSha256: orig.identityAnchorDigestSha256,
          targetAges: nextAges,
          poseTag: nextPose,
          wardrobeOrStylingNote: nextNote,
        });

  const redoneSlot: B20ParticipantSlotRecord = Object.freeze({
    ...orig,
    targetAges: nextAges,
    poseTag: nextPose,
    wardrobeOrStylingNote: nextNote,
    slotOutputSha256: computedDigest,
  });

  const nextSlots = params.parentSlots.map((slot, i) => (i === targetIdx ? redoneSlot : slot));

  // Deterministic self-audit: prove EVERY untouched slot preserved byte-identical digest, anchor, & box!
  for (let i = 0; i < params.parentSlots.length; i += 1) {
    if (i === targetIdx) continue;
    const before = params.parentSlots[i]!;
    const after = nextSlots[i]!;
    if (
      before.participantId !== after.participantId ||
      before.identityAnchorId !== after.identityAnchorId ||
      before.identityAnchorDigestSha256 !== after.identityAnchorDigestSha256 ||
      before.slotOutputSha256 !== after.slotOutputSha256 ||
      b20CanonicalJson(before.outputSlotBox) !== b20CanonicalJson(after.outputSlotBox) ||
      b20CanonicalJson(before.targetAges) !== b20CanonicalJson(after.targetAges)
    ) {
      throw new DomainError(
        "INTERNAL_ERROR",
        "B20-R04 violation: Untouched family member slot was altered during single-person local redo",
      );
    }
  }

  return Object.freeze({
    redoneSlot,
    nextSlots: Object.freeze(nextSlots),
    untouchedParticipantDigestsPreserved: true,
  });
}

// ============================================================================
// B20-R05: Channel Template Composition/Brand Lock & Public Showcase Sample Consent Gate
// ============================================================================

export function validateB20ChannelTemplateCompliance(params: {
  readonly template: B20ChannelTemplateSpec;
  readonly archetype: B20SceneArchetype;
  readonly participantCount: number;
  readonly requestedCompositionPresetId: string | null;
  readonly requestedBrandWatermarkId: string | null;
  readonly requestedAutoPublicShowcase?: boolean | undefined;
}): {
  readonly effectiveCompositionPresetId: string;
  readonly effectiveBrandWatermarkId: string;
} {
  const { template } = params;
  if (!template.allowedArchetypes.includes(params.archetype)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Archetype '${params.archetype}' is not supported by channel template '${template.templateId}'`,
      { details: { reasonCode: "CHANNEL_TEMPLATE_ARCHETYPE_NOT_ALLOWED" } },
    );
  }
  if (
    params.participantCount < template.minParticipants ||
    params.participantCount > template.maxParticipants
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Channel template '${template.templateId}' requires ${template.minParticipants}..${template.maxParticipants} participants`,
      { details: { reasonCode: "CHANNEL_TEMPLATE_PARTICIPANT_COUNT_OUT_OF_RANGE" } },
    );
  }
  if (
    template.lockComposition &&
    params.requestedCompositionPresetId !== null &&
    params.requestedCompositionPresetId !== template.compositionPresetId
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `B20-R05: Channel template '${template.templateId}' locks composition layout '${template.compositionPresetId}'`,
      { details: { reasonCode: "CHANNEL_TEMPLATE_COMPOSITION_LOCKED" } },
    );
  }
  if (
    template.lockBrandWatermark &&
    params.requestedBrandWatermarkId !== null &&
    params.requestedBrandWatermarkId !== template.brandWatermarkId
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `B20-R05: Channel template '${template.templateId}' locks brand watermark '${template.brandWatermarkId}'`,
      { details: { reasonCode: "CHANNEL_TEMPLATE_BRAND_LOCKED" } },
    );
  }
  if (params.requestedAutoPublicShowcase === true) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "B20-R05: Channel templates cannot automatically convert customer photos into public showcase samples; separate explicit per-participant showcase authorization is required",
      { details: { reasonCode: "CHANNEL_TEMPLATE_UNAUTHORIZED_SHOWCASE_FORBIDDEN" } },
    );
  }

  return Object.freeze({
    effectiveCompositionPresetId:
      params.requestedCompositionPresetId ?? template.compositionPresetId,
    effectiveBrandWatermarkId:
      params.requestedBrandWatermarkId ?? template.brandWatermarkId,
  });
}

export function evaluateB20PublicShowcaseEligibility(params: {
  readonly slots: readonly B20ParticipantSlotRecord[];
  readonly qualityPassed: boolean;
  readonly withdrawnParticipantIds: ReadonlySet<string>;
  readonly showcaseConsentedParticipantIds: ReadonlySet<string>;
}): void {
  if (!params.qualityPassed) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Only multi-person scenes that passed the B20 6-axis quality gate can be published",
      { httpStatus: 422, details: { reasonCode: "QUALITY_GATE_NOT_PASSED" } },
    );
  }
  for (const s of params.slots) {
    if (s.isMinor) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `B20-R05 & B21: Minor participant '${s.participantId}' can never be published as a public channel showcase sample`,
        { details: { reasonCode: "MINOR_PUBLIC_SHOWCASE_FORBIDDEN", participantId: s.participantId } },
      );
    }
    if (params.withdrawnParticipantIds.has(s.participantId)) {
      throw new DomainError(
        "CONSENT_WITHDRAWN",
        `Participant '${s.participantId}' withdrew scene authorization`,
        { details: { reasonCode: "SCENE_MEMBER_WITHDRAWN_FROZEN", participantId: s.participantId } },
      );
    }
    if (!params.showcaseConsentedParticipantIds.has(s.participantId)) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        `B20-R05: Separate explicit public_showcase authorization is missing for participant '${s.participantId}'`,
        {
          httpStatus: 403,
          details: {
            reasonCode: "PUBLIC_SHOWCASE_PER_PERSON_CONSENT_REQUIRED",
            missingParticipantId: s.participantId,
          },
        },
      );
    }
  }
}
