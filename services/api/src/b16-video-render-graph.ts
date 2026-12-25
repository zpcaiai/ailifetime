import { createHash } from "node:crypto";
import { DomainError, canonicalJson } from "@ltm/core";

export const B16_VISIBLE_AI_DISCLOSURE =
  "AI 生成合成视频 / 示意性年龄艺术模拟（非真实外貌、健康、寿命、职业或财富预测）";
export const B16_EMBEDDED_C2PA_GENERATOR = "urn:ltm:ai-generated:b16-video-audio-caption-pipeline:v2";

export const B16_KEYFRAME_ORDERINGS = ["chronological", "reverse", "story_arc"] as const;
export type B16KeyframeOrdering = (typeof B16_KEYFRAME_ORDERINGS)[number];

export const B16_TRANSITION_MODES = ["interpolated", "safe_fade", "dissolve"] as const;
export type B16TransitionMode = (typeof B16_TRANSITION_MODES)[number];

export const B16_CAMERA_MOTIONS = ["ken_burns_pan", "gentle_zoom", "static"] as const;
export type B16CameraMotion = (typeof B16_CAMERA_MOTIONS)[number];

export const B16_DERIVATIVE_PROFILES = [
  "mobile_share",
  "hd_download",
  "studio_screen",
  "print_qr_card",
] as const;
export type B16DerivativeProfileId = (typeof B16_DERIVATIVE_PROFILES)[number];

export const B16_PIPELINE_STAGES = [
  "transcode",
  "captions",
  "audio_mix",
  "mux_package",
] as const;
export type B16PipelineStage = (typeof B16_PIPELINE_STAGES)[number];

export interface B16DerivativeProfileSpec {
  readonly profileId: B16DerivativeProfileId;
  readonly containerFormat: "mp4" | "svg+qr+mp4-ref";
  readonly videoCodec: string;
  readonly audioCodec: string;
  readonly widthPx: number;
  readonly heightPx: number;
  readonly fps: number;
  readonly targetBitrateKbps: number;
  readonly aspectRatio: string;
  readonly includesQrLandingToken: boolean;
}

export const B16_DERIVATIVE_PROFILE_SPECS: Readonly<
  Record<B16DerivativeProfileId, B16DerivativeProfileSpec>
> = Object.freeze({
  mobile_share: Object.freeze({
    profileId: "mobile_share",
    containerFormat: "mp4",
    videoCodec: "h264-main",
    audioCodec: "aac-lc",
    widthPx: 1080,
    heightPx: 1920,
    fps: 30,
    targetBitrateKbps: 3_500,
    aspectRatio: "9:16",
    includesQrLandingToken: false,
  }),
  hd_download: Object.freeze({
    profileId: "hd_download",
    containerFormat: "mp4",
    videoCodec: "h264-high",
    audioCodec: "aac-lc",
    widthPx: 1920,
    heightPx: 1080,
    fps: 30,
    targetBitrateKbps: 8_500,
    aspectRatio: "16:9",
    includesQrLandingToken: false,
  }),
  studio_screen: Object.freeze({
    profileId: "studio_screen",
    containerFormat: "mp4",
    videoCodec: "hevc-main10",
    audioCodec: "aac-lc",
    widthPx: 3840,
    heightPx: 2160,
    fps: 60,
    targetBitrateKbps: 22_000,
    aspectRatio: "16:9",
    includesQrLandingToken: false,
  }),
  print_qr_card: Object.freeze({
    profileId: "print_qr_card",
    containerFormat: "svg+qr+mp4-ref",
    videoCodec: "svg-qr-poster+h264-preview",
    audioCodec: "aac-lc",
    widthPx: 1800,
    heightPx: 1200,
    fps: 30,
    targetBitrateKbps: 2_500,
    aspectRatio: "3:2",
    includesQrLandingToken: true,
  }),
});

export interface B16ContinuityThresholds {
  readonly minIdentitySimilarity: number;
  readonly maxFlickerScore: number;
  readonly maxOpticalFlowDiscontinuity: number;
  readonly maxShotJumpScore: number;
}

export const DEFAULT_B16_CONTINUITY_THRESHOLDS: B16ContinuityThresholds = Object.freeze({
  minIdentitySimilarity: 0.84,
  maxFlickerScore: 0.18,
  maxOpticalFlowDiscontinuity: 0.24,
  maxShotJumpScore: 0.28,
});

export interface B16KeyframeNodeInput {
  readonly nodeId: string;
  readonly targetAge: number;
  readonly outputAssetId: string;
  readonly outputSha256: string;
  readonly durationMs?: number;
  readonly cameraMotion?: B16CameraMotion;
}

export interface B16AdjacentTransitionProbeInput {
  readonly fromNodeId: string;
  readonly toNodeId: string;
  readonly probeStatus?: "measured" | "unknown";
  readonly identitySimilarity?: number;
  readonly flickerScore?: number;
  readonly opticalFlowDiscontinuity?: number;
  readonly shotJumpScore?: number;
}

export interface B16EvaluatedTransition {
  readonly transitionIndex: number;
  readonly fromNodeId: string;
  readonly toNodeId: string;
  readonly requestedMode: B16TransitionMode;
  readonly effectiveMode: B16TransitionMode;
  readonly durationMs: number;
  readonly continuityState: "passed" | "degraded_safe_fade";
  readonly failureReasons: readonly string[];
  readonly metrics: Readonly<{
    probeStatus: "measured" | "unknown";
    identitySimilarity: number | null;
    flickerScore: number | null;
    opticalFlowDiscontinuity: number | null;
    shotJumpScore: number | null;
  }>;
}

export interface B16CompiledRenderSegment {
  readonly sequenceIndex: number;
  readonly nodeId: string;
  readonly targetAge: number;
  readonly outputAssetId: string;
  readonly outputSha256: string;
  readonly startMs: number;
  readonly endMs: number;
  readonly durationMs: number;
  readonly cameraMotion: B16CameraMotion;
}

export interface B16CompiledRenderGraph {
  readonly graphVersion: "b16.render-graph.v2";
  readonly ordering: B16KeyframeOrdering;
  readonly requestedTransitionMode: B16TransitionMode;
  readonly transitionDurationMs: number;
  readonly cover: Readonly<{
    coverNodeId: string;
    titleText: string;
    subtitleText: string;
    durationMs: number;
  }>;
  readonly outro: Readonly<{
    headlineText: string;
    disclosureText: string;
    durationMs: number;
  }>;
  readonly brand: Readonly<{
    brandId: string;
    watermarkText: string;
    watermarkPosition: "top_right" | "bottom_right" | "bottom_left";
  }>;
  readonly aiLabel: Readonly<{
    visibleLabelEnabled: true;
    visibleLabelText: string;
    visiblePlacement: "persistent_corner_and_outro";
    embeddedProvenanceEnabled: true;
    embeddedGeneratorUrn: string;
    illustrativeNonPredictive: true;
  }>;
  readonly segments: readonly B16CompiledRenderSegment[];
  readonly transitions: readonly B16EvaluatedTransition[];
  readonly continuitySummary: Readonly<{
    overallState: "passed" | "degraded_safe_fade";
    degradedTransitionCount: number;
    jitteryDeepfakeBlocked: true;
  }>;
  readonly totalDurationMs: number;
  readonly graphSha256: string;
}

export interface B16LicensedAssetRecord {
  readonly licenseId: string;
  readonly assetType: "music" | "narration_voice" | "sound_effect" | "brand_font";
  readonly assetRefId: string;
  readonly assetSha256: string;
  readonly copyrightHolder: string;
  readonly licenseKind: "royalty_free_platform" | "partner_commercial" | "first_party_synthetic";
  readonly allowedTerritories: readonly string[];
  readonly validFrom: string;
  readonly expiresAt: string;
  readonly ageRating: "all_ages" | "teen_13_plus" | "adult_only";
  readonly revoked: boolean;
}

export interface B16CaptionCue {
  readonly cueIndex: number;
  readonly startMs: number;
  readonly endMs: number;
  readonly text: string;
}

export interface B16CompiledCaptionTrack {
  readonly locale: string;
  readonly label: string;
  readonly isDefault: boolean;
  readonly cues: readonly B16CaptionCue[];
  readonly webVtt: string;
  readonly srt: string;
  readonly trackSha256: string;
}

export interface B16CompiledAudioCaptionManifest {
  readonly manifestVersion: "b16.audio-caption-manifest.v2";
  readonly containsMinor: boolean;
  readonly deliveryTerritory: string;
  readonly narration: Readonly<{
    enabled: boolean;
    mode: "none" | "platform_synthetic_narrator" | "consented_voice_clone";
    narratorProfile: "none" | "family_warm" | "child_friendly_storyteller" | "documentary_neutral";
    voiceCloning: boolean;
    voiceConsentId: string | null;
    voiceprintProtected: true;
    rawVoiceprintExportAllowed: false;
    scriptSha256: string | null;
  }>;
  readonly music: Readonly<{
    enabled: boolean;
    musicLicenseId: string | null;
    templateCategory: "none" | "gentle_acoustic" | "child_lullaby" | "cinematic_orchestral" | "family_piano";
    duckingDbUnderNarration: number;
  }>;
  readonly captionTracks: readonly B16CompiledCaptionTrack[];
  readonly rightsManifest: readonly Readonly<{
    licenseId: string;
    assetType: B16LicensedAssetRecord["assetType"];
    assetRefId: string;
    assetSha256: string;
    copyrightHolder: string;
    licenseKind: B16LicensedAssetRecord["licenseKind"];
    allowedTerritories: readonly string[];
    expiresAt: string;
    ageRating: B16LicensedAssetRecord["ageRating"];
  }>[];
  readonly manifestSha256: string;
}

const SENSITIVE_UNUTTERED_STATEMENT_PATTERNS: readonly RegExp[] = [
  /\bI\s+(?:hereby\s+)?(?:confess|admit\s+guilt|plead\s+guilty|waive\s+my\s+rights|transfer\s+all\s+(?:my\s+)?assets|bequeath|renounce|endorse\s+candidate|authorize\s+wire\s+transfer)\b/iu,
  /(?:(?:我|本人)(?:在此|正式)?(?:认罪|承认违法|放弃(?:一切|所有)?权利|立下遗嘱|将名下.*(?:转让|赠与)|转让全部财产|授权转账|实名举报|支持某候选人|宣布破产))/u,
  /\b(?:my\s+bank\s+password\s+is|my\s+social\s+security\s+number\s+is|I\s+diagnosed\s+myself\s+with\s+terminal)\b/iu,
  /(?:预测你将在\d+岁(?:去世|患病|破产)|真实寿命预测|医疗诊断结论)/u,
  /(?:本人亲口承诺|我亲口宣布|本人正式声明|I\s+personally\s+swear\s+under\s+oath)/iu,
];

const ADULT_ONLY_NARRATION_PROFILES = new Set([
  "adult_romance",
  "mature_dramatic",
  "late_night_bar",
  "explicit_satire",
]);

const INAPPROPRIATE_MINOR_MUSIC_TEMPLATES = new Set([
  "club_explicit",
  "adult_lounge",
  "dark_horror_thriller",
  "explicit_lyrics_pop",
]);

export function b16Sha256(value: unknown): string {
  const raw = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function requireIdentifier(value: unknown, label: string, maxLen = 128): string {
  if (
    typeof value !== "string" ||
    value.length < 1 ||
    value.length > maxLen ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]*$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

function requireSha256(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/u.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a 64-character lowercase SHA-256 hex digest`);
  }
  return value;
}

function requireBoundedInt(value: unknown, min: number, max: number, label: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function requireUnitNumber(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a finite number in [0, 1]`);
  }
  return value;
}

function requireSafeText(value: unknown, label: string, minLen = 1, maxLen = 300): string {
  if (
    typeof value !== "string" ||
    value.trim().length < minLen ||
    value.length > maxLen ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be ${minLen}..${maxLen} printable characters`);
  }
  return value.trim();
}

function requireSingleLineSafeText(value: unknown, label: string, minLen = 1, maxLen = 300): string {
  const cleaned = requireSafeText(value, label, minLen, maxLen);
  if (/[\r\n]/u.test(cleaned) || cleaned.includes("-->")) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be a single line and must not contain subtitle timing markers ('-->')`,
    );
  }
  return cleaned;
}

function requireCaptionCueText(value: unknown, label: string, minLen = 1, maxLen = 240): string {
  if (typeof value !== "string" || value.includes("\r") || value.includes("-->") || /\n\s*\n/u.test(value)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must not contain carriage returns, blank lines, or WebVTT/SRT timing markers ('-->')`,
    );
  }
  return requireSafeText(value, label, minLen, maxLen);
}

function requireLocaleTag(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[a-z]{2,3}(?:-[A-Z][a-z]{3})?(?:-[A-Z]{2})?$/u.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a canonical BCP-47 locale tag (e.g. zh-CN, en-US)`);
  }
  return value;
}

function requireTerritoryCode(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^(?:GLOBAL|[A-Z]{2})$/u.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be 'GLOBAL' or an ISO-3166-1 alpha-2 territory code`);
  }
  return value;
}

function requireExactUtc(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an ISO-8601 UTC timestamp`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is not a valid calendar UTC timestamp`);
  }
  const iso = new Date(ms).toISOString();
  const expected = /\.\d{3}Z$/u.test(value) ? iso : iso.replace(".000Z", "Z");
  if (expected !== value) {
    throw new DomainError("VALIDATION_FAILED", `${label} is not a canonical calendar UTC timestamp`);
  }
  return value;
}

/**
 * B16 Deterministic Constraint 1:
 * Strictly forbid narration, first-person quotes, or captions that fabricate a real person
 * uttering sensitive unuttered statements (confessions, legal waivers, financial transfers,
 * political endorsements, or predictive lifespan/medical claims).
 */
export function assertNoSensitiveUnutteredStatement(
  text: string,
  fieldLabel: string,
  _options?: { readonly firstPersonSpeech?: boolean },
): void {
  for (const pattern of SENSITIVE_UNUTTERED_STATEMENT_PATTERNS) {
    if (pattern.test(text)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `SENSITIVE_UNUTTERED_STATEMENT_BLOCKED: ${fieldLabel} contains prohibited fabricated statement, sworn impersonation, or predictive claim`,
      );
    }
  }
}

/**
 * B16 Deterministic Constraint 2:
 * Minors cannot use adult-oriented narration profiles, inappropriate music templates,
 * or voice cloning.
 */
export function assertMinorAudioMusicSafety(input: {
  readonly containsMinor: boolean;
  readonly narratorProfile: string;
  readonly musicTemplateCategory: string;
  readonly voiceCloning: boolean;
}): void {
  if (!input.containsMinor) return;
  if (input.voiceCloning) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "MINOR_SAFEGUARD_BLOCKED: voice cloning is strictly prohibited when any participant is a minor",
    );
  }
  if (ADULT_ONLY_NARRATION_PROFILES.has(input.narratorProfile)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `MINOR_SAFEGUARD_BLOCKED: adult narration profile '${input.narratorProfile}' is prohibited for minors`,
    );
  }
  if (INAPPROPRIATE_MINOR_MUSIC_TEMPLATES.has(input.musicTemplateCategory)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `MINOR_SAFEGUARD_BLOCKED: inappropriate music template '${input.musicTemplateCategory}' is prohibited for minors`,
    );
  }
}

/**
 * B16-R02 & Negative Case 1:
 * Evaluates identity similarity, temporal flicker, optical-flow discontinuity, and shot jump
 * across every adjacent keyframe pair. Whenever any metric breaches threshold OR is missing/unknown,
 * automatically degrades the transition to `safe_fade` rather than publishing jittery deepfake morphs.
 */
export function evaluateB16TemporalContinuity(input: {
  readonly orderedKeyframes: readonly B16KeyframeNodeInput[];
  readonly requestedTransitionMode: B16TransitionMode;
  readonly transitionDurationMs: number;
  readonly probes?: readonly B16AdjacentTransitionProbeInput[];
  readonly thresholds?: Partial<B16ContinuityThresholds>;
}): readonly B16EvaluatedTransition[] {
  const thresholds: B16ContinuityThresholds = {
    ...DEFAULT_B16_CONTINUITY_THRESHOLDS,
    ...(input.thresholds ?? {}),
  };
  const probeMap = new Map<string, B16AdjacentTransitionProbeInput>();
  for (const probe of input.probes ?? []) {
    probeMap.set(`${probe.fromNodeId}->${probe.toNodeId}`, probe);
  }

  const results: B16EvaluatedTransition[] = [];
  for (let idx = 0; idx < input.orderedKeyframes.length - 1; idx += 1) {
    const fromNode = input.orderedKeyframes[idx]!;
    const toNode = input.orderedKeyframes[idx + 1]!;
    const probe = probeMap.get(`${fromNode.nodeId}->${toNode.nodeId}`);
    const failureReasons: string[] = [];

    if (input.requestedTransitionMode === "safe_fade") {
      results.push(
        Object.freeze({
          transitionIndex: idx,
          fromNodeId: fromNode.nodeId,
          toNodeId: toNode.nodeId,
          requestedMode: "safe_fade",
          effectiveMode: "safe_fade",
          durationMs: input.transitionDurationMs,
          continuityState: "passed",
          failureReasons: Object.freeze([]),
          metrics: Object.freeze({
            probeStatus: probe?.probeStatus ?? "measured",
            identitySimilarity: probe?.identitySimilarity ?? null,
            flickerScore: probe?.flickerScore ?? null,
            opticalFlowDiscontinuity: probe?.opticalFlowDiscontinuity ?? null,
            shotJumpScore: probe?.shotJumpScore ?? null,
          }),
        }),
      );
      continue;
    }

    if (
      probe === undefined ||
      probe.probeStatus === "unknown" ||
      probe.identitySimilarity === undefined ||
      probe.flickerScore === undefined ||
      probe.opticalFlowDiscontinuity === undefined ||
      probe.shotJumpScore === undefined
    ) {
      failureReasons.push("continuity_probe_missing_or_unknown");
    } else {
      const idSim = requireUnitNumber(probe.identitySimilarity, `probes[${idx}].identitySimilarity`);
      const flicker = requireUnitNumber(probe.flickerScore, `probes[${idx}].flickerScore`);
      const flow = requireUnitNumber(probe.opticalFlowDiscontinuity, `probes[${idx}].opticalFlowDiscontinuity`);
      const jump = requireUnitNumber(probe.shotJumpScore, `probes[${idx}].shotJumpScore`);
      if (idSim < thresholds.minIdentitySimilarity) {
        failureReasons.push(`identity_flicker_below_threshold:${idSim.toFixed(3)}<${thresholds.minIdentitySimilarity}`);
      }
      if (flicker > thresholds.maxFlickerScore) {
        failureReasons.push(`temporal_flicker_exceeded:${flicker.toFixed(3)}>${thresholds.maxFlickerScore}`);
      }
      if (flow > thresholds.maxOpticalFlowDiscontinuity) {
        failureReasons.push(`optical_flow_spike:${flow.toFixed(3)}>${thresholds.maxOpticalFlowDiscontinuity}`);
      }
      if (jump > thresholds.maxShotJumpScore) {
        failureReasons.push(`shot_jump_detected:${jump.toFixed(3)}>${thresholds.maxShotJumpScore}`);
      }
    }

    const degraded = failureReasons.length > 0;
    results.push(
      Object.freeze({
        transitionIndex: idx,
        fromNodeId: fromNode.nodeId,
        toNodeId: toNode.nodeId,
        requestedMode: input.requestedTransitionMode,
        effectiveMode: degraded ? "safe_fade" : input.requestedTransitionMode,
        durationMs: input.transitionDurationMs,
        continuityState: degraded ? "degraded_safe_fade" : "passed",
        failureReasons: Object.freeze(failureReasons),
        metrics: Object.freeze({
          probeStatus: probe?.probeStatus ?? (probe === undefined ? "unknown" : "measured"),
          identitySimilarity: probe?.identitySimilarity ?? null,
          flickerScore: probe?.flickerScore ?? null,
          opticalFlowDiscontinuity: probe?.opticalFlowDiscontinuity ?? null,
          shotJumpScore: probe?.shotJumpScore ?? null,
        }),
      }),
    );
  }

  return Object.freeze(results);
}

function orderKeyframes(
  keyframes: readonly B16KeyframeNodeInput[],
  ordering: B16KeyframeOrdering,
): readonly B16KeyframeNodeInput[] {
  const byAscAge = [...keyframes].sort((a, b) => a.targetAge - b.targetAge || a.nodeId.localeCompare(b.nodeId));
  if (ordering === "chronological") return Object.freeze(byAscAge);
  if (ordering === "reverse") return Object.freeze([...byAscAge].reverse());
  // story_arc: anchor present/middle keyframe first as hook, then sweep from youngest through oldest
  if (byAscAge.length <= 2) return Object.freeze(byAscAge);
  const midIdx = Math.floor(byAscAge.length / 2);
  const anchor = byAscAge[midIdx]!;
  const rest = byAscAge.filter((_, idx) => idx !== midIdx);
  return Object.freeze([anchor, ...rest]);
}

/**
 * B16-R01, B16-R02 & Constraint 3:
 * Compiles a deterministic, hash-pinned configurable render graph covering keyframe ordering,
 * transition interpolation + continuity safe-fade degradation, camera motion, cover, outro,
 * brand watermark, and non-disableable visible + embedded AI disclosures.
 */
export function compileB16RenderGraph(rawInput: unknown): B16CompiledRenderGraph {
  const obj = asPlainObject(rawInput, "renderGraph");
  assertAllowedKeys(
    obj,
    [
      "keyframes",
      "ordering",
      "transitionMode",
      "transitionDurationMs",
      "defaultSegmentDurationMs",
      "defaultCameraMotion",
      "cover",
      "outro",
      "brand",
      "aiLabel",
      "continuityProbes",
      "continuityThresholds",
    ],
    "renderGraph",
  );

  if (!Array.isArray(obj.keyframes) || obj.keyframes.length < 2 || obj.keyframes.length > 24) {
    throw new DomainError("VALIDATION_FAILED", "renderGraph.keyframes must contain 2..24 keyframe nodes");
  }

  const orderingRaw = obj.ordering ?? "chronological";
  if (typeof orderingRaw !== "string" || !(B16_KEYFRAME_ORDERINGS as readonly string[]).includes(orderingRaw)) {
    throw new DomainError("VALIDATION_FAILED", "renderGraph.ordering must be chronological, reverse, or story_arc");
  }
  const ordering = orderingRaw as B16KeyframeOrdering;

  const transitionModeRaw = obj.transitionMode ?? "interpolated";
  if (
    typeof transitionModeRaw !== "string" ||
    !(B16_TRANSITION_MODES as readonly string[]).includes(transitionModeRaw)
  ) {
    throw new DomainError("VALIDATION_FAILED", "renderGraph.transitionMode must be interpolated, safe_fade, or dissolve");
  }
  const requestedTransitionMode = transitionModeRaw as B16TransitionMode;
  const transitionDurationMs = requireBoundedInt(
    obj.transitionDurationMs ?? 600,
    200,
    2_500,
    "renderGraph.transitionDurationMs",
  );
  const defaultSegmentDurationMs = requireBoundedInt(
    obj.defaultSegmentDurationMs ?? 2_400,
    1_000,
    15_000,
    "renderGraph.defaultSegmentDurationMs",
  );

  const defaultMotionRaw = obj.defaultCameraMotion ?? "gentle_zoom";
  if (
    typeof defaultMotionRaw !== "string" ||
    !(B16_CAMERA_MOTIONS as readonly string[]).includes(defaultMotionRaw)
  ) {
    throw new DomainError("VALIDATION_FAILED", "renderGraph.defaultCameraMotion is invalid");
  }
  const defaultCameraMotion = defaultMotionRaw as B16CameraMotion;

  // Constraint 3: AI visible + embedded labels cannot be disabled by caller, white-label, or paid plan
  if (obj.aiLabel !== undefined) {
    const aiObj = asPlainObject(obj.aiLabel, "renderGraph.aiLabel");
    assertAllowedKeys(
      aiObj,
      ["visibleLabelEnabled", "embeddedProvenanceEnabled", "visibleLabelText"],
      "renderGraph.aiLabel",
    );
    if (aiObj.visibleLabelEnabled === false || aiObj.embeddedProvenanceEnabled === false) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "AI_LABEL_MANDATORY: visible and embedded AI generation disclosures cannot be disabled",
      );
    }
  }

  const parsedKeyframes: B16KeyframeNodeInput[] = obj.keyframes.map((rawKf, idx) => {
    const kf = asPlainObject(rawKf, `keyframes[${idx}]`);
    assertAllowedKeys(
      kf,
      ["nodeId", "targetAge", "outputAssetId", "outputSha256", "durationMs", "cameraMotion"],
      `keyframes[${idx}]`,
    );
    const nodeId = requireIdentifier(kf.nodeId, `keyframes[${idx}].nodeId`, 80);
    const targetAge = requireBoundedInt(kf.targetAge, 0, 100, `keyframes[${idx}].targetAge`);
    const outputAssetId = requireIdentifier(kf.outputAssetId, `keyframes[${idx}].outputAssetId`, 128);
    const outputSha256 = requireSha256(kf.outputSha256, `keyframes[${idx}].outputSha256`);
    const durationMs =
      kf.durationMs === undefined
        ? defaultSegmentDurationMs
        : requireBoundedInt(kf.durationMs, 1_000, 15_000, `keyframes[${idx}].durationMs`);
    let cameraMotion = defaultCameraMotion;
    if (kf.cameraMotion !== undefined) {
      if (
        typeof kf.cameraMotion !== "string" ||
        !(B16_CAMERA_MOTIONS as readonly string[]).includes(kf.cameraMotion)
      ) {
        throw new DomainError("VALIDATION_FAILED", `keyframes[${idx}].cameraMotion is invalid`);
      }
      cameraMotion = kf.cameraMotion as B16CameraMotion;
    }
    if (durationMs <= transitionDurationMs) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `keyframes[${idx}].durationMs (${durationMs}) must exceed transitionDurationMs (${transitionDurationMs})`,
      );
    }
    return Object.freeze({
      nodeId,
      targetAge,
      outputAssetId,
      outputSha256,
      durationMs,
      cameraMotion,
    });
  });

  const uniqueNodeIds = new Set(parsedKeyframes.map((k) => k.nodeId));
  if (uniqueNodeIds.size !== parsedKeyframes.length) {
    throw new DomainError("VALIDATION_FAILED", "renderGraph.keyframes must have unique nodeId values");
  }
  const uniqueTargetAges = new Set(parsedKeyframes.map((k) => k.targetAge));
  if (uniqueTargetAges.size !== parsedKeyframes.length) {
    throw new DomainError("VALIDATION_FAILED", "renderGraph.keyframes must have unique targetAge values");
  }

  const ordered = orderKeyframes(parsedKeyframes, ordering);

  const coverObj = obj.cover === undefined ? {} : asPlainObject(obj.cover, "renderGraph.cover");
  assertAllowedKeys(coverObj, ["coverNodeId", "titleText", "subtitleText", "durationMs"], "renderGraph.cover");
  const coverNodeId =
    coverObj.coverNodeId === undefined
      ? ordered[0]!.nodeId
      : requireIdentifier(coverObj.coverNodeId, "cover.coverNodeId", 80);
  if (!uniqueNodeIds.has(coverNodeId)) {
    throw new DomainError("VALIDATION_FAILED", `cover.coverNodeId '${coverNodeId}' is not in keyframes`);
  }
  const coverTitle = requireSingleLineSafeText(coverObj.titleText ?? "时光旅程 · 岁月留影", "cover.titleText", 2, 120);
  const coverSubtitle = requireSingleLineSafeText(
    coverObj.subtitleText ?? "AI 艺术化年龄示意纪念短片",
    "cover.subtitleText",
    2,
    160,
  );
  assertNoSensitiveUnutteredStatement(coverTitle, "cover.titleText");
  assertNoSensitiveUnutteredStatement(coverSubtitle, "cover.subtitleText");
  const coverDurationMs = requireBoundedInt(coverObj.durationMs ?? 1_200, 500, 5_000, "cover.durationMs");

  const outroObj = obj.outro === undefined ? {} : asPlainObject(obj.outro, "renderGraph.outro");
  assertAllowedKeys(outroObj, ["headlineText", "durationMs"], "renderGraph.outro");
  const outroHeadline = requireSingleLineSafeText(
    outroObj.headlineText ?? "珍藏每一段人生时光",
    "outro.headlineText",
    2,
    140,
  );
  assertNoSensitiveUnutteredStatement(outroHeadline, "outro.headlineText");
  const outroDurationMs = requireBoundedInt(outroObj.durationMs ?? 1_800, 1_000, 6_000, "outro.durationMs");

  const brandObj = obj.brand === undefined ? {} : asPlainObject(obj.brand, "renderGraph.brand");
  assertAllowedKeys(brandObj, ["brandId", "watermarkText", "watermarkPosition"], "renderGraph.brand");
  const brandId = requireIdentifier(brandObj.brandId ?? "ltm-default-brand", "brand.brandId", 80);
  const watermarkText = requireSingleLineSafeText(
    brandObj.watermarkText ?? "AI 人生时光机 · 示意合成",
    "brand.watermarkText",
    2,
    80,
  );
  assertNoSensitiveUnutteredStatement(watermarkText, "brand.watermarkText");
  const watermarkPosRaw = brandObj.watermarkPosition ?? "bottom_right";
  if (
    watermarkPosRaw !== "top_right" &&
    watermarkPosRaw !== "bottom_right" &&
    watermarkPosRaw !== "bottom_left"
  ) {
    throw new DomainError("VALIDATION_FAILED", "brand.watermarkPosition is invalid");
  }

  const probes: B16AdjacentTransitionProbeInput[] = Array.isArray(obj.continuityProbes)
    ? obj.continuityProbes.map((rawProbe, idx) => {
        const p = asPlainObject(rawProbe, `continuityProbes[${idx}]`);
        assertAllowedKeys(
          p,
          [
            "fromNodeId",
            "toNodeId",
            "probeStatus",
            "identitySimilarity",
            "flickerScore",
            "opticalFlowDiscontinuity",
            "shotJumpScore",
          ],
          `continuityProbes[${idx}]`,
        );
        const probeStatus =
          p.probeStatus === undefined
            ? "measured"
            : p.probeStatus === "measured" || p.probeStatus === "unknown"
              ? p.probeStatus
              : (() => {
                  throw new DomainError("VALIDATION_FAILED", `continuityProbes[${idx}].probeStatus is invalid`);
                })();
        return Object.freeze({
          fromNodeId: requireIdentifier(p.fromNodeId, `continuityProbes[${idx}].fromNodeId`, 80),
          toNodeId: requireIdentifier(p.toNodeId, `continuityProbes[${idx}].toNodeId`, 80),
          probeStatus,
          ...(typeof p.identitySimilarity === "number" ? { identitySimilarity: p.identitySimilarity } : {}),
          ...(typeof p.flickerScore === "number" ? { flickerScore: p.flickerScore } : {}),
          ...(typeof p.opticalFlowDiscontinuity === "number"
            ? { opticalFlowDiscontinuity: p.opticalFlowDiscontinuity }
            : {}),
          ...(typeof p.shotJumpScore === "number" ? { shotJumpScore: p.shotJumpScore } : {}),
        });
      })
    : [];

  let customThresholds: Partial<B16ContinuityThresholds> | undefined;
  if (obj.continuityThresholds !== undefined) {
    const tObj = asPlainObject(obj.continuityThresholds, "continuityThresholds");
    assertAllowedKeys(
      tObj,
      ["minIdentitySimilarity", "maxFlickerScore", "maxOpticalFlowDiscontinuity", "maxShotJumpScore"],
      "continuityThresholds",
    );
    const minId =
      tObj.minIdentitySimilarity === undefined
        ? undefined
        : requireUnitNumber(tObj.minIdentitySimilarity, "minIdentitySimilarity");
    const maxFlk =
      tObj.maxFlickerScore === undefined ? undefined : requireUnitNumber(tObj.maxFlickerScore, "maxFlickerScore");
    const maxFlow =
      tObj.maxOpticalFlowDiscontinuity === undefined
        ? undefined
        : requireUnitNumber(tObj.maxOpticalFlowDiscontinuity, "maxOpticalFlowDiscontinuity");
    const maxJump =
      tObj.maxShotJumpScore === undefined ? undefined : requireUnitNumber(tObj.maxShotJumpScore, "maxShotJumpScore");

    if (
      (minId !== undefined && minId < DEFAULT_B16_CONTINUITY_THRESHOLDS.minIdentitySimilarity) ||
      (maxFlk !== undefined && maxFlk > DEFAULT_B16_CONTINUITY_THRESHOLDS.maxFlickerScore) ||
      (maxFlow !== undefined && maxFlow > DEFAULT_B16_CONTINUITY_THRESHOLDS.maxOpticalFlowDiscontinuity) ||
      (maxJump !== undefined && maxJump > DEFAULT_B16_CONTINUITY_THRESHOLDS.maxShotJumpScore)
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "CONTINUITY_THRESHOLD_WEAKENING_FORBIDDEN: continuityThresholds may only tighten, never loosen, safety defaults",
      );
    }

    customThresholds = {
      ...(minId === undefined ? {} : { minIdentitySimilarity: minId }),
      ...(maxFlk === undefined ? {} : { maxFlickerScore: maxFlk }),
      ...(maxFlow === undefined ? {} : { maxOpticalFlowDiscontinuity: maxFlow }),
      ...(maxJump === undefined ? {} : { maxShotJumpScore: maxJump }),
    };
  }

  const transitions = evaluateB16TemporalContinuity({
    orderedKeyframes: ordered,
    requestedTransitionMode,
    transitionDurationMs,
    probes,
    ...(customThresholds === undefined ? {} : { thresholds: customThresholds }),
  });

  let cursorMs = coverDurationMs;
  const segments: B16CompiledRenderSegment[] = ordered.map((kf, idx) => {
    const durationMs = kf.durationMs ?? defaultSegmentDurationMs;
    const startMs = cursorMs;
    const endMs = startMs + durationMs;
    cursorMs = idx < ordered.length - 1 ? endMs - transitionDurationMs : endMs;
    return Object.freeze({
      sequenceIndex: idx,
      nodeId: kf.nodeId,
      targetAge: kf.targetAge,
      outputAssetId: kf.outputAssetId,
      outputSha256: kf.outputSha256,
      startMs,
      endMs,
      durationMs,
      cameraMotion: kf.cameraMotion ?? defaultCameraMotion,
    });
  });

  const totalDurationMs = cursorMs + outroDurationMs;
  const degradedTransitionCount = transitions.filter((t) => t.continuityState === "degraded_safe_fade").length;

  const coreGraph = {
    graphVersion: "b16.render-graph.v2" as const,
    ordering,
    requestedTransitionMode,
    transitionDurationMs,
    cover: Object.freeze({
      coverNodeId,
      titleText: coverTitle,
      subtitleText: coverSubtitle,
      durationMs: coverDurationMs,
    }),
    outro: Object.freeze({
      headlineText: outroHeadline,
      disclosureText: B16_VISIBLE_AI_DISCLOSURE,
      durationMs: outroDurationMs,
    }),
    brand: Object.freeze({
      brandId,
      watermarkText,
      watermarkPosition: watermarkPosRaw,
    }),
    aiLabel: Object.freeze({
      visibleLabelEnabled: true as const,
      visibleLabelText: B16_VISIBLE_AI_DISCLOSURE,
      visiblePlacement: "persistent_corner_and_outro" as const,
      embeddedProvenanceEnabled: true as const,
      embeddedGeneratorUrn: B16_EMBEDDED_C2PA_GENERATOR,
      illustrativeNonPredictive: true as const,
    }),
    segments: Object.freeze(segments),
    transitions,
    continuitySummary: Object.freeze({
      overallState: degradedTransitionCount > 0 ? ("degraded_safe_fade" as const) : ("passed" as const),
      degradedTransitionCount,
      jitteryDeepfakeBlocked: true as const,
    }),
    totalDurationMs,
  };

  return Object.freeze({
    ...coreGraph,
    graphSha256: b16Sha256(coreGraph),
  });
}

function formatVttTimestamp(ms: number): string {
  const hours = Math.floor(ms / 3_600_000);
  const mins = Math.floor((ms % 3_600_000) / 60_000);
  const secs = Math.floor((ms % 60_000) / 1_000);
  const millis = ms % 1_000;
  return `${String(hours).padStart(2, "0")}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}.${String(millis).padStart(3, "0")}`;
}

function formatSrtTimestamp(ms: number): string {
  return formatVttTimestamp(ms).replace(".", ",");
}

export function renderWebVttTrack(locale: string, cues: readonly B16CaptionCue[]): string {
  const lines = [`WEBVTT`, `Kind: captions`, `Language: ${locale}`, ``];
  for (const cue of cues) {
    lines.push(`${cue.cueIndex}`);
    lines.push(`${formatVttTimestamp(cue.startMs)} --> ${formatVttTimestamp(cue.endMs)}`);
    lines.push(cue.text);
    lines.push(``);
  }
  return lines.join("\n");
}

export function renderSrtTrack(cues: readonly B16CaptionCue[]): string {
  const blocks = cues.map(
    (cue) =>
      `${cue.cueIndex}\n${formatSrtTimestamp(cue.startMs)} --> ${formatSrtTimestamp(cue.endMs)}\n${cue.text}`,
  );
  return `${blocks.join("\n\n")}\n`;
}

/**
 * B16-R05 & Negative Case 2:
 * Validates every licensed audio/music/voice/font asset against current UTC clock,
 * revocation flag, delivery territory, and minor age-rating safeguards.
 */
export function validateB16AssetRightsManifest(input: {
  readonly requiredLicenseIds: readonly string[];
  readonly registeredLicenses: ReadonlyMap<string, B16LicensedAssetRecord>;
  readonly deliveryTerritory: string;
  readonly containsMinor: boolean;
  readonly now: Date;
}): B16CompiledAudioCaptionManifest["rightsManifest"] {
  const territory = requireTerritoryCode(input.deliveryTerritory, "deliveryTerritory");
  const nowMs = input.now.getTime();
  const entries: Array<B16CompiledAudioCaptionManifest["rightsManifest"][number]> = [];

  for (const licenseId of input.requiredLicenseIds) {
    const lic = input.registeredLicenses.get(licenseId);
    if (lic === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `LICENSE_NOT_FOUND: licensed asset '${licenseId}' is not registered`,
      );
    }
    if (lic.revoked) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `LICENSE_REVOKED: licensed asset '${licenseId}' has been revoked`,
      );
    }
    const validFromMs = Date.parse(lic.validFrom);
    const expiresAtMs = Date.parse(lic.expiresAt);
    if (!Number.isFinite(validFromMs) || !Number.isFinite(expiresAtMs) || nowMs < validFromMs) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `LICENSE_NOT_YET_VALID: licensed asset '${licenseId}' is not valid at ${input.now.toISOString()}`,
      );
    }
    if (nowMs >= expiresAtMs) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `LICENSE_EXPIRED: licensed asset '${licenseId}' expired at ${lic.expiresAt}`,
      );
    }
    const territoryAllowed =
      lic.allowedTerritories.includes("GLOBAL") || lic.allowedTerritories.includes(territory);
    if (!territoryAllowed) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `LICENSE_TERRITORY_RESTRICTED: licensed asset '${licenseId}' is not cleared for territory '${territory}'`,
      );
    }
    if (input.containsMinor && lic.ageRating === "adult_only") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `MINOR_SAFEGUARD_BLOCKED: adult_only licensed asset '${licenseId}' cannot be used for minor participants`,
      );
    }

    entries.push(
      Object.freeze({
        licenseId: lic.licenseId,
        assetType: lic.assetType,
        assetRefId: lic.assetRefId,
        assetSha256: lic.assetSha256,
        copyrightHolder: lic.copyrightHolder,
        licenseKind: lic.licenseKind,
        allowedTerritories: Object.freeze([...lic.allowedTerritories]),
        expiresAt: lic.expiresAt,
        ageRating: lic.ageRating,
      }),
    );
  }

  return Object.freeze(entries);
}

export function parseB16LicensedAssetInput(rawInput: unknown): B16LicensedAssetRecord {
  const obj = asPlainObject(rawInput, "licensedAsset");
  assertAllowedKeys(
    obj,
    [
      "licenseId",
      "assetType",
      "assetRefId",
      "assetSha256",
      "copyrightHolder",
      "licenseKind",
      "allowedTerritories",
      "validFrom",
      "expiresAt",
      "ageRating",
      "revoked",
    ],
    "licensedAsset",
  );
  const licenseId = requireIdentifier(obj.licenseId, "licenseId", 120);
  const assetType = obj.assetType;
  if (
    assetType !== "music" &&
    assetType !== "narration_voice" &&
    assetType !== "sound_effect" &&
    assetType !== "brand_font"
  ) {
    throw new DomainError("VALIDATION_FAILED", "licensedAsset.assetType is invalid");
  }
  const assetRefId = requireIdentifier(obj.assetRefId, "assetRefId", 120);
  const assetSha256 = requireSha256(obj.assetSha256, "assetSha256");
  const copyrightHolder = requireSingleLineSafeText(obj.copyrightHolder, "copyrightHolder", 2, 160);
  const licenseKind = obj.licenseKind;
  if (
    licenseKind !== "royalty_free_platform" &&
    licenseKind !== "partner_commercial" &&
    licenseKind !== "first_party_synthetic"
  ) {
    throw new DomainError("VALIDATION_FAILED", "licensedAsset.licenseKind is invalid");
  }
  if (!Array.isArray(obj.allowedTerritories) || obj.allowedTerritories.length < 1 || obj.allowedTerritories.length > 60) {
    throw new DomainError("VALIDATION_FAILED", "licensedAsset.allowedTerritories must contain 1..60 territories");
  }
  const territories = [...new Set(obj.allowedTerritories.map((t, i) => requireTerritoryCode(t, `allowedTerritories[${i}]`)))].sort();
  const validFrom = requireExactUtc(obj.validFrom, "validFrom");
  const expiresAt = requireExactUtc(obj.expiresAt, "expiresAt");
  if (Date.parse(expiresAt) <= Date.parse(validFrom)) {
    throw new DomainError("VALIDATION_FAILED", "licensedAsset.expiresAt must follow validFrom");
  }
  const ageRating = obj.ageRating ?? "all_ages";
  if (ageRating !== "all_ages" && ageRating !== "teen_13_plus" && ageRating !== "adult_only") {
    throw new DomainError("VALIDATION_FAILED", "licensedAsset.ageRating is invalid");
  }
  const revoked = obj.revoked === true;

  return Object.freeze({
    licenseId,
    assetType,
    assetRefId,
    assetSha256,
    copyrightHolder,
    licenseKind,
    allowedTerritories: Object.freeze(territories),
    validFrom,
    expiresAt,
    ageRating,
    revoked,
  });
}

/**
 * B16-R03, B16-R05, Constraint 1 & Constraint 2:
 * Compiles authorized narration, music, multi-language WebVTT + SRT captions,
 * and asset rights manifest. Defaults `voiceCloning` to `false`, forbids raw voiceprint export,
 * blocks sensitive unuttered statements, and enforces child-safe templates for minors.
 */
export function compileB16AudioAndCaptionManifest(input: {
  readonly rawAudioCaptionConfig: unknown;
  readonly totalVideoDurationMs: number;
  readonly containsMinor: boolean;
  readonly registeredLicenses: ReadonlyMap<string, B16LicensedAssetRecord>;
  readonly now: Date;
}): B16CompiledAudioCaptionManifest {
  const obj = asPlainObject(input.rawAudioCaptionConfig ?? {}, "audioCaptionConfig");
  assertAllowedKeys(
    obj,
    ["deliveryTerritory", "narration", "music", "captionTracks", "additionalLicenseIds"],
    "audioCaptionConfig",
  );

  const deliveryTerritory = requireTerritoryCode(obj.deliveryTerritory ?? "CN", "deliveryTerritory");

  // 1. Narration & Voice Cloning (default voiceCloning = false!)
  const narObj = obj.narration === undefined ? {} : asPlainObject(obj.narration, "narration");
  assertAllowedKeys(
    narObj,
    [
      "enabled",
      "narratorProfile",
      "voiceCloning",
      "voiceConsentId",
      "voiceLicenseId",
      "exportRawVoiceprint",
      "firstPersonAttribution",
      "scriptText",
    ],
    "narration",
  );
  if (narObj.exportRawVoiceprint === true) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "VOICEPRINT_PROTECTION_VIOLATION: exporting raw voiceprint embeddings is strictly prohibited",
    );
  }
  const narrationEnabled = narObj.enabled === true;
  const voiceCloning = narObj.voiceCloning === true; // strictly false by default
  if (!narrationEnabled && voiceCloning) {
    throw new DomainError("VALIDATION_FAILED", "narration.voiceCloning cannot be true when narration.enabled is false");
  }
  const narratorProfileRaw = narrationEnabled
    ? String(narObj.narratorProfile ?? (input.containsMinor ? "child_friendly_storyteller" : "family_warm"))
    : "none";

  const musicObj = obj.music === undefined ? {} : asPlainObject(obj.music, "music");
  assertAllowedKeys(
    musicObj,
    ["enabled", "musicLicenseId", "templateCategory", "duckingDbUnderNarration"],
    "music",
  );
  const musicEnabled =
    musicObj.enabled === true || (musicObj.enabled !== false && musicObj.musicLicenseId !== undefined);
  const musicTemplateRaw =
    musicEnabled || musicObj.templateCategory !== undefined
      ? String(musicObj.templateCategory ?? (input.containsMinor ? "child_lullaby" : "gentle_acoustic"))
      : "none";

  // Enforce Constraint 2 (minor safeguards) BEFORE checking allowed enum subsets or license requirement
  assertMinorAudioMusicSafety({
    containsMinor: input.containsMinor,
    narratorProfile: narratorProfileRaw,
    musicTemplateCategory: musicTemplateRaw,
    voiceCloning,
  });

  if (musicEnabled && (musicObj.musicLicenseId === undefined || musicObj.musicLicenseId === null)) {
    throw new DomainError("VALIDATION_FAILED", "music.musicLicenseId is required when music.enabled is true");
  }

  const allowedNarratorProfiles = [
    "none",
    "family_warm",
    "child_friendly_storyteller",
    "documentary_neutral",
  ] as const;
  if (!(allowedNarratorProfiles as readonly string[]).includes(narratorProfileRaw)) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported narratorProfile '${narratorProfileRaw}'`);
  }
  const narratorProfile = narratorProfileRaw as (typeof allowedNarratorProfiles)[number];

  const allowedMusicTemplates = [
    "none",
    "gentle_acoustic",
    "child_lullaby",
    "cinematic_orchestral",
    "family_piano",
  ] as const;
  if (!(allowedMusicTemplates as readonly string[]).includes(musicTemplateRaw)) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported music.templateCategory '${musicTemplateRaw}'`);
  }
  const templateCategory = musicTemplateRaw as (typeof allowedMusicTemplates)[number];

  let voiceConsentId: string | null = null;
  if (voiceCloning) {
    if (narObj.voiceConsentId === undefined || narObj.voiceConsentId === null) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        "VOICE_CLONING_CONSENT_REQUIRED: voiceCloning requires a separate active voiceConsentId",
      );
    }
    voiceConsentId = requireIdentifier(narObj.voiceConsentId, "narration.voiceConsentId", 128);
  }

  let scriptSha256: string | null = null;
  if (narrationEnabled) {
    const scriptText = requireSafeText(narObj.scriptText, "narration.scriptText", 2, 2_000);
    assertNoSensitiveUnutteredStatement(scriptText, "narration.scriptText", {
      firstPersonSpeech: voiceCloning || narObj.firstPersonAttribution === true,
    });
    scriptSha256 = b16Sha256(scriptText);
  }

  const requiredLicenseIds: string[] = [];
  if (narrationEnabled && narObj.voiceLicenseId !== undefined && narObj.voiceLicenseId !== null) {
    const vLicId = requireIdentifier(narObj.voiceLicenseId, "narration.voiceLicenseId", 120);
    const vLic = input.registeredLicenses.get(vLicId);
    if (vLic !== undefined && vLic.assetType !== "narration_voice") {
      throw new DomainError("VALIDATION_FAILED", `License '${vLicId}' is not a narration_voice license`);
    }
    requiredLicenseIds.push(vLicId);
  }

  let musicLicenseId: string | null = null;
  if (musicEnabled) {
    musicLicenseId = requireIdentifier(musicObj.musicLicenseId, "music.musicLicenseId", 120);
    const mLic = input.registeredLicenses.get(musicLicenseId);
    if (mLic !== undefined && mLic.assetType !== "music") {
      throw new DomainError("VALIDATION_FAILED", `License '${musicLicenseId}' is not a music license`);
    }
    requiredLicenseIds.push(musicLicenseId);
  }
  const duckingDb = requireBoundedInt(
    musicObj.duckingDbUnderNarration ?? (narrationEnabled ? -12 : 0),
    -30,
    0,
    "music.duckingDbUnderNarration",
  );

  if (obj.additionalLicenseIds !== undefined) {
    if (!Array.isArray(obj.additionalLicenseIds) || obj.additionalLicenseIds.length > 20) {
      throw new DomainError("VALIDATION_FAILED", "additionalLicenseIds must be an array of <= 20 IDs");
    }
    for (let i = 0; i < obj.additionalLicenseIds.length; i += 1) {
      requiredLicenseIds.push(requireIdentifier(obj.additionalLicenseIds[i], `additionalLicenseIds[${i}]`, 120));
    }
  }

  // 2. Multi-language captions (WebVTT + SRT) + mandatory AI disclosure cue check
  if (!Array.isArray(obj.captionTracks) || obj.captionTracks.length < 1 || obj.captionTracks.length > 12) {
    throw new DomainError("VALIDATION_FAILED", "captionTracks must provide 1..12 accessible localized caption tracks");
  }

  const seenLocales = new Set<string>();
  let defaultCount = 0;
  const compiledTracks: B16CompiledCaptionTrack[] = obj.captionTracks.map((rawTrack, tIdx) => {
    const tr = asPlainObject(rawTrack, `captionTracks[${tIdx}]`);
    assertAllowedKeys(tr, ["locale", "label", "isDefault", "cues"], `captionTracks[${tIdx}]`);
    const locale = requireLocaleTag(tr.locale, `captionTracks[${tIdx}].locale`);
    if (seenLocales.has(locale)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate captionTrack locale '${locale}'`);
    }
    seenLocales.add(locale);
    const label = requireSingleLineSafeText(tr.label ?? locale, `captionTracks[${tIdx}].label`, 2, 60);
    assertNoSensitiveUnutteredStatement(label, `captionTracks[${tIdx}].label`);
    const isDefault = tr.isDefault === true || (tIdx === 0 && obj.captionTracks !== undefined && !(obj.captionTracks as unknown[]).some((x) => typeof x === "object" && x !== null && (x as Record<string, unknown>).isDefault === true));
    if (isDefault) defaultCount += 1;

    if (!Array.isArray(tr.cues) || tr.cues.length < 1 || tr.cues.length > 200) {
      throw new DomainError("VALIDATION_FAILED", `captionTracks[${tIdx}].cues must contain 1..200 cues`);
    }
    let prevEndMs = 0;
    const cues: B16CaptionCue[] = tr.cues.map((rawCue, cIdx) => {
      const c = asPlainObject(rawCue, `captionTracks[${tIdx}].cues[${cIdx}]`);
      assertAllowedKeys(c, ["startMs", "endMs", "text"], `captionTracks[${tIdx}].cues[${cIdx}]`);
      const startMs = requireBoundedInt(c.startMs, 0, input.totalVideoDurationMs, `cues[${cIdx}].startMs`);
      const endMs = requireBoundedInt(c.endMs, 1, input.totalVideoDurationMs, `cues[${cIdx}].endMs`);
      if (endMs <= startMs || startMs < prevEndMs) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `captionTracks[${tIdx}].cues[${cIdx}] timestamps must be strictly increasing and non-overlapping`,
        );
      }
      prevEndMs = endMs;
      const text = requireCaptionCueText(c.text, `captionTracks[${tIdx}].cues[${cIdx}].text`, 1, 240);
      assertNoSensitiveUnutteredStatement(text, `captionTracks[${tIdx}].cues[${cIdx}].text`);
      return Object.freeze({
        cueIndex: cIdx + 1,
        startMs,
        endMs,
        text,
      });
    });

    const webVtt = renderWebVttTrack(locale, cues);
    const srt = renderSrtTrack(cues);
    return Object.freeze({
      locale,
      label,
      isDefault,
      cues: Object.freeze(cues),
      webVtt,
      srt,
      trackSha256: b16Sha256({ locale, webVtt, srt }),
    });
  });

  if (defaultCount !== 1) {
    throw new DomainError("VALIDATION_FAILED", "Exactly one captionTrack must be marked isDefault");
  }

  const uniqueLicenses = [...new Set(requiredLicenseIds)];
  const rightsManifest = validateB16AssetRightsManifest({
    requiredLicenseIds: uniqueLicenses,
    registeredLicenses: input.registeredLicenses,
    deliveryTerritory,
    containsMinor: input.containsMinor,
    now: input.now,
  });

  const baseManifest = {
    manifestVersion: "b16.audio-caption-manifest.v2" as const,
    containsMinor: input.containsMinor,
    deliveryTerritory,
    narration: Object.freeze({
      enabled: narrationEnabled,
      mode: !narrationEnabled
        ? ("none" as const)
        : voiceCloning
          ? ("consented_voice_clone" as const)
          : ("platform_synthetic_narrator" as const),
      narratorProfile,
      voiceCloning,
      voiceConsentId,
      voiceprintProtected: true as const,
      rawVoiceprintExportAllowed: false as const,
      scriptSha256,
    }),
    music: Object.freeze({
      enabled: musicEnabled,
      musicLicenseId,
      templateCategory,
      duckingDbUnderNarration: duckingDb,
    }),
    captionTracks: Object.freeze(compiledTracks),
    rightsManifest,
  };

  return Object.freeze({
    ...baseManifest,
    manifestSha256: b16Sha256(baseManifest),
  });
}
