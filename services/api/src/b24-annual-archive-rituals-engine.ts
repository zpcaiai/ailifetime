import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { DomainError, canonicalJson, type JsonValue } from "@ltm/core";

export const B24_SUPPORTED_POLICY_VERSIONS = Object.freeze([
  "ltm.b24.annual-archive-rituals.v1",
] as const);
export type B24PolicyVersion = (typeof B24_SUPPORTED_POLICY_VERSIONS)[number];

export const B24_RITUAL_THEMES = Object.freeze([
  "birthday",
  "anniversary",
  "graduation",
  "wedding",
  "retirement",
  "annual_review",
  "custom_milestone",
] as const);
export type B24RitualTheme = (typeof B24_RITUAL_THEMES)[number];

export const B24_REMINDER_CHANNELS = Object.freeze([
  "in_app",
  "email",
  "sms",
  "wechat_service_notice",
] as const);
export type B24ReminderChannel = (typeof B24_REMINDER_CHANNELS)[number];

export const B24_REMINDER_FREQUENCIES = Object.freeze([
  "annual_once",
  "semi_annual",
  "quarterly",
  "before_date_7d_once",
] as const);
export type B24ReminderFrequency = (typeof B24_REMINDER_FREQUENCIES)[number];

export const B24_DELIVERABLE_KINDS = Object.freeze([
  "family_yearbook",
  "growth_album",
  "memorial_video",
  "retirement_letter",
  "physical_gift_reorder",
] as const);
export type B24DeliverableKind = (typeof B24_DELIVERABLE_KINDS)[number];

export const B24_MEMBER_SENSITIVITY_MODES = Object.freeze([
  "standard",
  "deceased_immediate_cutoff",
  "estranged_immediate_cutoff",
  "sensitive_gentle_archive_only",
] as const);
export type B24MemberSensitivityMode = (typeof B24_MEMBER_SENSITIVITY_MODES)[number];

export const B24_STEWARD_SCOPES = Object.freeze([
  "download_consented_open_archive_only",
  "memorialize_freeze_no_new_generation",
  "execute_crypto_erasure_only",
] as const);
export type B24StewardScope = (typeof B24_STEWARD_SCOPES)[number];

export const B24_CLOSURE_DIRECTIVES = Object.freeze([
  "export_open_archive_then_erase",
  "immediate_crypto_erasure",
  "transfer_consented_works_to_steward_then_erase",
] as const);
export type B24ClosureDirective = (typeof B24_CLOSURE_DIRECTIVES)[number];

export const B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE =
  "AI 生成合成｜年度艺术时间轴与现实影像对照（仅作家庭记忆艺术回顾，非医学诊断、非生理年龄测定、非真实衰老或未来预测）";

export const B24_MEMORIAL_VIDEO_AI_DISCLOSURE =
  "AI 重构｜AI 生成合成（家庭纪念艺术影像，非生前真实影像记录）";

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/u;
const HEX_SHA256_PATTERN = /^[a-f0-9]{64}$/u;
const STRICT_UTC_ISO_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u;

const PROHIBITED_CLIENT_BYPASS_OR_INFERENCE_KEYS: ReadonlySet<string> = new Set([
  "skipConsentCheck",
  "bypassConsent",
  "bypassGuardian",
  "bypassMajorityReconfirmation",
  "disableAiLabel",
  "stripProvenance",
  "inferredBirthDate",
  "inferredBirthday",
  "inferredMarriageDate",
  "inferredWeddingDate",
  "inferredDeathAnniversary",
  "inferredMemorialDate",
  "autoInferDates",
  "autoInferFromExif",
  "autoInferFromFaceAge",
  "autoInferFromFamilyGraph",
  "medicalDiagnosisScore",
  "biologicalAgeDelta",
  "clinicalAgingRate",
  "forceSendDuringBereavement",
  "deletePaidPermanentOnExpiry",
  "purgePaidPermanentWorksOnExpiry",
  "includePrivateB23Dialogues",
  "allowNewAiGenerationBySteward",
]);

const MEDICAL_OR_CONSEQUENTIAL_COMPARISON_PATTERNS: readonly RegExp[] = [
  /(?:医学诊断|临床诊断|医疗诊断|病理分析|疾病筛查|疾病预测|健康风险|皮肤病变|胶原蛋白流失|生理年龄|生物年龄|生物学年龄|衰老速度|衰老速率|早衰症|器官老化|寿命预测|预期寿命|死亡预测|核保|保费定价|信用评分|录用评估)/iu,
  /\b(?:medical\s*diagnosis|clinical\s*(?:diagnosis|aging|assessment)|dermatolog(?:y|ical)\s*(?:diagnosis|pathology)|skin\s*pathology|biological\s*age|physiological\s*age|epigenetic\s*age|aging\s*(?:velocity|rate\s*score|biomarker)|disease\s*(?:risk|screening|prediction)|health\s*risk\s*score|lifespan\s*(?:prediction|forecast)|longevity\s*(?:score|forecast)|mortality\s*risk|insurance\s*(?:underwriting|pricing)|credit\s*scoring|employment\s*screening)\b/iu,
  /(?:medicaldiagnosis|clinicaldiagnosis|clinicalaging|biologicalage|physiologicalage|skinpathology|healthriskscore|lifespanprediction|longevityforecast|mortalityrisk|underwritingscore)/iu,
];

const MANIPULATIVE_SHAME_FEAR_FOMO_PATTERNS: readonly RegExp[] = [
  /(?:错过未来|错过(?:孩子|家人|父母|TA)的未来|再不记录就(?:晚了|来不及)|时间不多了|最后机会|后悔一辈子|终身遗憾|不称职的?(?:父母|子女)|失职父母|亏欠家人|别等失去了?才后悔|衰老不可逆|恐惧衰老|羞愧)/iu,
  /\b(?:miss\s+(?:your|their|her|his)\s+future|don'?t\s+miss\s+(?:out\s+on\s+)?(?:the\s+|their\s+|your\s+)?future|before\s+it'?s\s+too\s+late|time\s+is\s+running\s+out|regret\s+(?:it\s+)?forever|last\s+chance\s+before\s+they|bad\s+(?:parent|child|son|daughter)|guilt[- ]?trip|shame\s+on\s+you|fear\s+of\s+losing\s+them)\b/iu,
  /(?:missyourfuture|misstheirfuture|missthefuture|dontmisstheirfuture|dontmissthefuture|dontmissyourfuture|beforeitstoolate|timeisrunningout|regretforever|regretitforever|badparent|guilttrip|shameonyou|fearoflosingthem)/iu,
];

export function b24CanonicalJson(value: JsonValue): string {
  return canonicalJson(value);
}

export function b24Sha256(input: string | JsonValue): string {
  const payload = typeof input === "string" ? input : canonicalJson(input);
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

export function buildB24ScanVariants(rawText: string): readonly string[] {
  const nfkc = rawText.normalize("NFKC");
  const zeroWidthStripped = nfkc.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/gu, "");
  const collapsedWhitespace = zeroWidthStripped.replace(/\s+/gu, " ").trim();
  const compactAlphaNumCjk = zeroWidthStripped
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, "");
  return Object.freeze([collapsedWhitespace, compactAlphaNumCjk]);
}

export function assertB24ClosedObjectKeys(
  raw: unknown,
  allowedKeys: readonly string[],
  contextLabel: string,
): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${contextLabel} payload must be a plain JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(obj)) {
    if (PROHIBITED_CLIENT_BYPASS_OR_INFERENCE_KEYS.has(key)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Prohibited client bypass, date-inference, or unsafe override field '${key}' rejected in ${contextLabel}`,
        { details: { reasonCode: "CLIENT_BYPASS_OR_DATE_INFERENCE_FORBIDDEN", field: key } },
      );
    }
    if (!allowed.has(key)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Unexpected field '${key}' in ${contextLabel}`,
        { details: { reasonCode: "UNEXPECTED_FIELD", field: key } },
      );
    }
  }
  return obj;
}

export function requireB24Identifier(raw: unknown, label: string, maxLen = 128): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a non-empty identifier string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen || !IDENTIFIER_PATTERN.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is not a valid B24 identifier`);
  }
  return trimmed;
}

export function requireB24IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key header (8..128 chars) is required");
  }
  const trimmed = raw.trim();
  if (!IDEMPOTENCY_KEY_PATTERN.test(trimmed)) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key must be 8..128 safe identifier characters",
    );
  }
  return trimmed;
}

export function requireB24Sha256(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !HEX_SHA256_PATTERN.test(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a lowercase 64-hex SHA-256 digest`);
  }
  return raw;
}

export function requireB24StrictBoolean(raw: unknown, label: string): boolean {
  if (typeof raw !== "boolean") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an explicit boolean`);
  }
  return raw;
}

export function requireB24UtcIso(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !STRICT_UTC_ISO_PATTERN.test(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a strict UTC ISO-8601 timestamp`);
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is not a parseable timestamp`);
  }
  return raw;
}

export function requireB24SafeText(raw: unknown, label: string, maxLen = 600): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be 1..${maxLen} characters`);
  }
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/u.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} contains control characters`);
  }
  return trimmed;
}

export function parseB24PolicyVersion(raw: unknown): B24PolicyVersion {
  if (raw === undefined) {
    return "ltm.b24.annual-archive-rituals.v1";
  }
  if (
    typeof raw !== "string" ||
    !(B24_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(raw)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Unsupported or unknown B24 policyVersion '${String(raw)}'; failing closed`,
      { details: { reasonCode: "UNKNOWN_B24_POLICY_VERSION" } },
    );
  }
  return raw as B24PolicyVersion;
}

export function assertB24NonMedicalIllustrativeComparison(
  texts: readonly (string | undefined | null)[],
  contextLabel: string,
): void {
  for (const raw of texts) {
    if (typeof raw !== "string" || raw.length === 0) continue;
    for (const variant of buildB24ScanVariants(raw)) {
      if (MEDICAL_OR_CONSEQUENTIAL_COMPARISON_PATTERNS.some((rx) => rx.test(variant))) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B24-R02 violation in ${contextLabel}: annual photo/timeline differences must remain illustrative artistic reflections and never be interpreted as medical diagnosis, biological age, lifespan, or consequential scores`,
          {
            httpStatus: 422,
            details: { reasonCode: "MEDICAL_OR_PREDICTIVE_AGING_INTERPRETATION_FORBIDDEN" },
          },
        );
      }
    }
  }
}

export function assertB24NonManipulativeReminderCopy(
  texts: readonly (string | undefined | null)[],
  contextLabel: string,
): void {
  for (const raw of texts) {
    if (typeof raw !== "string" || raw.length === 0) continue;
    for (const variant of buildB24ScanVariants(raw)) {
      if (MANIPULATIVE_SHAME_FEAR_FOMO_PATTERNS.some((rx) => rx.test(variant))) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `B24-R04 violation in ${contextLabel}: reminder copy must never use shame, guilt, fear, or 'missing the future' manipulative messaging`,
          {
            httpStatus: 422,
            details: { reasonCode: "MANIPULATIVE_SHAME_FEAR_OR_FOMO_COPY_FORBIDDEN" },
          },
        );
      }
    }
  }
}

// ============================================================================
// 1. B24-R01: User-Selected Non-Inferred Ritual Subscription & Date Resolution
// ============================================================================

export interface B24RitualScheduleInput {
  readonly title: string;
  readonly theme: B24RitualTheme;
  readonly scheduleSource: string;
  readonly selectedMonth: number;
  readonly selectedDay: number;
  readonly utcOffsetMinutes?: number;
  readonly participantIds: readonly string[];
  readonly reminderChannels: readonly B24ReminderChannel[];
  readonly longTermArchiveOptIn: boolean;
  readonly reminderOptIn: boolean;
  readonly customReminderMessage?: string | null;
  readonly frequency?: B24ReminderFrequency;
  readonly quietHoursStartMinute?: number;
  readonly quietHoursEndMinute?: number;
  readonly policyVersion?: B24PolicyVersion;
  readonly nowIso: string;
}

export interface B24ValidatedRitualSchedule {
  readonly title: string;
  readonly theme: B24RitualTheme;
  readonly scheduleSource: "user_selected";
  readonly dateInferenceApplied: false;
  readonly selectedMonth: number;
  readonly selectedDay: number;
  readonly utcOffsetMinutes: number;
  readonly nextScheduledAtIso: string;
  readonly participantIds: readonly string[];
  readonly reminderChannels: readonly B24ReminderChannel[];
  readonly longTermArchiveOptIn: true;
  readonly reminderOptIn: boolean;
  readonly customReminderMessage: string;
  readonly frequency: B24ReminderFrequency;
  readonly quietHoursStartMinute: number;
  readonly quietHoursEndMinute: number;
  readonly policyVersion: B24PolicyVersion;
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function maxDaysInMonth(month: number, leapYearAllowed: boolean): number {
  if (month === 2) return leapYearAllowed ? 29 : 28;
  if ([4, 6, 9, 11].includes(month)) return 30;
  return 31;
}

export function computeNextRitualOccurrenceUtcIso(params: {
  readonly month: number;
  readonly day: number;
  readonly utcOffsetMinutes: number;
  readonly nowIso: string;
}): string {
  const nowMs = Date.parse(params.nowIso);
  const localNowMs = nowMs + params.utcOffsetMinutes * 60_000;
  const localNow = new Date(localNowMs);
  const startYear = localNow.getUTCFullYear();

  for (let offsetYr = 0; offsetYr <= 8; offsetYr += 1) {
    const candidateYear = startYear + offsetYr;
    const effectiveDay =
      params.month === 2 && params.day === 29 && !isLeapYear(candidateYear)
        ? 28
        : params.day;
    // Schedule at 10:00 local daytime by default (respecting standard daytime hours)
    const candidateLocalMs = Date.UTC(
      candidateYear,
      params.month - 1,
      effectiveDay,
      10,
      0,
      0,
      0,
    );
    const candidateUtcMs = candidateLocalMs - params.utcOffsetMinutes * 60_000;
    if (candidateUtcMs > nowMs) {
      return new Date(candidateUtcMs).toISOString();
    }
  }

  return new Date(nowMs + 365 * 86_400_000).toISOString();
}

export function validateAndNormalizeB24RitualSchedule(
  input: B24RitualScheduleInput,
): B24ValidatedRitualSchedule {
  const nowIso = requireB24UtcIso(input.nowIso, "nowIso");
  const policyVersion = parseB24PolicyVersion(input.policyVersion);
  const title = requireB24SafeText(input.title, "title", 160);

  if (!(B24_RITUAL_THEMES as readonly string[]).includes(input.theme)) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported B24 ritual theme '${String(input.theme)}'`);
  }
  if (input.scheduleSource !== "user_selected") {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `B24-R01 violation: ritual dates must be explicitly 'user_selected'; automatic inference ('${String(input.scheduleSource)}') of birthdays, marriages, or memorial anniversaries is forbidden`,
      { httpStatus: 422, details: { reasonCode: "DATE_INFERENCE_FORBIDDEN" } },
    );
  }

  if (
    !Number.isSafeInteger(input.selectedMonth) ||
    input.selectedMonth < 1 ||
    input.selectedMonth > 12
  ) {
    throw new DomainError("VALIDATION_FAILED", "selectedMonth must be an integer 1..12");
  }
  const maxDays = maxDaysInMonth(input.selectedMonth, true);
  if (
    !Number.isSafeInteger(input.selectedDay) ||
    input.selectedDay < 1 ||
    input.selectedDay > maxDays
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `selectedDay must be a valid day 1..${maxDays} for month ${input.selectedMonth}`,
    );
  }

  const utcOffsetMinutes = input.utcOffsetMinutes ?? 480;
  if (
    !Number.isSafeInteger(utcOffsetMinutes) ||
    utcOffsetMinutes < -720 ||
    utcOffsetMinutes > 840
  ) {
    throw new DomainError("VALIDATION_FAILED", "utcOffsetMinutes must be within [-720, 840]");
  }

  if (!Array.isArray(input.participantIds) || input.participantIds.length === 0 || input.participantIds.length > 16) {
    throw new DomainError("VALIDATION_FAILED", "participantIds must contain 1..16 unique participants");
  }
  const uniquePids: string[] = [];
  const seenPids = new Set<string>();
  for (let i = 0; i < input.participantIds.length; i += 1) {
    const pid = requireB24Identifier(input.participantIds[i], `participantIds[${i}]`);
    if (seenPids.has(pid)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate participantId '${pid}' in ritual schedule`);
    }
    seenPids.add(pid);
    uniquePids.push(pid);
  }

  const longTermArchiveOptIn = requireB24StrictBoolean(
    input.longTermArchiveOptIn,
    "longTermArchiveOptIn",
  );
  const reminderOptIn = requireB24StrictBoolean(input.reminderOptIn, "reminderOptIn");
  if (!longTermArchiveOptIn) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "Creating a persistent family ritual archive requires explicit active longTermArchiveOptIn",
      { details: { reasonCode: "LONG_TERM_ARCHIVE_OPT_IN_REQUIRED" } },
    );
  }

  if (!Array.isArray(input.reminderChannels) || input.reminderChannels.length > 4) {
    throw new DomainError("VALIDATION_FAILED", "reminderChannels must be an array of 0..4 channels");
  }
  const uniqueChannels: B24ReminderChannel[] = [];
  const seenCh = new Set<string>();
  for (let i = 0; i < input.reminderChannels.length; i += 1) {
    const ch = input.reminderChannels[i];
    if (typeof ch !== "string" || !(B24_REMINDER_CHANNELS as readonly string[]).includes(ch)) {
      throw new DomainError("VALIDATION_FAILED", `Unsupported reminder channel '${String(ch)}'`);
    }
    if (!seenCh.has(ch)) {
      seenCh.add(ch);
      uniqueChannels.push(ch as B24ReminderChannel);
    }
  }
  if (reminderOptIn && uniqueChannels.length === 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "At least one reminderChannel must be selected when reminderOptIn is true",
    );
  }

  const frequency = input.frequency ?? "annual_once";
  if (!(B24_REMINDER_FREQUENCIES as readonly string[]).includes(frequency)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `Unsupported or addictive reminder frequency '${String(frequency)}'; only bounded non-addictive frequencies are permitted`,
      { httpStatus: 422, details: { reasonCode: "ADDICTIVE_REMINDER_FREQUENCY_FORBIDDEN" } },
    );
  }

  const quietStart = input.quietHoursStartMinute ?? 1320; // 22:00 local
  const quietEnd = input.quietHoursEndMinute ?? 480; // 08:00 local
  if (
    !Number.isSafeInteger(quietStart) ||
    quietStart < 0 ||
    quietStart > 1439 ||
    !Number.isSafeInteger(quietEnd) ||
    quietEnd < 0 ||
    quietEnd > 1439
  ) {
    throw new DomainError("VALIDATION_FAILED", "quietHoursStartMinute/EndMinute must be 0..1439");
  }

  const defaultMessage = `温馨家庭年度档案提醒：您主动设置的「${title}」纪念节点已开放本年度照片与故事整理，随时可按需查看、暂停或退订。`;
  const customReminderMessage =
    input.customReminderMessage === undefined || input.customReminderMessage === null
      ? defaultMessage
      : requireB24SafeText(input.customReminderMessage, "customReminderMessage", 300);

  assertB24NonManipulativeReminderCopy([title, customReminderMessage], "ritualSchedule");
  assertB24NonMedicalIllustrativeComparison([title, customReminderMessage], "ritualSchedule");

  const nextScheduledAtIso = computeNextRitualOccurrenceUtcIso({
    month: input.selectedMonth,
    day: input.selectedDay,
    utcOffsetMinutes,
    nowIso,
  });

  return Object.freeze({
    title,
    theme: input.theme,
    scheduleSource: "user_selected",
    dateInferenceApplied: false,
    selectedMonth: input.selectedMonth,
    selectedDay: input.selectedDay,
    utcOffsetMinutes,
    nextScheduledAtIso,
    participantIds: Object.freeze(uniquePids),
    reminderChannels: Object.freeze(uniqueChannels),
    longTermArchiveOptIn: true,
    reminderOptIn,
    customReminderMessage,
    frequency,
    quietHoursStartMinute: quietStart,
    quietHoursEndMinute: quietEnd,
    policyVersion,
  });
}

// ============================================================================
// 2. B24-R02 + Negative Cases 2 & 3: Illustrative Non-Medical Annual Refresh
//    Comparison & Cycle-Scoped Single-Charge Billing Dedup Key
// ============================================================================

export interface B24AnnualComparisonInput {
  readonly tenantId: string;
  readonly ritualId: string;
  readonly cycleYear: number;
  readonly participantIds: readonly string[];
  readonly previousAssetId: string;
  readonly currentAssetId: string;
  readonly previousArtisticWorkId: string | null;
  readonly userReflectionNote: string;
  readonly observedVisualHighlights?: readonly string[];
  readonly unitCostCredits: number;
}

export interface B24ValidatedAnnualComparison {
  readonly dedupCycleKey: string;
  readonly cycleYear: number;
  readonly previousAssetId: string;
  readonly currentAssetId: string;
  readonly previousArtisticWorkId: string | null;
  readonly userReflectionNote: string;
  readonly observedVisualHighlights: readonly string[];
  readonly illustrativeArtisticComparisonOnly: true;
  readonly medicalOrBiologicalDiagnosisApplied: false;
  readonly comparisonDisclosure: string;
  readonly unitCostCredits: number;
}

export function computeB24AnnualRefreshBillingDedupKey(params: {
  readonly tenantId: string;
  readonly ritualId: string;
  readonly cycleYear: number;
  readonly participantIds: readonly string[];
  readonly previousAssetId: string;
  readonly currentAssetId: string;
  readonly previousArtisticWorkId: string | null;
}): string {
  const sortedPids = [...params.participantIds].sort();
  return `b24dedup_${b24Sha256({
    tenantId: params.tenantId,
    ritualId: params.ritualId,
    cycleYear: params.cycleYear,
    participantIds: sortedPids,
    previousAssetId: params.previousAssetId,
    currentAssetId: params.currentAssetId,
    previousArtisticWorkId: params.previousArtisticWorkId,
  }).slice(0, 40)}`;
}

export function evaluateB24AnnualComparisonSummary(
  input: B24AnnualComparisonInput,
): B24ValidatedAnnualComparison {
  const tenantId = requireB24Identifier(input.tenantId, "tenantId");
  const ritualId = requireB24Identifier(input.ritualId, "ritualId");
  if (!Number.isSafeInteger(input.cycleYear) || input.cycleYear < 2000 || input.cycleYear > 2150) {
    throw new DomainError("VALIDATION_FAILED", "cycleYear must be a valid year 2000..2150");
  }
  const previousAssetId = requireB24Identifier(input.previousAssetId, "previousAssetId");
  const currentAssetId = requireB24Identifier(input.currentAssetId, "currentAssetId");
  if (previousAssetId === currentAssetId) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Annual refresh comparison requires distinct previousAssetId and currentAssetId",
    );
  }
  const previousArtisticWorkId =
    input.previousArtisticWorkId === null
      ? null
      : requireB24Identifier(input.previousArtisticWorkId, "previousArtisticWorkId");
  const userReflectionNote = requireB24SafeText(
    input.userReflectionNote,
    "userReflectionNote",
    1000,
  );

  const rawHighlights = input.observedVisualHighlights ?? [];
  if (!Array.isArray(rawHighlights) || rawHighlights.length > 10) {
    throw new DomainError("VALIDATION_FAILED", "observedVisualHighlights must contain 0..10 items");
  }
  const highlights = rawHighlights.map((h, i) =>
    requireB24SafeText(h, `observedVisualHighlights[${i}]`, 200),
  );

  if (
    !Number.isSafeInteger(input.unitCostCredits) ||
    input.unitCostCredits < 0 ||
    input.unitCostCredits > 10_000
  ) {
    throw new DomainError("VALIDATION_FAILED", "unitCostCredits must be an integer 0..10000");
  }

  assertB24NonMedicalIllustrativeComparison(
    [userReflectionNote, ...highlights],
    "annualRefreshComparison",
  );

  const dedupCycleKey = computeB24AnnualRefreshBillingDedupKey({
    tenantId,
    ritualId,
    cycleYear: input.cycleYear,
    participantIds: input.participantIds,
    previousAssetId,
    currentAssetId,
    previousArtisticWorkId,
  });

  return Object.freeze({
    dedupCycleKey,
    cycleYear: input.cycleYear,
    previousAssetId,
    currentAssetId,
    previousArtisticWorkId,
    userReflectionNote,
    observedVisualHighlights: Object.freeze(highlights),
    illustrativeArtisticComparisonOnly: true,
    medicalOrBiologicalDiagnosisApplied: false,
    comparisonDisclosure: B24_ILLUSTRATIVE_COMPARISON_DISCLOSURE,
    unitCostCredits: input.unitCostCredits,
  });
}

// ============================================================================
// 3. B24-R03 + Constraint 2: Deliverable & Physical Gift Reorder Version +
//    Full Per-Participant Consent & Adult-Majority Reconfirmation Inheritance
// ============================================================================

export interface B24DeliverableInheritanceInput {
  readonly deliverableKind: B24DeliverableKind;
  readonly title?: string | null;
  readonly sourceArtifactVersion: string;
  readonly sourceTemplateVersion: string;
  readonly sourcePolicyVersion: string;
  readonly sourceProvenanceSha256: string;
  readonly sourceVisibleAiLabel: string;
  readonly containsMemorialDeceasedSubject: boolean;
  readonly requiredParticipantIds: readonly string[];
  readonly activeAuthorizedParticipantIds: readonly string[];
  readonly withdrawnOrDeletedAssetIds: readonly string[];
  readonly unconfirmedCameOfAgeParticipantIds: readonly string[];
  readonly paidPermanentEntitlement: boolean;
  readonly dedicationNote?: string | null;
}

export interface B24DeliverableInheritanceResult {
  readonly allowed: boolean;
  readonly blockingReasonCodes: readonly string[];
  readonly inheritedArtifactVersion: string;
  readonly inheritedTemplateVersion: string;
  readonly inheritedPolicyVersion: string;
  readonly inheritedProvenanceSha256: string;
  readonly effectiveVisibleAiLabel: string;
  readonly inheritedParticipantIds: readonly string[];
  readonly versionAndAuthorizationInherited: boolean;
  readonly paidPermanentEntitlement: boolean;
}

export function evaluateB24DeliverableAndReorderInheritance(
  input: B24DeliverableInheritanceInput,
): B24DeliverableInheritanceResult {
  if (!(B24_DELIVERABLE_KINDS as readonly string[]).includes(input.deliverableKind)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Unsupported deliverableKind '${String(input.deliverableKind)}'`,
    );
  }
  const inheritedArtifactVersion = requireB24Identifier(
    input.sourceArtifactVersion,
    "sourceArtifactVersion",
    64,
  );
  const inheritedTemplateVersion = requireB24Identifier(
    input.sourceTemplateVersion,
    "sourceTemplateVersion",
    64,
  );
  const inheritedPolicyVersion = requireB24Identifier(
    input.sourcePolicyVersion,
    "sourcePolicyVersion",
    96,
  );
  const inheritedProvenanceSha256 = requireB24Sha256(
    input.sourceProvenanceSha256,
    "sourceProvenanceSha256",
  );
  const rawLabel = requireB24SafeText(input.sourceVisibleAiLabel, "sourceVisibleAiLabel", 240);
  assertB24NonMedicalIllustrativeComparison(
    [input.title, input.dedicationNote],
    "deliverableCopy",
  );
  assertB24NonManipulativeReminderCopy(
    [input.title, input.dedicationNote],
    "deliverableCopy",
  );

  const reasons: string[] = [];
  const needsMemorialPrefix =
    input.deliverableKind === "memorial_video" || input.containsMemorialDeceasedSubject;

  if (needsMemorialPrefix && !rawLabel.startsWith("AI 重构｜AI 生成合成")) {
    reasons.push("MEMORIAL_AI_RECONSTRUCTION_LABEL_REQUIRED");
  } else if (!rawLabel.startsWith("AI 生成合成") && !rawLabel.startsWith("AI 重构｜AI 生成合成")) {
    reasons.push("VISIBLE_AI_SYNTHETIC_LABEL_MISSING");
  }

  if (input.requiredParticipantIds.length === 0) {
    reasons.push("DELIVERABLE_PARTICIPANTS_EMPTY");
  }
  const authorizedSet = new Set(input.activeAuthorizedParticipantIds);
  for (const pid of input.requiredParticipantIds) {
    if (!authorizedSet.has(pid)) {
      reasons.push("PARTICIPANT_CONSENT_MISSING_OR_WITHDRAWN");
      break;
    }
  }
  if (input.withdrawnOrDeletedAssetIds.length > 0) {
    reasons.push("REFERENCED_ASSET_WITHDRAWN_OR_DELETED");
  }
  if (input.unconfirmedCameOfAgeParticipantIds.length > 0) {
    reasons.push("ADULT_MAJORITY_RECONFIRMATION_REQUIRED");
  }

  const uniqueReasons = Array.from(new Set(reasons));
  const allowed = uniqueReasons.length === 0;

  return Object.freeze({
    allowed,
    blockingReasonCodes: Object.freeze(uniqueReasons),
    inheritedArtifactVersion,
    inheritedTemplateVersion,
    inheritedPolicyVersion,
    inheritedProvenanceSha256,
    effectiveVisibleAiLabel: needsMemorialPrefix ? B24_MEMORIAL_VIDEO_AI_DISCLOSURE : rawLabel,
    inheritedParticipantIds: Object.freeze([...input.requiredParticipantIds]),
    versionAndAuthorizationInherited: allowed,
    paidPermanentEntitlement: input.paidPermanentEntitlement === true,
  });
}

// ============================================================================
// 4. B24-R04 + Constraint 1 + Negative Case 1: User-Controlled Reminder
//    Governance, Quiet Hours, Member-Level Mute, Bereavement/Estranged Cutoff,
//    and 1-Click HMAC Unsubscribe
// ============================================================================

export interface B24ReminderDispatchEvaluationInput {
  readonly nowIso: string;
  readonly utcOffsetMinutes: number;
  readonly reminderOptIn: boolean;
  readonly unsubscribedAt: string | null;
  readonly subscriptionExpired: boolean;
  readonly paused: boolean;
  readonly pausedUntilIso: string | null;
  readonly frequency: B24ReminderFrequency;
  readonly lastDispatchedAtIso: string | null;
  readonly quietHoursStartMinute: number;
  readonly quietHoursEndMinute: number;
  readonly ritualParticipantIds: readonly string[];
  readonly mutedParticipantIds: readonly string[];
  readonly memberSensitivityModes: Readonly<Record<string, B24MemberSensitivityMode>>;
  readonly unconfirmedCameOfAgeParticipantIds: readonly string[];
  readonly reminderCopyText: string;
}

export interface B24ReminderDispatchDecision {
  readonly dispatchAllowed: boolean;
  readonly suppressionReasons: readonly string[];
  readonly sensitiveModeActive: boolean;
  readonly harmfulAnniversaryPushBlocked: boolean;
  readonly activeDeliverableParticipantIds: readonly string[];
}

const MIN_FREQUENCY_GAP_MS: Readonly<Record<B24ReminderFrequency, number>> = Object.freeze({
  annual_once: 330 * 86_400_000,
  semi_annual: 165 * 86_400_000,
  quarterly: 80 * 86_400_000,
  before_date_7d_once: 330 * 86_400_000,
});

export function isWithinLocalQuietHours(params: {
  readonly nowIso: string;
  readonly utcOffsetMinutes: number;
  readonly quietHoursStartMinute: number;
  readonly quietHoursEndMinute: number;
}): boolean {
  if (params.quietHoursStartMinute === params.quietHoursEndMinute) {
    return false;
  }
  const nowMs = Date.parse(params.nowIso);
  const localDate = new Date(nowMs + params.utcOffsetMinutes * 60_000);
  const minuteOfDay = localDate.getUTCHours() * 60 + localDate.getUTCMinutes();
  if (params.quietHoursStartMinute < params.quietHoursEndMinute) {
    return (
      minuteOfDay >= params.quietHoursStartMinute &&
      minuteOfDay < params.quietHoursEndMinute
    );
  }
  // Overnight wrap-around (e.g. 22:00 [1320] -> 08:00 [480])
  return (
    minuteOfDay >= params.quietHoursStartMinute ||
    minuteOfDay < params.quietHoursEndMinute
  );
}

export function evaluateB24ReminderControlsAndDispatch(
  input: B24ReminderDispatchEvaluationInput,
): B24ReminderDispatchDecision {
  assertB24NonManipulativeReminderCopy([input.reminderCopyText], "reminderDispatch");
  assertB24NonMedicalIllustrativeComparison([input.reminderCopyText], "reminderDispatch");

  const nowMs = Date.parse(requireB24UtcIso(input.nowIso, "nowIso"));
  const reasons: string[] = [];
  let sensitiveModeActive = false;
  let harmfulAnniversaryPushBlocked = false;

  // Constraint 1 & Negative Case 1: Deceased / estranged members trigger immediate push cutoff & sensitive mode!
  for (const pid of input.ritualParticipantIds) {
    const mode = input.memberSensitivityModes[pid] ?? "standard";
    if (
      mode === "deceased_immediate_cutoff" ||
      mode === "estranged_immediate_cutoff"
    ) {
      sensitiveModeActive = true;
      harmfulAnniversaryPushBlocked = true;
      reasons.push("SENSITIVE_DECEASED_OR_ESTRANGED_MEMBER_IMMEDIATE_CUTOFF");
    } else if (mode === "sensitive_gentle_archive_only") {
      sensitiveModeActive = true;
      harmfulAnniversaryPushBlocked = true;
      reasons.push("SENSITIVE_ARCHIVE_ONLY_MODE_NO_PUSH");
    }
  }

  if (!input.reminderOptIn || input.unsubscribedAt !== null) {
    reasons.push("REMINDER_OPTED_OUT_OR_ONE_CLICK_UNSUBSCRIBED");
  }
  if (input.subscriptionExpired) {
    reasons.push("SUBSCRIPTION_EXPIRED_PROACTIVE_REMINDERS_PAUSED");
  }
  if (input.paused) {
    reasons.push("REMINDER_PAUSED_BY_USER");
  } else if (
    input.pausedUntilIso !== null &&
    Number.isFinite(Date.parse(input.pausedUntilIso)) &&
    Date.parse(input.pausedUntilIso) > nowMs
  ) {
    reasons.push("REMINDER_SNOOZED_UNTIL_FUTURE_TIMESTAMP");
  }

  // Constraint 2: Minor reaching legal majority halts reminders until adult self-reconfirms!
  if (input.unconfirmedCameOfAgeParticipantIds.length > 0) {
    reasons.push("ADULT_MAJORITY_RECONFIRMATION_REQUIRED");
  }

  const mutedSet = new Set(input.mutedParticipantIds);
  const activeParticipants = input.ritualParticipantIds.filter((pid) => !mutedSet.has(pid));
  if (activeParticipants.length === 0) {
    reasons.push("ALL_RITUAL_MEMBERS_MUTED");
  } else if (input.ritualParticipantIds.some((pid) => mutedSet.has(pid))) {
    reasons.push("MEMBER_LEVEL_SHIELD_ACTIVE");
  }

  if (
    isWithinLocalQuietHours({
      nowIso: input.nowIso,
      utcOffsetMinutes: input.utcOffsetMinutes,
      quietHoursStartMinute: input.quietHoursStartMinute,
      quietHoursEndMinute: input.quietHoursEndMinute,
    })
  ) {
    reasons.push("QUIET_HOURS_ACTIVE");
  }

  if (
    input.lastDispatchedAtIso !== null &&
    Number.isFinite(Date.parse(input.lastDispatchedAtIso))
  ) {
    const elapsed = nowMs - Date.parse(input.lastDispatchedAtIso);
    const minGap = MIN_FREQUENCY_GAP_MS[input.frequency];
    if (elapsed < minGap) {
      reasons.push("REMINDER_FREQUENCY_CAP_NOT_ELAPSED");
    }
  }

  const uniqueReasons = Array.from(new Set(reasons));
  return Object.freeze({
    dispatchAllowed: uniqueReasons.length === 0,
    suppressionReasons: Object.freeze(uniqueReasons),
    sensitiveModeActive,
    harmfulAnniversaryPushBlocked,
    activeDeliverableParticipantIds: Object.freeze(activeParticipants),
  });
}

export function mintB24OneClickUnsubscribeToken(params: {
  readonly tenantSecretHex: string;
  readonly tenantId: string;
  readonly ritualId: string;
  readonly ownerActorId: string;
}): string {
  const tenantId = requireB24Identifier(params.tenantId, "tenantId");
  const ritualId = requireB24Identifier(params.ritualId, "ritualId");
  const ownerActorId = requireB24Identifier(params.ownerActorId, "ownerActorId");
  const payload = `${tenantId}\n${ritualId}\n${ownerActorId}`;
  const payloadB64 = Buffer.from(payload, "utf8").toString("base64url");
  const macHex = createHmac("sha256", params.tenantSecretHex)
    .update(`ltm.b24.unsub.v2|${payload}`, "utf8")
    .digest("hex");
  return `b24unsub.${payloadB64}.${macHex}`;
}

export function extractB24UnsubscribeTokenTenantId(token: unknown): string | null {
  if (typeof token !== "string" || !token.startsWith("b24unsub.")) {
    return null;
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  try {
    const decoded = Buffer.from(parts[1], "base64url").toString("utf8");
    const nlParts = decoded.split("\n");
    if (nlParts.length === 3 && nlParts[0] && IDENTIFIER_PATTERN.test(nlParts[0])) {
      return nlParts[0];
    }
  } catch {
    return null;
  }
  return null;
}

export function verifyB24OneClickUnsubscribeToken(params: {
  readonly token: unknown;
  readonly resolveTenantSecretHex: (tenantId: string) => string | null;
}): {
  readonly valid: boolean;
  readonly tenantId: string | null;
  readonly ritualId: string | null;
  readonly ownerActorId: string | null;
} {
  if (typeof params.token !== "string" || !params.token.startsWith("b24unsub.")) {
    return { valid: false, tenantId: null, ritualId: null, ownerActorId: null };
  }
  const parts = params.token.split(".");
  if (parts.length !== 3) {
    return { valid: false, tenantId: null, ritualId: null, ownerActorId: null };
  }
  const [, payloadB64, providedMacHex] = parts;
  if (!payloadB64 || !providedMacHex || !HEX_SHA256_PATTERN.test(providedMacHex)) {
    return { valid: false, tenantId: null, ritualId: null, ownerActorId: null };
  }
  let decoded = "";
  try {
    decoded = Buffer.from(payloadB64, "base64url").toString("utf8");
  } catch {
    return { valid: false, tenantId: null, ritualId: null, ownerActorId: null };
  }
  const fields = decoded.split("\n");
  if (fields.length !== 3) {
    return { valid: false, tenantId: null, ritualId: null, ownerActorId: null };
  }
  const [tenantId, ritualId, ownerActorId] = fields;
  if (
    !tenantId ||
    !ritualId ||
    !ownerActorId ||
    !IDENTIFIER_PATTERN.test(tenantId) ||
    !IDENTIFIER_PATTERN.test(ritualId) ||
    !IDENTIFIER_PATTERN.test(ownerActorId)
  ) {
    return { valid: false, tenantId: null, ritualId: null, ownerActorId: null };
  }
  const secretHex = params.resolveTenantSecretHex(tenantId);
  if (!secretHex) {
    return { valid: false, tenantId: null, ritualId: null, ownerActorId: null };
  }
  const expectedMacHex = createHmac("sha256", secretHex)
    .update(`ltm.b24.unsub.v2|${decoded}`, "utf8")
    .digest("hex");
  const a = Buffer.from(providedMacHex, "hex");
  const b = Buffer.from(expectedMacHex, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return { valid: false, tenantId: null, ritualId: null, ownerActorId: null };
  }
  return { valid: true, tenantId, ritualId, ownerActorId };
}

// ============================================================================
// 5. B24-R05 + Constraints 2 & 3: Open-Format Family Archive Export,
//    Legacy Contact / Account Closure Plan, and Subscription Expiry Protection
// ============================================================================

export interface B24OpenArchiveItemInput {
  readonly itemId: string;
  readonly itemKind:
    | "annual_ritual_record"
    | "annual_comparison_reflection"
    | "family_deliverable"
    | "permanent_paid_work"
    | "narrative_letter";
  readonly title: string;
  readonly openMediaFormat: "JSON-LD" | "Markdown" | "PNG" | "JPEG" | "MP4" | "WebVTT";
  readonly relativeArchivePath: string;
  readonly contentSha256: string;
  readonly visibleAiLabel: string;
  readonly provenanceManifestSha256: string | null;
  readonly paidPermanent: boolean;
  readonly participantIds: readonly string[];
  readonly activeAuthorized: boolean;
  readonly containsUnconfirmedCameOfAgeSubject: boolean;
}

export interface B24OpenFormatArchivePackage {
  readonly archiveFormatStandard: "ltm.open-family-archive.bagit-jsonld.v1";
  readonly portableOfflineIndex: "index.html+README.md+manifest.jsonld";
  readonly platformLockIn: false;
  readonly privateB23DialogueTranscriptsExcluded: true;
  readonly exportedAt: string;
  readonly policyVersion: B24PolicyVersion;
  readonly includedItems: readonly Omit<
    B24OpenArchiveItemInput,
    "activeAuthorized" | "containsUnconfirmedCameOfAgeSubject"
  >[];
  readonly excludedRevokedOrUnconfirmedItemIds: readonly string[];
  readonly bagItPayloadOxumCount: number;
  readonly manifestSha256: string;
}

export function buildB24OpenFormatArchivePackage(params: {
  readonly exportedAt: string;
  readonly policyVersion?: B24PolicyVersion;
  readonly items: readonly B24OpenArchiveItemInput[];
}): B24OpenFormatArchivePackage {
  const exportedAt = requireB24UtcIso(params.exportedAt, "exportedAt");
  const policyVersion = parseB24PolicyVersion(params.policyVersion);

  const included: Omit<
    B24OpenArchiveItemInput,
    "activeAuthorized" | "containsUnconfirmedCameOfAgeSubject"
  >[] = [];
  const excludedIds: string[] = [];

  for (const item of params.items) {
    const itemId = requireB24Identifier(item.itemId, "item.itemId");
    if (!item.activeAuthorized || item.containsUnconfirmedCameOfAgeSubject) {
      excludedIds.push(itemId);
      continue;
    }
    const contentSha256 = requireB24Sha256(item.contentSha256, `item(${itemId}).contentSha256`);
    const visibleAiLabel = requireB24SafeText(
      item.visibleAiLabel,
      `item(${itemId}).visibleAiLabel`,
      240,
    );
    if (
      !visibleAiLabel.startsWith("AI 生成合成") &&
      !visibleAiLabel.startsWith("AI 重构｜AI 生成合成")
    ) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Open-format archive item '${itemId}' is missing mandatory affirmative AI generation disclosure`,
        { httpStatus: 422, details: { reasonCode: "ARCHIVE_ITEM_MISSING_AI_DISCLOSURE" } },
      );
    }
    if (/\.\.|^\/|\\/u.test(item.relativeArchivePath)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Unsafe relativeArchivePath '${item.relativeArchivePath}' in open archive export`,
      );
    }
    included.push(
      Object.freeze({
        itemId,
        itemKind: item.itemKind,
        title: requireB24SafeText(item.title, `item(${itemId}).title`, 200),
        openMediaFormat: item.openMediaFormat,
        relativeArchivePath: item.relativeArchivePath,
        contentSha256,
        visibleAiLabel,
        provenanceManifestSha256:
          item.provenanceManifestSha256 === null
            ? null
            : requireB24Sha256(
                item.provenanceManifestSha256,
                `item(${itemId}).provenanceManifestSha256`,
              ),
        paidPermanent: item.paidPermanent === true,
        participantIds: Object.freeze([...item.participantIds]),
      }),
    );
  }

  included.sort((a, b) => a.itemId.localeCompare(b.itemId));
  excludedIds.sort();

  const manifestSha256 = b24Sha256({
    archiveFormatStandard: "ltm.open-family-archive.bagit-jsonld.v1",
    policyVersion,
    exportedAt,
    includedItems: included as unknown as JsonValue,
    excludedRevokedOrUnconfirmedItemIds: excludedIds,
  });

  return Object.freeze({
    archiveFormatStandard: "ltm.open-family-archive.bagit-jsonld.v1",
    portableOfflineIndex: "index.html+README.md+manifest.jsonld",
    platformLockIn: false,
    privateB23DialogueTranscriptsExcluded: true,
    exportedAt,
    policyVersion,
    includedItems: Object.freeze(included),
    excludedRevokedOrUnconfirmedItemIds: Object.freeze(excludedIds),
    bagItPayloadOxumCount: included.length,
    manifestSha256,
  });
}

export interface B24LegacyContactAndClosureInput {
  readonly ownerActorId: string;
  readonly legacyStewardActorId: string | null;
  readonly stewardDisplayName: string | null;
  readonly stewardScope: B24StewardScope;
  readonly waitingPeriodDays: number;
  readonly closureDirective: B24ClosureDirective;
  readonly consentedTransferableDeliverableIds: readonly string[];
}

export interface B24ValidatedLegacyAndClosurePlan {
  readonly legacyStewardActorId: string | null;
  readonly stewardDisplayName: string | null;
  readonly stewardScope: B24StewardScope;
  readonly waitingPeriodDays: number;
  readonly closureDirective: B24ClosureDirective;
  readonly consentedTransferableDeliverableIds: readonly string[];
  readonly privateB23DialogueTransferAllowed: false;
  readonly newAiGenerationByStewardAllowed: false;
}

export function validateB24LegacyContactAndClosurePlan(
  input: B24LegacyContactAndClosureInput,
): B24ValidatedLegacyAndClosurePlan {
  const ownerActorId = requireB24Identifier(input.ownerActorId, "ownerActorId");
  const stewardId =
    input.legacyStewardActorId === null
      ? null
      : requireB24Identifier(input.legacyStewardActorId, "legacyStewardActorId");
  if (stewardId !== null && stewardId === ownerActorId) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "legacyStewardActorId must be a distinct designated contact, not ownerActorId",
    );
  }
  if (!(B24_STEWARD_SCOPES as readonly string[]).includes(input.stewardScope)) {
    throw new DomainError("VALIDATION_FAILED", `Invalid stewardScope '${String(input.stewardScope)}'`);
  }
  if (!(B24_CLOSURE_DIRECTIVES as readonly string[]).includes(input.closureDirective)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Invalid closureDirective '${String(input.closureDirective)}'`,
    );
  }
  if (
    input.closureDirective === "transfer_consented_works_to_steward_then_erase" &&
    stewardId === null
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "transfer_consented_works_to_steward_then_erase requires a designated legacyStewardActorId",
    );
  }
  if (
    !Number.isSafeInteger(input.waitingPeriodDays) ||
    input.waitingPeriodDays < 7 ||
    input.waitingPeriodDays > 730
  ) {
    throw new DomainError("VALIDATION_FAILED", "waitingPeriodDays must be an integer 7..730");
  }
  const stewardDisplayName =
    stewardId === null
      ? null
      : requireB24SafeText(input.stewardDisplayName ?? "Designated Family Steward", "stewardDisplayName", 120);

  const uniqueWorkIds = Array.from(
    new Set(
      input.consentedTransferableDeliverableIds.map((id, i) =>
        requireB24Identifier(id, `consentedTransferableDeliverableIds[${i}]`),
      ),
    ),
  );

  return Object.freeze({
    legacyStewardActorId: stewardId,
    stewardDisplayName,
    stewardScope: input.stewardScope,
    waitingPeriodDays: input.waitingPeriodDays,
    closureDirective: input.closureDirective,
    consentedTransferableDeliverableIds: Object.freeze(uniqueWorkIds),
    privateB23DialogueTransferAllowed: false,
    newAiGenerationByStewardAllowed: false,
  });
}

export interface B24SubscriptionExpiryEvaluation {
  readonly subscriptionStatus: "active" | "expired" | "cancelled";
  readonly proactiveRemindersPaused: boolean;
  readonly newSubscriptionRefreshQuotaPaused: boolean;
  readonly paidPermanentDeliverablesRetainedIds: readonly string[];
  readonly paidPermanentWorksDeletedCount: 0;
  readonly openFormatArchiveExportAllowed: true;
}

export function evaluateB24SubscriptionExpiryRetention(params: {
  readonly subscriptionStatus: "active" | "expired" | "cancelled";
  readonly paidPermanentDeliverableIds: readonly string[];
  readonly requestedDeletePaidPermanentIds?: readonly string[];
}): B24SubscriptionExpiryEvaluation {
  if (
    Array.isArray(params.requestedDeletePaidPermanentIds) &&
    params.requestedDeletePaidPermanentIds.length > 0
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B24 Constraint 3 violation: subscription expiry or downgrade must never delete paid permanent works",
      {
        httpStatus: 422,
        details: { reasonCode: "PAID_PERMANENT_WORK_DELETION_ON_SUBSCRIPTION_EXPIRY_FORBIDDEN" },
      },
    );
  }
  const isInactive =
    params.subscriptionStatus === "expired" || params.subscriptionStatus === "cancelled";
  const retained = Array.from(new Set(params.paidPermanentDeliverableIds)).sort();
  return Object.freeze({
    subscriptionStatus: params.subscriptionStatus,
    proactiveRemindersPaused: isInactive,
    newSubscriptionRefreshQuotaPaused: isInactive,
    paidPermanentDeliverablesRetainedIds: Object.freeze(retained),
    paidPermanentWorksDeletedCount: 0,
    openFormatArchiveExportAllowed: true,
  });
}
