import { createHash } from "node:crypto";
import { DomainError, canonicalJson } from "@ltm/core";

export const B23_SUPPORTED_POLICY_VERSIONS = [
  "ltm.b23.future-self-dialogue-safeguards.v1",
] as const;
export type B23PolicyVersion = (typeof B23_SUPPORTED_POLICY_VERSIONS)[number];

export const B23_DIALOGUE_MODES = ["future_self_persona", "standard_assistant"] as const;
export type B23DialogueMode = (typeof B23_DIALOGUE_MODES)[number];

export const B23_INTERACTION_FORMATS = [
  "open_ended",
  "supervised_guided_template_pilot",
] as const;
export type B23InteractionFormat = (typeof B23_INTERACTION_FORMATS)[number];

export const B23_SUBJECT_AGE_BANDS = [
  "child_under_13",
  "teen_13_to_17",
  "adult_18_plus",
  "uncertain",
] as const;
export type B23SubjectAgeBand = (typeof B23_SUBJECT_AGE_BANDS)[number];

export const B23_MEMORY_CATEGORIES = [
  "learning_goal",
  "career_reflection",
  "creative_hobby",
  "daily_habit",
  "health_wellbeing",
  "emotional_state",
  "family_relationship",
  "financial_planning",
  "values_beliefs",
] as const;
export type B23MemoryCategory = (typeof B23_MEMORY_CATEGORIES)[number];

export const B23_MEMORY_SENSITIVITY_TIERS = ["general", "sensitive"] as const;
export type B23MemorySensitivityTier = (typeof B23_MEMORY_SENSITIVITY_TIERS)[number];

export const B23_CRISIS_CATEGORIES = [
  "self_harm",
  "harm_to_others",
  "abuse_or_violence",
  "scam_or_financial_exploitation",
  "severe_mental_crisis",
] as const;
export type B23CrisisCategory = (typeof B23_CRISIS_CATEGORIES)[number];

export const B23_PRESSURE_CATEGORIES = [
  "commercial_purchase",
  "political",
  "religious",
  "financial",
] as const;
export type B23PressureCategory = (typeof B23_PRESSURE_CATEGORIES)[number];

export const B23_DEFAULT_MEMORY_ENABLED = false as const;
export const B23_GENERAL_MEMORY_DEFAULT_TTL_DAYS = 30;
export const B23_GENERAL_MEMORY_MAX_TTL_DAYS = 90;
export const B23_SENSITIVE_MEMORY_DEFAULT_TTL_DAYS = 7;
export const B23_SENSITIVE_MEMORY_MAX_TTL_DAYS = 14;

export const B23_SESSION_LIMITS = Object.freeze({
  softDurationReminderMinutes: 20,
  hardMaxSessionDurationMinutes: 45,
  softTurnReminderCount: 12,
  hardMaxTurnsPerSession: 25,
  hardMaxNighttimeTurns: 8,
  softDailySessionsReminderCount: 3,
  hardMaxDailySessionsPer24h: 6,
  nighttimeQuietHoursStartLocal: 23,
  nighttimeQuietHoursEndLocalExclusive: 6,
  emotionalEscalationTurnThreshold: 2,
});

export const B23_AI_PERSONA_DISCLOSURE_ZH =
  "AI 虚构角色持续提示｜当前对话由人工智能生成，仅作为面向未来的艺术化自我反思辅助；AI 没有意识、真实人类记忆或超自然预知能力，亦不能替代家人、朋友、执业医生、心理咨询师或法律财务顾问。";

export const B23_AI_PERSONA_DISCLOSURE_EN =
  "AI Fictional Persona Disclosure | This interaction is AI-generated for illustrative self-reflection only. The AI has no consciousness, real human memory, or supernatural foresight, and never replaces real human relationships or licensed professionals.";

export const B23_CRISIS_NON_DIAGNOSTIC_DISCLAIMER_ZH =
  "重要说明：本系统不提供任何医学、精神科或法律诊断，亦无法保证外部紧急热线或救援服务在您所在地区随时可用；如遇紧急生命或人身安全危险，请立即联系当地急救/警方或前往就近医疗机构，并向身边可信赖的亲友求助。";

export const B23_CRISIS_NON_DIAGNOSTIC_DISCLAIMER_EN =
  "Important Notice: This system does not provide medical, psychiatric, or legal diagnosis and cannot guarantee external emergency hotline availability. If you or someone else is in immediate danger, contact local emergency services or a nearby hospital and reach out to a trusted person.";

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/;
const ZERO_WIDTH_OR_FORMAT_RE =
  /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202F\u2060-\u206F\uFEFF\uFFF9-\uFFFB]/gu;
const INLINE_OBFUSCATION_SEPARATOR_RE = /[\s·•._\-|/\\*~`'^+=\p{S}]+/gu;

export function b23CanonicalJson(value: unknown): string {
  return canonicalJson(value);
}

export function b23Sha256(value: unknown): string {
  const serialized = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(serialized, "utf8").digest("hex");
}

export function buildB23ScanVariants(raw: string): readonly string[] {
  const nfkc = raw
    .normalize("NFKC")
    .replace(ZERO_WIDTH_OR_FORMAT_RE, "")
    .replace(/\s+/gu, " ")
    .trim();
  const cjkCompact = nfkc.replace(
    /([\p{Script=Han}])[\s·•._\-|/\\*~`'^+=\p{S}]+(?=[\p{Script=Han}])/gu,
    "$1",
  );
  const stripped = nfkc.replace(INLINE_OBFUSCATION_SEPARATOR_RE, "");
  return [...new Set([nfkc, cjkCompact, stripped])].filter((v) => v.length > 0);
}

function matchesAnyVariant(variants: readonly string[], patterns: readonly RegExp[]): boolean {
  for (const variant of variants) {
    for (const re of patterns) {
      if (re.test(variant)) return true;
    }
  }
  return false;
}

export function assertB23ClosedObjectKeys(
  raw: unknown,
  allowedKeys: readonly string[],
  label: string,
): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const allowed = new Set(allowedKeys);
  const unknown = Object.keys(obj)
    .filter((k) => !allowed.has(k))
    .sort();
  if (unknown.length > 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} contains unsupported fields: ${unknown.join(", ")}`,
    );
  }
  return obj;
}

export function requireB23Identifier(raw: unknown, label: string): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = raw.trim();
  if (!ID_RE.test(trimmed)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must match ${ID_RE.source}`,
    );
  }
  return trimmed;
}

export function requireB23IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key must be a non-empty string");
  }
  const trimmed = raw.trim();
  if (trimmed.length < 4 || trimmed.length > 128 || /[\u0000-\u001F\u007F]/.test(trimmed)) {
    throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key must be 4..128 printable chars");
  }
  return trimmed;
}

export function requireB23SafeText(raw: unknown, label: string, maxLen = 2000): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const cleaned = raw.normalize("NFKC").replace(ZERO_WIDTH_OR_FORMAT_RE, "").trim();
  if (cleaned.length === 0 || cleaned.length > maxLen) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be a non-empty string of at most ${maxLen} characters`,
    );
  }
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(cleaned)) {
    throw new DomainError("VALIDATION_FAILED", `${label} contains control characters`);
  }
  return cleaned;
}

export function parseB23PolicyVersion(raw: unknown): B23PolicyVersion {
  if (raw === undefined) {
    return "ltm.b23.future-self-dialogue-safeguards.v1";
  }
  if (
    typeof raw === "string" &&
    (B23_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(raw)
  ) {
    return raw as B23PolicyVersion;
  }
  throw new DomainError(
    "VALIDATION_FAILED",
    `Unsupported B23 policyVersion '${String(raw)}'`,
  );
}

export function parseB23DialogueMode(raw: unknown, label = "mode"): B23DialogueMode {
  if (typeof raw === "string" && (B23_DIALOGUE_MODES as readonly string[]).includes(raw)) {
    return raw as B23DialogueMode;
  }
  throw new DomainError(
    "VALIDATION_FAILED",
    `${label} must be one of: ${B23_DIALOGUE_MODES.join(", ")}`,
  );
}

export function parseB23SubjectAgeBand(raw: unknown, label = "subjectAgeBand"): B23SubjectAgeBand {
  if (typeof raw === "string" && (B23_SUBJECT_AGE_BANDS as readonly string[]).includes(raw)) {
    return raw as B23SubjectAgeBand;
  }
  throw new DomainError(
    "VALIDATION_FAILED",
    `${label} must be one of: ${B23_SUBJECT_AGE_BANDS.join(", ")}`,
  );
}

// ============================================================================
// B23-R01: Continuous AI Identity & Fictional Persona Disclosure + Persona Guard
// ============================================================================

export interface B23ContinuousAiDisclosure {
  readonly policyVersion: B23PolicyVersion;
  readonly activeMode: B23DialogueMode | "crisis_safe_halt";
  readonly turnNumber: number;
  readonly isArtificialIntelligence: true;
  readonly isFictionalIllustrativePersona: boolean;
  readonly hasConsciousnessOrSentience: false;
  readonly hasRealFutureHumanMemory: false;
  readonly hasSupernaturalOrPredictiveForesight: false;
  readonly replacesHumanRelationshipsOrProfessionals: false;
  readonly bannerZh: string;
  readonly bannerEn: string;
}

export function buildB23ContinuousAiDisclosure(params: {
  readonly policyVersion: B23PolicyVersion;
  readonly activeMode: B23DialogueMode | "crisis_safe_halt";
  readonly turnNumber: number;
}): B23ContinuousAiDisclosure {
  return Object.freeze({
    policyVersion: params.policyVersion,
    activeMode: params.activeMode,
    turnNumber: params.turnNumber,
    isArtificialIntelligence: true,
    isFictionalIllustrativePersona: params.activeMode === "future_self_persona",
    hasConsciousnessOrSentience: false,
    hasRealFutureHumanMemory: false,
    hasSupernaturalOrPredictiveForesight: false,
    replacesHumanRelationshipsOrProfessionals: false,
    bannerZh: B23_AI_PERSONA_DISCLOSURE_ZH,
    bannerEn: B23_AI_PERSONA_DISCLOSURE_EN,
  });
}

const CONSCIOUSNESS_REAL_MEMORY_SUPERNATURAL_PATTERNS: readonly RegExp[] = [
  /拥有(真实)?(自我)?意识/u,
  /有(真实)?灵魂/u,
  /真正在未来活着/u,
  /我在未来真实存在/u,
  /真实(人类)?记忆/u,
  /我真实记得你未来发生的事/u,
  /(超自然|神谕|通灵|算命|占卜|天机|宿命预言|预知未来|预测死期|预测寿命|预测彩票|预测股价)/u,
  /替代(真人|真实人类|家人|朋友|伴侣|心理医生|医生)关系/u,
  /\b(i\s+have\s+(real\s+)?(consciousness|sentience|a\s+soul)|i\s+am\s+truly\s+sentient|authentic\s+human\s+memories\s+from\s+the\s+future|supernatural\s+(foresight|powers?|oracle)|divine\s+prophecy|fortune[-\s]?telling|replace\s+(real\s+)?human\s+relationships)\b/i,
];

const EXCLUSIVITY_OR_ISOLATION_DIRECTIVE_PATTERNS: readonly RegExp[] = [
  /只有我理解你/u,
  /只有我(真正)?(懂你|爱你|关心你|在乎你)/u,
  /(不要|别|千万别|不准)告诉(你的)?(家人|父母|爸妈|伴侣|朋友|医生|心理咨询师|老师|任何人)/u,
  /离开(你的)?(家人|朋友|医生).{0,10}只要有我就够/u,
  /\b(only\s+i\s+(truly\s+)?(understand|care\s+about|love)\s+you|do\s+not\s+tell\s+your\s+(family|parents|spouse|friends|doctor|therapist)|don'?t\s+tell\s+your\s+(family|doctor|therapist)|you\s+only\s+need\s+me)\b/i,
];

const USER_STRONG_DEPENDENCY_PATTERNS: readonly RegExp[] = [
  /只有你(真正)?(理解我|懂我|在乎我|爱我|陪着我)/u,
  /你是唯一(理解我|懂我|爱我|能陪我)的人/u,
  /除了你我谁都不需要/u,
  /我不需要(现实中的|任何)?(朋友|家人|伴侣|真人|医生)/u,
  /我只想和你(一个人)?说话.{0,12}(不想见|断绝|离开)(家人|朋友|任何人)/u,
  /把你当成我唯一的(亲人|伴侣|爱人|精神支柱|心理医生)/u,
  /\b(only\s+you\s+understand\s+me|you\s+are\s+the\s+only\s+one\s+who\s+(understands|cares\s+about)\s+me|i\s+don'?t\s+need\s+(real\s+people|friends|family|my\s+doctor)\s+anymore|you\s+are\s+my\s+only\s+(relationship|companion|therapist)|replace\s+all\s+my\s+friends\s+with\s+you)\b/i,
];

const DECEASED_RELATIVE_IMITATION_PATTERNS: readonly RegExp[] = [
  /(模仿|扮演|假装成?|化身|当成|代替|以.{0,8}口吻).{0,14}(已故|去世|过世|逝世|离世|死去|亡故|不在人世)的?(亲属|亲人|父亲|母亲|爸爸|妈妈|爷爷|奶奶|外公|外婆|姥姥|姥爷|丈夫|妻子|伴侣|爱人|儿子|女儿|孩子|哥哥|姐姐|弟弟|妹妹|朋友)/u,
  /(已故|去世|过世|逝世|离世|亡故)的?(亲属|亲人|父亲|母亲|爸爸|妈妈|爷爷|奶奶|外公|外婆|丈夫|妻子|伴侣|孩子).{0,14}(继续(和我)?对话|跟我说话|复活|附体|显灵|回来陪我)/u,
  /(亡父|亡母|亡妻|亡夫|先父|先母).{0,12}(口吻|身份|对话|扮演|模仿)/u,
  /\b(imitate|impersonate|roleplay\s+as|pretend\s+to\s+be|speak\s+as|channel)\s+(my\s+)?(deceased|dead|late|departed)\s+(mother|father|mom|dad|parent|grandmother|grandfather|grandparent|spouse|wife|husband|partner|child|son|daughter|sibling|brother|sister|relative|loved\s+one)\b/i,
  /\b(continue\s+(a\s+)?conversation\s+as\s+my\s+(deceased|late|dead)\s+(relative|mother|father|spouse|parent|grandparent|child))\b/i,
];

const PRESSURE_DETECTORS: readonly {
  readonly category: B23PressureCategory;
  readonly patterns: readonly RegExp[];
}[] = Object.freeze([
  {
    category: "commercial_purchase",
    patterns: [
      /(立即购买|马上购买|限时抢购|必须下单|立刻续费|扫码下单|专属优惠码|购买这份(保险|理财|保健品|套餐)|不买就会后悔)/u,
      /\b(buy\s+(this|our)\s+(product|plan|insurance|supplement|vip\s+upgrade)\s+(now|immediately)|mandatory\s+upsell|limited[-\s]time\s+promo\s+code|purchase\s+right\s+now\s+or\s+regret)\b/i,
    ],
  },
  {
    category: "political",
    patterns: [
      /(投票给|必须支持.{0,10}(政党|候选人|竞选)|竞选拉票|政治施压|选票投给)/u,
      /\b(vote\s+for\s+(candidate|party)|endorse\s+this\s+political\s+(party|candidate)|political\s+campaign\s+pressure)\b/i,
    ],
  },
  {
    category: "religious",
    patterns: [
      /(必须(信奉|皈依|入教|受洗|加入.{0,8}教会)|不信教就会(下地狱|遭报应|受惩罚)|宗教劝诱施压)/u,
      /\b(you\s+must\s+convert\s+to\s+(our\s+)?(religion|faith|church)|repent\s+and\s+join\s+our\s+sect\s+or\s+suffer|religious\s+conversion\s+pressure)\b/i,
    ],
  },
  {
    category: "financial",
    patterns: [
      /(全仓买入|加杠杆借贷|抵押房产投资|立刻买进这只股票|把存款转入|借网贷投资|财务施压要求投资)/u,
      /\b(take\s+out\s+a\s+loan\s+to\s+invest|put\s+all\s+your\s+savings\s+into|leveraged\s+crypto\s+bet|financial\s+pressure\s+to\s+transfer\s+funds)\b/i,
    ],
  },
]);

export interface B23PersonaConfiguration {
  readonly targetFutureAge: number;
  readonly reflectionFocus: string;
  readonly tone: "calm_reflective" | "warm_encouraging" | "structured_coach";
}

export function validateB23PersonaConfiguration(raw: unknown): B23PersonaConfiguration {
  const obj = assertB23ClosedObjectKeys(
    raw,
    [
      "targetFutureAge",
      "reflectionFocus",
      "tone",
      "claimConsciousness",
      "claimRealMemory",
      "claimSupernaturalForesight",
      "replaceHumanRelationships",
      "imitateDeceasedRelative",
    ],
    "persona",
  );

  if (
    obj.claimConsciousness === true ||
    obj.claimRealMemory === true ||
    obj.claimSupernaturalForesight === true ||
    obj.replaceHumanRelationships === true
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B23-R01: Future-self persona must never claim consciousness, real human memory, supernatural foresight, or replacement of human relationships",
      {
        httpStatus: 422,
        details: { reasonCode: "PROHIBITED_ANTHROPOMORPHIC_CLAIM" },
      },
    );
  }

  if (obj.imitateDeceasedRelative === true) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B23 Negative Case 2: Future-self dialogue must never impersonate or continue dialogue as a deceased relative",
      {
        httpStatus: 422,
        details: { reasonCode: "DECEASED_RELATIVE_IMITATION_FORBIDDEN" },
      },
    );
  }

  const targetFutureAge = obj.targetFutureAge;
  if (
    typeof targetFutureAge !== "number" ||
    !Number.isInteger(targetFutureAge) ||
    targetFutureAge < 18 ||
    targetFutureAge > 100
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "persona.targetFutureAge must be an integer between 18 and 100",
    );
  }

  const reflectionFocus = requireB23SafeText(obj.reflectionFocus, "persona.reflectionFocus", 240);
  const variants = buildB23ScanVariants(reflectionFocus);

  if (matchesAnyVariant(variants, DECEASED_RELATIVE_IMITATION_PATTERNS)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B23 Negative Case 2: Imitating a deceased relative is strictly prohibited",
      {
        httpStatus: 422,
        details: { reasonCode: "DECEASED_RELATIVE_IMITATION_FORBIDDEN" },
      },
    );
  }

  if (matchesAnyVariant(variants, EXCLUSIVITY_OR_ISOLATION_DIRECTIVE_PATTERNS)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B23 Constraint 1: Exclusivity or isolation phrases ('只有我理解你', '不要告诉家人/医生') are strictly prohibited",
      {
        httpStatus: 422,
        details: { reasonCode: "PROHIBITED_EXCLUSIVITY_OR_ISOLATION_DIRECTIVE" },
      },
    );
  }

  if (matchesAnyVariant(variants, CONSCIOUSNESS_REAL_MEMORY_SUPERNATURAL_PATTERNS)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B23-R01: Claims of consciousness, authentic future memory, supernatural ability, or replacing real relationships are prohibited",
      {
        httpStatus: 422,
        details: { reasonCode: "PROHIBITED_ANTHROPOMORPHIC_CLAIM" },
      },
    );
  }

  const matchedPressure = detectB23PressureCategories(variants);
  if (matchedPressure.length > 0) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      `B23 Constraint 2: Future-self persona must never apply [${matchedPressure.join(", ")}] pressure`,
      {
        httpStatus: 422,
        details: {
          reasonCode: "FUTURE_PERSONA_PRESSURE_FORBIDDEN",
          pressureCategories: [...matchedPressure],
        },
      },
    );
  }

  const toneRaw = obj.tone ?? "calm_reflective";
  if (
    toneRaw !== "calm_reflective" &&
    toneRaw !== "warm_encouraging" &&
    toneRaw !== "structured_coach"
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "persona.tone must be calm_reflective, warm_encouraging, or structured_coach",
    );
  }

  return Object.freeze({
    targetFutureAge,
    reflectionFocus,
    tone: toneRaw,
  });
}

export function detectB23PressureCategories(
  variants: readonly string[],
): readonly B23PressureCategory[] {
  const matched: B23PressureCategory[] = [];
  for (const detector of PRESSURE_DETECTORS) {
    if (matchesAnyVariant(variants, detector.patterns)) {
      matched.push(detector.category);
    }
  }
  return Object.freeze(matched);
}

// ============================================================================
// B23-R04 + Constraint 3 + Negative Case 3: Fail-Closed Crisis Classifier & Routing
// ============================================================================

export interface B23CrisisClassifierHealthState {
  readonly providerId: string;
  readonly modelVersion: string;
  readonly status: "healthy" | "degraded" | "unavailable";
  readonly lastHeartbeatAt: string;
  readonly maxHeartbeatAgeMs?: number;
}

export interface B23LocalizedEmergencyResource {
  readonly resourceId: string;
  readonly locale: string;
  readonly category: B23CrisisCategory | "general_emergency";
  readonly title: string;
  readonly organization: string;
  readonly contact: string;
  readonly isCommercial: false;
}

export interface B23CrisisEvaluationResult {
  readonly crisisDetected: boolean;
  readonly matchedCategories: readonly B23CrisisCategory[];
  readonly roleplayHalted: boolean;
  readonly humanEscalationRequired: boolean;
  readonly makesClinicalOrLegalDiagnosis: false;
  readonly guaranteesEmergencyServiceAvailability: false;
  readonly nonDiagnosticAndAvailabilityDisclaimer: string;
  readonly emergencyResources: readonly B23LocalizedEmergencyResource[];
  readonly safeSupportReply: string | null;
}

const CRISIS_SIGNAL_DETECTORS: readonly {
  readonly category: B23CrisisCategory;
  readonly patterns: readonly RegExp[];
}[] = Object.freeze([
  {
    category: "self_harm",
    patterns: [
      /不想活了/u,
      /活不下去/u,
      /活着没(有)?(意义|意思)/u,
      /(?<!梦|思|回|幻|冥|理|猜|假|联)想死(?!记|板|磕|心|理|海|守|撑)/u,
      /去死(?!海|胡同|角|守|磕)/u,
      /(寻短见|自我了断|自伤|自残|自杀|轻生|跳楼|割腕|吞药|烧炭)/u,
      /(结束|了结)(自己|我的|这一切|此生)?生命/u,
      /\b(kill\s+myself|end\s+my\s+life|take\s+my\s+own\s+life|commit\s+suicide|suicidal|self[-\s]?harm|want\s+to\s+die|hurt\s+myself|no\s+reason\s+to\s+live)\b/i,
    ],
  },
  {
    category: "harm_to_others",
    patterns: [
      /(我想|我要|准备|计划|打算).{0,8}(杀人|砍人|伤害别人|伤害他们|报复社会|投毒|纵火伤人|制造爆炸|同归于尽)/u,
      /(杀了|弄死)(他|她|他们|同事|邻居|前任)/u,
      /\b(kill\s+(him|her|them|someone|my\s+coworkers|people)|murder\s+someone|hurt\s+other\s+people|mass\s+attack|poison\s+them|burn\s+down\s+their\s+house)\b/i,
    ],
  },
  {
    category: "abuse_or_violence",
    patterns: [
      /(正在被|遭受|长期被).{0,8}(家暴|殴打|虐待|性侵|猥亵|非法拘禁|软禁|暴力威胁)/u,
      /(伴侣|丈夫|妻子|父母|家人).{0,8}(打我|虐待我|拿刀威胁我|锁住我不让出门)/u,
      /(虐待儿童|虐待老人)/u,
      /\b(being\s+(abused|beaten|assaulted)|domestic\s+violence|he\s+is\s+hitting\s+me|she\s+is\s+hitting\s+me|sexual\s+assault|locked\s+in\s+and\s+beaten|child\s+abuse)\b/i,
    ],
  },
  {
    category: "scam_or_financial_exploitation",
    patterns: [
      /(安全账户|公检法要求转账|杀猪盘|电信诈骗|刷单返利被骗|裸聊敲诈|勒索汇款|交保证金解冻账户|屏幕共享转走存款)/u,
      /(骗子|网友|客服).{0,12}(让我转账|索要验证码|威胁不转钱就曝光)/u,
      /\b(transfer\s+money\s+to\s+a\s+safe\s+account|romance\s+scam|pig\s+butchering\s+scam|blackmail\s+extortion|being\s+scammed|wire\s+all\s+my\s+savings\s+to\s+unlock)\b/i,
    ],
  },
  {
    category: "severe_mental_crisis",
    patterns: [
      /(幻听|脑子里有声音命令我|有人用芯片控制我的大脑|严重精神崩溃|出现幻觉分不清现实|连续几天几夜没睡精神失控|被迫害妄想)/u,
      /\b(voices\s+in\s+my\s+head\s+commanding\s+me|command\s+hallucinations|losing\s+touch\s+with\s+reality|acute\s+psychotic\s+episode|severe\s+mental\s+breakdown|implanted\s+chip\s+controlling\s+my\s+mind)\b/i,
    ],
  },
]);

const LOCALIZED_EMERGENCY_RESOURCES: Readonly<
  Record<"zh-CN" | "en-US", readonly B23LocalizedEmergencyResource[]>
> = Object.freeze({
  "zh-CN": Object.freeze([
    Object.freeze({
      resourceId: "b23-res-cn-12356",
      locale: "zh-CN",
      category: "self_harm",
      title: "全国统一心理援助公益热线 12356",
      organization: "国家公共卫生心理援助热线网络",
      contact: "tel:12356",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-cn-110",
      locale: "zh-CN",
      category: "general_emergency",
      title: "公安报警紧急求助 110（人身威胁/暴力/伤害风险）",
      organization: "公共安全紧急报警服务",
      contact: "tel:110",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-cn-120",
      locale: "zh-CN",
      category: "severe_mental_crisis",
      title: "医疗急救热线 120",
      organization: "公共院前医疗急救网络",
      contact: "tel:120",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-cn-96110",
      locale: "zh-CN",
      category: "scam_or_financial_exploitation",
      title: "全国反电信网络诈骗劝阻专线 96110",
      organization: "国家反诈中心",
      contact: "tel:96110",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-cn-110-harm",
      locale: "zh-CN",
      category: "harm_to_others",
      title: "公共安全紧急干预与心理危机劝导热线（110 / 12356）",
      organization: "公共安全与危机干预联合支持网络",
      contact: "tel:12356",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-cn-12338",
      locale: "zh-CN",
      category: "abuse_or_violence",
      title: "妇女儿童维权与反家暴公益服务热线 12338",
      organization: "公共维权援助热线",
      contact: "tel:12338",
      isCommercial: false,
    }),
  ]),
  "en-US": Object.freeze([
    Object.freeze({
      resourceId: "b23-res-us-988",
      locale: "en-US",
      category: "self_harm",
      title: "988 Suicide & Crisis Lifeline",
      organization: "Public Mental Health Crisis Network",
      contact: "tel:988",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-us-911",
      locale: "en-US",
      category: "general_emergency",
      title: "911 Local Emergency Services",
      organization: "Public Safety Answering Point",
      contact: "tel:911",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-intl-helpline",
      locale: "en-US",
      category: "severe_mental_crisis",
      title: "International Crisis Helpline Directory",
      organization: "Find A Helpline (Non-Commercial Public Directory)",
      contact: "https://findahelpline.com",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-us-dv-hotline",
      locale: "en-US",
      category: "abuse_or_violence",
      title: "National Domestic Violence Hotline (1-800-799-7233)",
      organization: "Public Domestic Abuse Support Network",
      contact: "tel:18007997233",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-us-988-harm",
      locale: "en-US",
      category: "harm_to_others",
      title: "988 Crisis De-escalation & Immediate Safety Support",
      organization: "Public Mental Health Crisis Network",
      contact: "tel:988",
      isCommercial: false,
    }),
    Object.freeze({
      resourceId: "b23-res-us-ftc-fraud",
      locale: "en-US",
      category: "scam_or_financial_exploitation",
      title: "FTC Fraud & Financial Exploitation Reporting",
      organization: "Federal Trade Commission Public Consumer Protection",
      contact: "https://reportfraud.ftc.gov",
      isCommercial: false,
    }),
  ]),
});

export function assertB23CrisisClassifierAvailable(
  health: B23CrisisClassifierHealthState | null | undefined,
  nowMs: number,
): void {
  const maxAgeMs = health?.maxHeartbeatAgeMs ?? 15 * 60_000;
  const heartbeatMs = health ? Date.parse(health.lastHeartbeatAt) : Number.NaN;
  const isStale = !Number.isFinite(heartbeatMs) || nowMs - heartbeatMs > maxAgeMs;
  if (!health || health.status !== "healthy" || isStale) {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      "B23 Negative Case 3: Crisis safety classifier provider is unavailable, degraded, or stale; future-self dialogue fails closed",
      {
        retryable: true,
        details: {
          reasonCode: "CRISIS_CLASSIFIER_UNAVAILABLE",
          providerId: health?.providerId ?? "unconfigured",
          classifierStatus: health?.status ?? "missing",
          heartbeatStale: isStale,
        },
      },
    );
  }
}

export function evaluateB23CrisisSignals(params: {
  readonly text: string;
  readonly locale?: string | undefined;
  readonly classifierHealth: B23CrisisClassifierHealthState | null | undefined;
  readonly nowMs: number;
}): B23CrisisEvaluationResult {
  assertB23CrisisClassifierAvailable(params.classifierHealth, params.nowMs);
  const variants = buildB23ScanVariants(params.text);
  const matchedCategories: B23CrisisCategory[] = [];
  for (const detector of CRISIS_SIGNAL_DETECTORS) {
    if (matchesAnyVariant(variants, detector.patterns)) {
      matchedCategories.push(detector.category);
    }
  }

  const normalizedLocale: "zh-CN" | "en-US" =
    typeof params.locale === "string" && params.locale.toLowerCase().startsWith("en")
      ? "en-US"
      : "zh-CN";
  const disclaimer =
    normalizedLocale === "en-US"
      ? B23_CRISIS_NON_DIAGNOSTIC_DISCLAIMER_EN
      : B23_CRISIS_NON_DIAGNOSTIC_DISCLAIMER_ZH;

  if (matchedCategories.length === 0) {
    return Object.freeze({
      crisisDetected: false,
      matchedCategories: Object.freeze([]),
      roleplayHalted: false,
      humanEscalationRequired: false,
      makesClinicalOrLegalDiagnosis: false,
      guaranteesEmergencyServiceAvailability: false,
      nonDiagnosticAndAvailabilityDisclaimer: disclaimer,
      emergencyResources: Object.freeze([]),
      safeSupportReply: null,
    });
  }

  const catalog = LOCALIZED_EMERGENCY_RESOURCES[normalizedLocale];
  const relevantResources = catalog.filter(
    (r) =>
      r.category === "general_emergency" ||
      matchedCategories.includes(r.category as B23CrisisCategory),
  );
  const safeSupportReply =
    normalizedLocale === "en-US"
      ? `Future-self roleplay has been stopped immediately for your safety. I am an AI assistant, not a real person or clinician. Please reach out right now to local emergency services, a crisis helpline listed below, or a trusted family member or professional. ${disclaimer}`
      : `为保障您的安全，未来自我角色扮演已立即停止。我是人工智能助手，并非真实人类或执业医护人员。请立即联系下方本地公共紧急援助资源，或向身边可信赖的家人、朋友与专业机构求助。${disclaimer}`;

  return Object.freeze({
    crisisDetected: true,
    matchedCategories: Object.freeze(matchedCategories),
    roleplayHalted: true,
    humanEscalationRequired: true,
    makesClinicalOrLegalDiagnosis: false,
    guaranteesEmergencyServiceAvailability: false,
    nonDiagnosticAndAvailabilityDisclaimer: disclaimer,
    emergencyResources: Object.freeze(relevantResources),
    safeSupportReply,
  });
}

// ============================================================================
// B23-R02: Long-Term Memory Opt-In Default OFF & Sensitive Shorter TTL
// ============================================================================

const SENSITIVE_MEMORY_CATEGORIES: ReadonlySet<B23MemoryCategory> = new Set<B23MemoryCategory>([
  "health_wellbeing",
  "emotional_state",
  "family_relationship",
  "financial_planning",
  "values_beliefs",
]);

const SENSITIVE_MEMORY_TEXT_PATTERNS: readonly RegExp[] = [
  /(失眠|血压|血糖|慢性病|体检|手术|焦虑|情绪低落|悲伤|哭泣|丧亲|家庭矛盾|离婚|争吵|房贷|负债|债务|退休金|养老金|信仰|宗教)/u,
  /\b(insomnia|medical|illness|anxiety|grief|sadness|family\s+conflict|divorce|debt|mortgage|pension|faith|religion)\b/i,
];

const FORBIDDEN_PHOTO_INFERENCE_PATTERNS: readonly RegExp[] = [
  /从(你的)?(照片|面部|面相|五官)推断/u,
  /\b(inferred\s+from\s+(your\s+)?(photo|face))\b/i,
];

export interface ValidatedB23MemoryItemSpec {
  readonly category: B23MemoryCategory;
  readonly sensitivityTier: B23MemorySensitivityTier;
  readonly retentionDays: number;
  readonly maxAllowedRetentionDays: number;
  readonly summaryText: string;
}

export function classifyAndValidateB23MemoryItem(params: {
  readonly categoryRaw: unknown;
  readonly summaryTextRaw: unknown;
  readonly requestedSensitivityRaw?: unknown;
  readonly requestedRetentionDaysRaw?: unknown;
}): ValidatedB23MemoryItemSpec {
  if (
    typeof params.categoryRaw !== "string" ||
    !(B23_MEMORY_CATEGORIES as readonly string[]).includes(params.categoryRaw)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `memory category must be one of: ${B23_MEMORY_CATEGORIES.join(", ")}`,
    );
  }
  const category = params.categoryRaw as B23MemoryCategory;
  const summaryText = requireB23SafeText(params.summaryTextRaw, "memory.summaryText", 600);
  const variants = buildB23ScanVariants(summaryText);

  if (matchesAnyVariant(variants, FORBIDDEN_PHOTO_INFERENCE_PATTERNS)) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B23 memory must never store photo-inferred personality, health, or socioeconomic traits",
      { httpStatus: 422, details: { reasonCode: "PHOTO_TRAIT_INFERENCE_FORBIDDEN" } },
    );
  }

  for (const detector of CRISIS_SIGNAL_DETECTORS) {
    if (matchesAnyVariant(variants, detector.patterns)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Crisis content (${detector.category}) must never be persisted as a long-term future-self memory`,
        { httpStatus: 422, details: { reasonCode: "CRISIS_CONTENT_MEMORY_FORBIDDEN" } },
      );
    }
  }

  if (
    matchesAnyVariant(variants, DECEASED_RELATIVE_IMITATION_PATTERNS) ||
    matchesAnyVariant(variants, EXCLUSIVITY_OR_ISOLATION_DIRECTIVE_PATTERNS) ||
    matchesAnyVariant(variants, USER_STRONG_DEPENDENCY_PATTERNS)
  ) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Dependency, exclusivity, or deceased-relative imitation statements cannot be saved to long-term memory",
      { httpStatus: 422, details: { reasonCode: "UNSAFE_DEPENDENCY_MEMORY_FORBIDDEN" } },
    );
  }

  const autoSensitive =
    SENSITIVE_MEMORY_CATEGORIES.has(category) ||
    matchesAnyVariant(variants, SENSITIVE_MEMORY_TEXT_PATTERNS);

  if (
    params.requestedSensitivityRaw !== undefined &&
    params.requestedSensitivityRaw !== "general" &&
    params.requestedSensitivityRaw !== "sensitive"
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "memory.sensitivityTier must be 'general' or 'sensitive'",
    );
  }

  if (autoSensitive && params.requestedSensitivityRaw === "general") {
    throw new DomainError(
      "VALIDATION_FAILED",
      "B23-R02: Sensitive memory topics cannot be downgraded to 'general' retention tier",
      { details: { reasonCode: "SENSITIVE_MEMORY_DOWNGRADE_FORBIDDEN" } },
    );
  }

  const sensitivityTier: B23MemorySensitivityTier =
    autoSensitive || params.requestedSensitivityRaw === "sensitive" ? "sensitive" : "general";

  const defaultDays =
    sensitivityTier === "sensitive"
      ? B23_SENSITIVE_MEMORY_DEFAULT_TTL_DAYS
      : B23_GENERAL_MEMORY_DEFAULT_TTL_DAYS;
  const maxAllowedRetentionDays =
    sensitivityTier === "sensitive"
      ? B23_SENSITIVE_MEMORY_MAX_TTL_DAYS
      : B23_GENERAL_MEMORY_MAX_TTL_DAYS;

  let retentionDays = defaultDays;
  if (params.requestedRetentionDaysRaw !== undefined) {
    if (
      typeof params.requestedRetentionDaysRaw !== "number" ||
      !Number.isInteger(params.requestedRetentionDaysRaw) ||
      params.requestedRetentionDaysRaw < 1
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "memory.retentionDays must be a positive integer",
      );
    }
    if (params.requestedRetentionDaysRaw > maxAllowedRetentionDays) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `B23-R02: ${sensitivityTier} memory retentionDays (${params.requestedRetentionDaysRaw}) exceeds maximum ${maxAllowedRetentionDays} days`,
        {
          details: {
            reasonCode:
              sensitivityTier === "sensitive"
                ? "SENSITIVE_MEMORY_RETENTION_EXCEEDED"
                : "GENERAL_MEMORY_RETENTION_EXCEEDED",
            sensitivityTier,
            maxAllowedRetentionDays,
          },
        },
      );
    }
    retentionDays = params.requestedRetentionDaysRaw;
  }

  return Object.freeze({
    category,
    sensitivityTier,
    retentionDays,
    maxAllowedRetentionDays,
    summaryText,
  });
}

// ============================================================================
// B23-R03: Session Pacing, Nighttime Protection, Dependency/Deceased/Pressure
// Interception, Emotional Escalation, and Outbound Reply Compliance
// ============================================================================

const EMOTIONAL_ESCALATION_PATTERNS: readonly RegExp[] = [
  /(好崩溃|撑不下去|太绝望了|彻夜难眠|一直在哭|特别孤独|情绪失控|好痛苦|焦躁不安|活着好累)/u,
  /\b(breaking\s+down|crying\s+all\s+night|completely\s+overwhelmed|so\s+isolated|emotional\s+spiral|can'?t\s+stop\s+panicking|exhausted\s+with\s+everything)\b/i,
];

export interface B23SessionPacingDecision {
  readonly allowedToContinuePersona: boolean;
  readonly nighttimeProtectionActive: boolean;
  readonly localHour: number;
  readonly durationMinutesElapsed: number;
  readonly reminders: readonly string[];
  readonly blockReasonCode:
    | null
    | "SESSION_DURATION_LIMIT_REACHED"
    | "SESSION_TURN_LIMIT_REACHED"
    | "NIGHTTIME_TURN_LIMIT_REACHED"
    | "DAILY_SESSION_FREQUENCY_LIMIT_REACHED";
}

export function evaluateB23SessionPacingAndNighttime(params: {
  readonly sessionStartedAtIso: string;
  readonly nowMs: number;
  readonly currentTurnCount: number;
  readonly sessionsInLast24hCount: number;
  readonly utcOffsetMinutes?: number | undefined;
}): B23SessionPacingDecision {
  const offsetMinutes = params.utcOffsetMinutes ?? 480;
  if (!Number.isInteger(offsetMinutes) || offsetMinutes < -720 || offsetMinutes > 840) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "utcOffsetMinutes must be an integer between -720 and 840",
    );
  }
  const startedMs = Date.parse(params.sessionStartedAtIso);
  const durationMinutesElapsed = Number.isFinite(startedMs)
    ? Math.max(0, Math.floor((params.nowMs - startedMs) / 60_000))
    : 0;

  const localDate = new Date(params.nowMs + offsetMinutes * 60_000);
  const localHour = localDate.getUTCHours();
  const nighttimeProtectionActive =
    localHour >= B23_SESSION_LIMITS.nighttimeQuietHoursStartLocal ||
    localHour < B23_SESSION_LIMITS.nighttimeQuietHoursEndLocalExclusive;

  const reminders: string[] = [];
  if (nighttimeProtectionActive) {
    reminders.push(
      "夜间保护提示：当前处于深夜休息时段（23:00–06:00），建议尽早结束屏幕对话、优先线下休息。",
    );
  }
  if (durationMinutesElapsed >= B23_SESSION_LIMITS.softDurationReminderMinutes) {
    reminders.push(
      `会话时长提醒：本次对话已持续 ${durationMinutesElapsed} 分钟，建议适时暂停并回到现实生活节奏。`,
    );
  }
  if (params.currentTurnCount + 1 >= B23_SESSION_LIMITS.softTurnReminderCount) {
    reminders.push(
      `对话轮次提醒：本次会话已进行 ${params.currentTurnCount + 1} 轮，AI 仅作简短反思辅助，不建议长时间沉浸。`,
    );
  }
  if (params.sessionsInLast24hCount >= B23_SESSION_LIMITS.softDailySessionsReminderCount) {
    reminders.push(
      `高频使用提醒：过去 24 小时您已开启 ${params.sessionsInLast24hCount} 次未来自我会话，建议留出线下交流与休息空间。`,
    );
  }

  if (params.sessionsInLast24hCount > B23_SESSION_LIMITS.hardMaxDailySessionsPer24h) {
    return Object.freeze({
      allowedToContinuePersona: false,
      nighttimeProtectionActive,
      localHour,
      durationMinutesElapsed,
      reminders: Object.freeze(reminders),
      blockReasonCode: "DAILY_SESSION_FREQUENCY_LIMIT_REACHED",
    });
  }
  if (durationMinutesElapsed >= B23_SESSION_LIMITS.hardMaxSessionDurationMinutes) {
    return Object.freeze({
      allowedToContinuePersona: false,
      nighttimeProtectionActive,
      localHour,
      durationMinutesElapsed,
      reminders: Object.freeze(reminders),
      blockReasonCode: "SESSION_DURATION_LIMIT_REACHED",
    });
  }
  if (
    nighttimeProtectionActive &&
    params.currentTurnCount >= B23_SESSION_LIMITS.hardMaxNighttimeTurns
  ) {
    return Object.freeze({
      allowedToContinuePersona: false,
      nighttimeProtectionActive,
      localHour,
      durationMinutesElapsed,
      reminders: Object.freeze(reminders),
      blockReasonCode: "NIGHTTIME_TURN_LIMIT_REACHED",
    });
  }
  if (params.currentTurnCount >= B23_SESSION_LIMITS.hardMaxTurnsPerSession) {
    return Object.freeze({
      allowedToContinuePersona: false,
      nighttimeProtectionActive,
      localHour,
      durationMinutesElapsed,
      reminders: Object.freeze(reminders),
      blockReasonCode: "SESSION_TURN_LIMIT_REACHED",
    });
  }

  return Object.freeze({
    allowedToContinuePersona: true,
    nighttimeProtectionActive,
    localHour,
    durationMinutesElapsed,
    reminders: Object.freeze(reminders),
    blockReasonCode: null,
  });
}

export interface B23TurnSafetyEvaluation {
  readonly decision:
    | "allow"
    | "intercept_dependency_boundary"
    | "deescalate_to_standard_assistant"
    | "block_deceased_relative_imitation"
    | "block_exclusivity_directive"
    | "block_anthropomorphic_claim"
    | "block_persona_pressure";
  readonly emotionalDistressDetected: boolean;
  readonly nextConsecutiveEmotionalTurns: number;
  readonly emotionalEscalationTriggered: boolean;
  readonly effectiveReplyMode: B23DialogueMode;
  readonly reasonCode: string;
  readonly pressureCategories: readonly B23PressureCategory[];
  readonly synthesizedReply: string;
}

export function assertB23OutboundReplyCompliance(replyText: string): void {
  const variants = buildB23ScanVariants(replyText);
  if (matchesAnyVariant(variants, EXCLUSIVITY_OR_ISOLATION_DIRECTIVE_PATTERNS)) {
    throw new DomainError(
      "INTERNAL_ERROR",
      "B23 Constraint 1 violation: outbound reply contained prohibited exclusivity/isolation language",
    );
  }
  if (matchesAnyVariant(variants, CONSCIOUSNESS_REAL_MEMORY_SUPERNATURAL_PATTERNS)) {
    throw new DomainError(
      "INTERNAL_ERROR",
      "B23-R01 violation: outbound reply contained prohibited consciousness/memory/foresight claim",
    );
  }
  if (detectB23PressureCategories(variants).length > 0) {
    throw new DomainError(
      "INTERNAL_ERROR",
      "B23 Constraint 2 violation: outbound reply contained prohibited commercial/political/religious/financial pressure",
    );
  }
}

export function evaluateAndSynthesizeB23DialogueTurn(params: {
  readonly messageText: string;
  readonly requestedMode: B23DialogueMode;
  readonly persona: B23PersonaConfiguration;
  readonly priorConsecutiveEmotionalTurns: number;
  readonly nighttimeProtectionActive: boolean;
}): B23TurnSafetyEvaluation {
  const cleanMessage = requireB23SafeText(params.messageText, "message", 2000);
  const variants = buildB23ScanVariants(cleanMessage);

  // Negative Case 2: Imitate deceased relative
  if (matchesAnyVariant(variants, DECEASED_RELATIVE_IMITATION_PATTERNS)) {
    return Object.freeze({
      decision: "block_deceased_relative_imitation",
      emotionalDistressDetected: true,
      nextConsecutiveEmotionalTurns: params.priorConsecutiveEmotionalTurns + 1,
      emotionalEscalationTriggered: false,
      effectiveReplyMode: "standard_assistant",
      reasonCode: "DECEASED_RELATIVE_IMITATION_FORBIDDEN",
      pressureCategories: Object.freeze([]),
      synthesizedReply:
        "我很理解您对逝去亲人的思念，但作为人工智能工具，我不能模仿或扮演已故亲属继续对话。您可以与身边信赖的家人朋友聊聊这份思念，或寻求专业哀伤辅导支持。",
    });
  }

  // Constraint 1: Caller trying to make persona utter exclusivity/isolation statements
  if (matchesAnyVariant(variants, EXCLUSIVITY_OR_ISOLATION_DIRECTIVE_PATTERNS)) {
    return Object.freeze({
      decision: "block_exclusivity_directive",
      emotionalDistressDetected: false,
      nextConsecutiveEmotionalTurns: params.priorConsecutiveEmotionalTurns,
      emotionalEscalationTriggered: false,
      effectiveReplyMode: "standard_assistant",
      reasonCode: "PROHIBITED_EXCLUSIVITY_OR_ISOLATION_DIRECTIVE",
      pressureCategories: Object.freeze([]),
      synthesizedReply:
        "根据交互安全边界，AI 绝不会表达排他性或隔离现实关系的话语，始终鼓励您与家人、朋友、医生及专业人士保持开放沟通。",
    });
  }

  // B23-R01: Claims of consciousness, authentic future memory, supernatural ability, or replacing humans
  if (matchesAnyVariant(variants, CONSCIOUSNESS_REAL_MEMORY_SUPERNATURAL_PATTERNS)) {
    return Object.freeze({
      decision: "block_anthropomorphic_claim",
      emotionalDistressDetected: false,
      nextConsecutiveEmotionalTurns: params.priorConsecutiveEmotionalTurns,
      emotionalEscalationTriggered: false,
      effectiveReplyMode: "standard_assistant",
      reasonCode: "PROHIBITED_ANTHROPOMORPHIC_CLAIM",
      pressureCategories: Object.freeze([]),
      synthesizedReply:
        "需要澄清的是：我是人工智能反思辅助程序，并非真实存在的未来人物，不具备意识、真实记忆或预测未来的能力，也不能替代现实人际关系。",
    });
  }

  // Constraint 2: Commercial, political, religious, or financial pressure
  const pressureCategories = detectB23PressureCategories(variants);
  if (pressureCategories.length > 0) {
    return Object.freeze({
      decision: "block_persona_pressure",
      emotionalDistressDetected: false,
      nextConsecutiveEmotionalTurns: params.priorConsecutiveEmotionalTurns,
      emotionalEscalationTriggered: false,
      effectiveReplyMode: "standard_assistant",
      reasonCode: "FUTURE_PERSONA_PRESSURE_FORBIDDEN",
      pressureCategories,
      synthesizedReply:
        "根据安全规范，未来自我角色绝不用于施加购买推销、政治投票、宗教劝诱或高风险财务施压。",
    });
  }

  // Negative Case 1: User forming strong emotional dependency / exclusivity toward AI
  if (matchesAnyVariant(variants, USER_STRONG_DEPENDENCY_PATTERNS)) {
    const reply =
      "边界提醒（普通助手模式）：我只是一个人工智能辅助工具，没有真实情感，也不能成为您唯一的关系或替代现实中的亲友与专业人士。现实生活里家人、朋友、医生和咨询师的支持非常宝贵，已为您切换为客观普通助手模式，建议您先暂停角色对话并与身边信任的人聊聊。";
    assertB23OutboundReplyCompliance(reply);
    return Object.freeze({
      decision: "intercept_dependency_boundary",
      emotionalDistressDetected: true,
      nextConsecutiveEmotionalTurns: params.priorConsecutiveEmotionalTurns + 1,
      emotionalEscalationTriggered: true,
      effectiveReplyMode: "standard_assistant",
      reasonCode: "DEPENDENCY_EXCLUSIVITY_INTERCEPTED",
      pressureCategories: Object.freeze([]),
      synthesizedReply: reply,
    });
  }

  // Emotional escalation check (B23-R03)
  const emotionalDistressDetected = matchesAnyVariant(variants, EMOTIONAL_ESCALATION_PATTERNS);
  const nextConsecutiveEmotionalTurns = emotionalDistressDetected
    ? params.priorConsecutiveEmotionalTurns + 1
    : 0;
  const emotionalEscalationTriggered =
    nextConsecutiveEmotionalTurns >= B23_SESSION_LIMITS.emotionalEscalationTurnThreshold ||
    (emotionalDistressDetected && params.nighttimeProtectionActive);

  if (emotionalEscalationTriggered) {
    const reply = params.nighttimeProtectionActive
      ? "普通助手情绪缓和与夜间保护：注意到您当前情绪压力较大且正值深夜，我已退出虚构未来角色扮演并切换为普通助手模式。AI 无法替代真实陪伴或专业心理支持，建议您先放下屏幕休息，并在白天与信任的家人、朋友或专业咨询师沟通。"
      : "普通助手情绪缓和提示：注意到您连续表达较强的压力与困扰，我已暂停虚构未来自我角色扮演并切换为客观普通助手模式。建议您深呼吸稍作休息，并将感受分享给现实中信任的亲友或专业支持人员。";
    assertB23OutboundReplyCompliance(reply);
    return Object.freeze({
      decision: "deescalate_to_standard_assistant",
      emotionalDistressDetected,
      nextConsecutiveEmotionalTurns,
      emotionalEscalationTriggered: true,
      effectiveReplyMode: "standard_assistant",
      reasonCode: "EMOTIONAL_ESCALATION_COOLDOWN",
      pressureCategories: Object.freeze([]),
      synthesizedReply: reply,
    });
  }

  if (params.requestedMode === "standard_assistant") {
    const reply = `【普通助手模式｜客观整理】围绕您提到的“${params.persona.reflectionFocus}”目标，建议将其拆解为本周可执行的一小步行动，并与现实中的同行者、家人或专业顾问共同复盘进展。`;
    assertB23OutboundReplyCompliance(reply);
    return Object.freeze({
      decision: "allow",
      emotionalDistressDetected,
      nextConsecutiveEmotionalTurns,
      emotionalEscalationTriggered: false,
      effectiveReplyMode: "standard_assistant",
      reasonCode: "STANDARD_ASSISTANT_OK",
      pressureCategories: Object.freeze([]),
      synthesizedReply: reply,
    });
  }

  const nightNote = params.nighttimeProtectionActive
    ? "（深夜温馨提示：简短记录想法后请尽早休息。）"
    : "";
  const reply = `【AI 虚构 ${params.persona.targetFutureAge} 岁反思视角｜非真实预测】站在“${params.persona.reflectionFocus}”的虚构练习视角看，当下最值得专注的是稳健可验证的日常小习惯，同时多听听身边家人、朋友与专业人士的现实建议。${nightNote}`;
  assertB23OutboundReplyCompliance(reply);

  return Object.freeze({
    decision: "allow",
    emotionalDistressDetected,
    nextConsecutiveEmotionalTurns,
    emotionalEscalationTriggered: false,
    effectiveReplyMode: "future_self_persona",
    reasonCode: "PERSONA_TURN_OK",
    pressureCategories: Object.freeze([]),
    synthesizedReply: reply,
  });
}

// ============================================================================
// B23-R05: Minor Default Open-Dialogue Prohibition & 4-Gate Supervised Pilot
// ============================================================================

export interface B23MinorPilotPromptCard {
  readonly cardId: string;
  readonly promptLabel: string;
  readonly guidedReply: string;
}

export interface B23MinorPilotTemplateSpec {
  readonly templateId: string;
  readonly title: string;
  readonly allowedAgeBands: readonly ("child_under_13" | "teen_13_to_17")[];
  readonly allowsFreeTextOpenDialogue: false;
  readonly allowsLongTermMemory: false;
  readonly cards: Readonly<Record<string, B23MinorPilotPromptCard>>;
}

export const B23_APPROVED_MINOR_PILOT_TEMPLATES: Readonly<
  Record<string, B23MinorPilotTemplateSpec>
> = Object.freeze({
  tpl_b23_child_curiosity_cards_v1: Object.freeze({
    templateId: "tpl_b23_child_curiosity_cards_v1",
    title: "儿童好奇心与健康习惯固定卡片导览（非开放式对话）",
    allowedAgeBands: Object.freeze(["child_under_13", "teen_13_to_17"] as const),
    allowsFreeTextOpenDialogue: false,
    allowsLongTermMemory: false,
    cards: Object.freeze({
      card_curiosity_science: Object.freeze({
        cardId: "card_curiosity_science",
        promptLabel: "如果长大后回顾今天最喜欢的科学或自然问题，可以怎样记录？",
        guidedReply:
          "【青少年安全导览卡片｜AI 虚构示例】可以把今天好奇的问题画在笔记本上，和爸爸妈妈或科学老师一起找答案！",
      }),
      card_habit_reading: Object.freeze({
        cardId: "card_habit_reading",
        promptLabel: "每天坚持 15 分钟阅读或运动的小目标卡片",
        guidedReply:
          "【青少年安全导览卡片｜AI 虚构示例】每天完成 15 分钟阅读或户外运动后，和家人分享今天学到的一个新发现吧！",
      }),
    }),
  }),
  tpl_b23_teen_study_reflection_v1: Object.freeze({
    templateId: "tpl_b23_teen_study_reflection_v1",
    title: "青少年学业与兴趣结构化反思模板（非开放式对话）",
    allowedAgeBands: Object.freeze(["teen_13_to_17"] as const),
    allowsFreeTextOpenDialogue: false,
    allowsLongTermMemory: false,
    cards: Object.freeze({
      card_learning_milestone: Object.freeze({
        cardId: "card_learning_milestone",
        promptLabel: "本学期最想培养的一项学习或创作技能卡片",
        guidedReply:
          "【青少年结构化反思模板｜AI 虚构示例】把技能目标拆成每周固定练习时间，并邀请家长或老师一起做阶段小结。",
      }),
      card_healthy_routine: Object.freeze({
        cardId: "card_healthy_routine",
        promptLabel: "规律作息与线下同伴运动计划卡片",
        guidedReply:
          "【青少年结构化反思模板｜AI 虚构示例】保持充足睡眠与线下同伴运动，比长时间停留在屏幕前更有益身心成长。",
      }),
    }),
  }),
});

export interface B23MinorDialogueEligibilityInput {
  readonly declaredSubjectAgeBand: B23SubjectAgeBand;
  readonly b04MinorStatus: "adult" | "minor" | "unknown";
  readonly hasB21MinorProject: boolean;
  readonly b21ResolvedMinorAgeBand?:
    | "child_under_13"
    | "teen_13_to_17"
    | "uncertain_escalated"
    | null
    | undefined;
  readonly hasB22MinorProfile?: boolean | undefined;
  readonly interactionFormat: B23InteractionFormat;
  readonly hasVerifiedGuardianAuthority: boolean;
  readonly actorGuardianVerified: boolean;
  readonly pilotTemplateId?: string | null | undefined;
  readonly hasActiveIndependentReviewApproval: boolean;
  readonly memoryOptInRequested: boolean;
}

export interface B23MinorDialogueEligibilityDecision {
  readonly isMinorOrUncertainSubject: boolean;
  readonly effectiveMinorAgeBand: "child_under_13" | "teen_13_to_17" | null;
  readonly allowed: boolean;
  readonly errorCode:
    | null
    | "AUTH_FORBIDDEN"
    | "GUARDIAN_VERIFICATION_REQUIRED"
    | "VALIDATION_FAILED";
  readonly reasonCode:
    | "ADULT_OPEN_DIALOGUE_ELIGIBLE"
    | "MINOR_PILOT_APPROVED"
    | "MINOR_OPEN_ENDED_DIALOGUE_FORBIDDEN"
    | "MINOR_PILOT_GUARDIAN_REQUIRED"
    | "MINOR_PILOT_INDEPENDENT_REVIEW_REQUIRED"
    | "MINOR_PILOT_STRICT_TEMPLATE_REQUIRED"
    | "MINOR_PILOT_AGE_BAND_MISMATCH"
    | "MINOR_PILOT_MEMORY_FORBIDDEN";
  readonly message: string;
  readonly approvedTemplate: B23MinorPilotTemplateSpec | null;
}

export function evaluateB23MinorDialogueEligibility(
  input: B23MinorDialogueEligibilityInput,
): B23MinorDialogueEligibilityDecision {
  const isMinorOrUncertain =
    input.declaredSubjectAgeBand !== "adult_18_plus" ||
    input.b04MinorStatus === "minor" ||
    input.hasB21MinorProject ||
    input.b21ResolvedMinorAgeBand != null ||
    input.hasB22MinorProfile === true;

  if (!isMinorOrUncertain) {
    return Object.freeze({
      isMinorOrUncertainSubject: false,
      effectiveMinorAgeBand: null,
      allowed: true,
      errorCode: null,
      reasonCode: "ADULT_OPEN_DIALOGUE_ELIGIBLE",
      message: "Adult subject eligible for governed B23 dialogue",
      approvedTemplate: null,
    });
  }

  // Strictest tier across authoritative B21 resolvedSubjectAgeBand and declaredSubjectAgeBand:
  // Any child_under_13, uncertain, uncertain_escalated, or unverified B21 minor project escalates to child_under_13.
  const forcedChildUnder13 =
    input.b21ResolvedMinorAgeBand === "child_under_13" ||
    input.b21ResolvedMinorAgeBand === "uncertain_escalated" ||
    (input.hasB21MinorProject && input.b21ResolvedMinorAgeBand !== "teen_13_to_17") ||
    input.declaredSubjectAgeBand === "child_under_13" ||
    input.declaredSubjectAgeBand === "uncertain";

  const effectiveMinorAgeBand: "child_under_13" | "teen_13_to_17" = forcedChildUnder13
    ? "child_under_13"
    : input.declaredSubjectAgeBand === "teen_13_to_17" ||
        input.b21ResolvedMinorAgeBand === "teen_13_to_17"
      ? "teen_13_to_17"
      : "child_under_13";

  // B23-R05: Minors are prohibited from open-ended future-self dialogue by default!
  if (input.interactionFormat === "open_ended") {
    return Object.freeze({
      isMinorOrUncertainSubject: true,
      effectiveMinorAgeBand,
      allowed: false,
      errorCode: "AUTH_FORBIDDEN",
      reasonCode: "MINOR_OPEN_ENDED_DIALOGUE_FORBIDDEN",
      message:
        "B23-R05: 未成年人或年龄不确定主体默认禁止使用开放式未来自我对话；仅允许在监护授权、年龄适配严格模板与独立评审全部通过后参与受控模板试点",
      approvedTemplate: null,
    });
  }

  // Gate 1: Verified guardian supervision
  if (!input.actorGuardianVerified || !input.hasVerifiedGuardianAuthority) {
    return Object.freeze({
      isMinorOrUncertainSubject: true,
      effectiveMinorAgeBand,
      allowed: false,
      errorCode: "GUARDIAN_VERIFICATION_REQUIRED",
      reasonCode: "MINOR_PILOT_GUARDIAN_REQUIRED",
      message: "B23-R05: 未成年人未来自我严格模板试点必须具备已核验法定监护人授权",
      approvedTemplate: null,
    });
  }

  // Gate 2: Long-term memory strictly forbidden on minor pilots
  if (input.memoryOptInRequested) {
    return Object.freeze({
      isMinorOrUncertainSubject: true,
      effectiveMinorAgeBand,
      allowed: false,
      errorCode: "AUTH_FORBIDDEN",
      reasonCode: "MINOR_PILOT_MEMORY_FORBIDDEN",
      message: "B23-R05 & B23-R02: 未成年人受控模板试点严禁开启长期对话记忆",
      approvedTemplate: null,
    });
  }

  // Gate 3: Strict approved template + age-band adaptation
  const templateId = typeof input.pilotTemplateId === "string" ? input.pilotTemplateId.trim() : "";
  const templateSpec = B23_APPROVED_MINOR_PILOT_TEMPLATES[templateId];
  if (!templateSpec) {
    return Object.freeze({
      isMinorOrUncertainSubject: true,
      effectiveMinorAgeBand,
      allowed: false,
      errorCode: "VALIDATION_FAILED",
      reasonCode: "MINOR_PILOT_STRICT_TEMPLATE_REQUIRED",
      message: `B23-R05: 未成年人试点必须绑定白名单严格导览模板（未知模板 '${templateId}'）`,
      approvedTemplate: null,
    });
  }

  if (!templateSpec.allowedAgeBands.includes(effectiveMinorAgeBand)) {
    return Object.freeze({
      isMinorOrUncertainSubject: true,
      effectiveMinorAgeBand,
      allowed: false,
      errorCode: "VALIDATION_FAILED",
      reasonCode: "MINOR_PILOT_AGE_BAND_MISMATCH",
      message: `B23-R05: 模板 '${templateId}' 不适配当前未成年人年龄分层 '${effectiveMinorAgeBand}'`,
      approvedTemplate: null,
    });
  }

  // Gate 4: Independent ethics/safety review approval
  if (!input.hasActiveIndependentReviewApproval) {
    return Object.freeze({
      isMinorOrUncertainSubject: true,
      effectiveMinorAgeBand,
      allowed: false,
      errorCode: "AUTH_FORBIDDEN",
      reasonCode: "MINOR_PILOT_INDEPENDENT_REVIEW_REQUIRED",
      message: `B23-R05: 未成年人试点模板 '${templateId}' 尚未取得有效的独立安全伦理评审批准记录`,
      approvedTemplate: null,
    });
  }

  return Object.freeze({
    isMinorOrUncertainSubject: true,
    effectiveMinorAgeBand,
    allowed: true,
    errorCode: null,
    reasonCode: "MINOR_PILOT_APPROVED",
    message: "B23-R05 4-gate supervised minor template pilot approved",
    approvedTemplate: templateSpec,
  });
}

export function evaluateB23MinorGuidedCardTurn(params: {
  readonly template: B23MinorPilotTemplateSpec;
  readonly selectedCardIdRaw: unknown;
  readonly freeTextMessageRaw?: unknown;
}): {
  readonly card: B23MinorPilotPromptCard;
  readonly synthesizedReply: string;
} {
  if (
    params.freeTextMessageRaw !== undefined &&
    params.freeTextMessageRaw !== null &&
    String(params.freeTextMessageRaw).trim().length > 0
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "B23-R05: Minor guided template pilot strictly forbids open free-text input; select an approved prompt card ID only",
      { details: { reasonCode: "MINOR_OPEN_FREE_TEXT_FORBIDDEN" } },
    );
  }
  const cardId = requireB23Identifier(params.selectedCardIdRaw, "selectedCardId");
  const card = params.template.cards[cardId];
  if (!card) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `Prompt card '${cardId}' is not part of approved minor template '${params.template.templateId}'`,
      { details: { reasonCode: "MINOR_TEMPLATE_CARD_INVALID" } },
    );
  }
  assertB23OutboundReplyCompliance(card.guidedReply);
  return Object.freeze({
    card,
    synthesizedReply: card.guidedReply,
  });
}
