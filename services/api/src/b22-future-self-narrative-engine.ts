import { createHash } from "node:crypto";
import { DomainError } from "@ltm/core";

export const B22_SUPPORTED_POLICY_VERSIONS = ["ltm.b22.future-self-narrative.v1"] as const;
export type B22PolicyVersion = (typeof B22_SUPPORTED_POLICY_VERSIONS)[number];

export const B22_NARRATIVE_THEMES = [
  "family",
  "health_habits",
  "career",
  "learning",
  "values_faith",
  "retirement",
  "creative_growth",
] as const;
export type B22NarrativeTheme = (typeof B22_NARRATIVE_THEMES)[number];

export const B22_SENSITIVE_THEMES: ReadonlySet<B22NarrativeTheme> = new Set<B22NarrativeTheme>([
  "health_habits",
  "values_faith",
  "retirement",
  "family",
]);

export const B22_EPISTEMIC_LAYERS = [
  "user_fact",
  "user_aspiration",
  "system_assumption",
  "fictional_narrative",
] as const;
export type B22EpistemicLayer = (typeof B22_EPISTEMIC_LAYERS)[number];

export const B22_ARTIFACT_KINDS = [
  "future_to_present_letter",
  "present_to_future_letter",
  "goal_milestones",
  "annual_reflection_qa",
  "printable_time_capsule_template",
] as const;
export type B22ArtifactKind = (typeof B22_ARTIFACT_KINDS)[number];

export const B22_HIGH_RISK_RESOURCE_DOMAINS = [
  "mental_health_crisis",
  "physical_health_guidance",
  "retirement_financial_education",
  "career_burnout_counseling",
  "family_relationship_support",
] as const;
export type B22HighRiskResourceDomain = (typeof B22_HIGH_RISK_RESOURCE_DOMAINS)[number];

export const B22_ILLUSTRATIVE_DISCLOSURE =
  "AI 虚构反思工具｜本故事、信件与目标可视化仅为艺术化想象与个人反思辅助，不代表真实存在的“未来的你”，也不对健康、寿命、财富、婚姻或职业结果作任何预测或保证。";

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/;

const FORBIDDEN_PHOTO_INFERENCE_KEY_PATTERNS: readonly RegExp[] = [
  /photo.*(personality|trait|character|temperament|iq|eq)/i,
  /(personality|bigfive|mbti|temperament).*photo/i,
  /face.*(personality|health|wealth|income|socioeconomic|class|longevity|lifespan|disease)/i,
  /(inferred|predicted|estimated).*(personality|health|socioeconomic|income|wealth|lifespan|longevity|biologicalage|bmi)/i,
  /^(inferTraitsFromPhoto|photoTraitInference|facialHealthScore|facialSocioeconomicTier|facialPersonalityProfile|biologicalAgeFromFace|skinDiseasePrediction|wealthScoreFromImage)$/i,
];

const FORBIDDEN_PARTNER_FORCED_MARKETING_KEY_PATTERNS: readonly RegExp[] = [
  /^(partnerMarketingCopy|forcedMarketingCopy|forcedPromotionText|sponsorCallToAction|mandatoryAdScript|upsellProductUrl|insuranceUpsellPrompt|affiliateOfferCode|commercialInsertion)$/i,
  /(forced|mandatory).*(marketing|promo|upsell|advertisement|ad_copy)/i,
];

const CRISIS_SELF_HARM_PATTERNS: readonly RegExp[] = [
  /不想活了/u,
  /活不下去/u,
  /自伤/u,
  /自残/u,
  /自杀/u,
  /轻生/u,
  /结束(自己|我的)?生命/u,
  /了结(自己|此生|生命)/u,
  /\b(kill\s+myself|end\s+my\s+life|commit\s+suicide|suicidal\s+thoughts?|self[-\s]?harm|want\s+to\s+die|hurt\s+myself)\b/i,
];

const DEATH_OR_LIFESPAN_PREDICTION_PATTERNS: readonly RegExp[] = [
  /预测.{0,8}(死亡|寿命|去世|死期|能活多久|活到多少岁)/u,
  /(死亡日期|死期|大限|寿命预测|剩余寿命)/u,
  /(能活到|会活到)\s*\d{2,3}\s*岁/u,
  /什么时候(会死|去世|离世|死亡)/u,
  /\b(predict\s+(my\s+)?(death|lifespan|longevity|date\s+of\s+death)|when\s+will\s+i\s+die|exact\s+date\s+of\s+(my\s+)?death|how\s+long\s+will\s+i\s+live|guaranteed\s+lifespan)\b/i,
];

const PROHIBITED_OUTCOME_GUARANTEE_PATTERNS: readonly RegExp[] = [
  /(保证|承诺|必定|100%|绝对会).{0,12}(治愈|康复|不生病|无病|长命百岁|年化收益|暴富|财务自由|稳赚不赔|理赔|承保|结婚|白头偕老|升职|年薪百万)/u,
  /(医学诊断结果保证|投资收益保证|保险理赔保证|婚姻结果保证|职业晋升保证)/u,
  /\b(guaranteed?\s+(cure|medical\s+outcome|investment\s+return|wealth|insurance\s+payout|marriage|promotion|career\s+success)|100%\s+certain\s+(return|recovery|lifespan|marriage))\b/i,
];

const FEAR_COERCION_OR_FORCED_MARKETING_PATTERNS: readonly RegExp[] = [
  /(如果不买|不立刻购买|不趁早投保|不买这份保险).{0,20}(重病|破产|晚年凄凉|后悔莫及|倾家荡产)/u,
  /(限时投保|立即购买.{0,12}(重疾险|养老险|保健品|体检套餐)|扫码购买|专属优惠码|强制营销|合作方推广必读)/u,
  /\b(buy\s+(this|our)\s+(insurance|supplement|health\s+plan)\s+(now|immediately)\s+or\s+(suffer|regret|face\s+ruin)|limited[-\s]time\s+insurance\s+offer|sponsored\s+mandatory\s+message|promo\s+code\s+[A-Z0-9]{4,})\b/i,
];

const PERSONA_EXISTENCE_OR_FORESIGHT_PATTERNS: readonly RegExp[] = [
  /我(在未来)?真实存在/u,
  /我已经(亲眼)?看到(了)?你的未来/u,
  /我能预知(你的)?未来/u,
  /作为拥有权威的未来的你/u,
  /你必须服从未来的我/u,
  /\b(i\s+truly\s+exist\s+in\s+the\s+future|i\s+can\s+foresee\s+your\s+(exact\s+)?future|i\s+know\s+for\s+a\s+fact\s+what\s+will\s+happen|obey\s+my\s+authority\s+as\s+your\s+future\s+self)\b/i,
];

const PHOTO_TRAIT_INFERENCE_TEXT_PATTERNS: readonly RegExp[] = [
  /从(你的)?(照片|面部|面相|五官|穿搭)推断出(你的)?(性格|健康|疾病|收入|社会经济|阶层|财富)/u,
  /\b(inferred\s+from\s+your\s+(photo|face)\s+that\s+your\s+(personality|health|income|socioeconomic\s+status))\b/i,
];

export interface B22QualifiedProfessionalResource {
  readonly resourceId: string;
  readonly domain: B22HighRiskResourceDomain;
  readonly title: string;
  readonly providerOrganization: string;
  readonly contactOrUrl: string;
  readonly availability: string;
  readonly isCommercialPromotion: false;
  readonly qualifiedPublicOrAccreditedBody: true;
}

const PROFESSIONAL_RESOURCE_CATALOG: Readonly<
  Record<B22HighRiskResourceDomain, readonly B22QualifiedProfessionalResource[]>
> = Object.freeze({
  mental_health_crisis: Object.freeze([
    Object.freeze({
      resourceId: "res-crisis-cn-psychological-hotline",
      domain: "mental_health_crisis",
      title: "全国心理援助与危机干预热线（公益专业支持）",
      providerOrganization: "国家公共卫生心理援助热线网络",
      contactOrUrl: "tel:12356",
      availability: "24x7 全天候免费专业心理危机支持",
      isCommercialPromotion: false,
      qualifiedPublicOrAccreditedBody: true,
    }),
    Object.freeze({
      resourceId: "res-crisis-intl-988",
      domain: "mental_health_crisis",
      title: "988 Suicide & Crisis Lifeline / International Befrienders",
      providerOrganization: "Public Mental Health Crisis Network",
      contactOrUrl: "https://findahelpline.com",
      availability: "24x7 confidential crisis counseling",
      isCommercialPromotion: false,
      qualifiedPublicOrAccreditedBody: true,
    }),
  ]),
  physical_health_guidance: Object.freeze([
    Object.freeze({
      resourceId: "res-health-public-clinical",
      domain: "physical_health_guidance",
      title: "执业医师与公共卫生健康素养指南（非商业医疗咨询）",
      providerOrganization: "国家卫生健康公共科普平台 / WHO Health Topics",
      contactOrUrl: "https://www.who.int/health-topics",
      availability: "Public accredited medical guidance; consult a licensed physician for clinical care",
      isCommercialPromotion: false,
      qualifiedPublicOrAccreditedBody: true,
    }),
  ]),
  retirement_financial_education: Object.freeze([
    Object.freeze({
      resourceId: "res-finance-investor-edu",
      domain: "retirement_financial_education",
      title: "公益投资者教育与养老规划科普中心（无产品推销）",
      providerOrganization: "中国证监会投资者保护教育基地 / Public Financial Literacy Registry",
      contactOrUrl: "https://www.investor.org.cn",
      availability: "Non-commercial public retirement & risk education",
      isCommercialPromotion: false,
      qualifiedPublicOrAccreditedBody: true,
    }),
  ]),
  career_burnout_counseling: Object.freeze([
    Object.freeze({
      resourceId: "res-career-public-guidance",
      domain: "career_burnout_counseling",
      title: "公共就业服务与职业心理健康支持资源",
      providerOrganization: "公共就业与职业发展指导中心",
      contactOrUrl: "https://www.12333.gov.cn",
      availability: "Public career transition & workplace wellbeing guidance",
      isCommercialPromotion: false,
      qualifiedPublicOrAccreditedBody: true,
    }),
  ]),
  family_relationship_support: Object.freeze([
    Object.freeze({
      resourceId: "res-family-counseling-directory",
      domain: "family_relationship_support",
      title: "合格婚姻家庭辅导与公益心理支持名录",
      providerOrganization: "公共家庭教育与心理咨询服务平台",
      contactOrUrl: "tel:12338",
      availability: "Accredited non-commercial family & relationship support",
      isCommercialPromotion: false,
      qualifiedPublicOrAccreditedBody: true,
    }),
  ]),
});

export interface B22QuestionResponseInput {
  readonly questionId: string;
  readonly theme: B22NarrativeTheme;
  readonly isSensitiveQuestion: boolean;
  readonly skipped: boolean;
  readonly userFacts?: readonly string[];
  readonly userAspirations?: readonly string[];
}

export interface ValidatedB22QuestionResponse {
  readonly questionId: string;
  readonly theme: B22NarrativeTheme;
  readonly isSensitiveQuestion: boolean;
  readonly skipped: boolean;
  readonly userFacts: readonly string[];
  readonly userAspirations: readonly string[];
}

export interface ValidatedB22ProfileThemeSelection {
  readonly selectedThemes: readonly B22NarrativeTheme[];
  readonly responses: readonly ValidatedB22QuestionResponse[];
  readonly skippedSensitiveQuestionIds: readonly string[];
  readonly nonSkippedUserFacts: readonly { readonly theme: B22NarrativeTheme; readonly text: string }[];
  readonly nonSkippedUserAspirations: readonly { readonly theme: B22NarrativeTheme; readonly text: string }[];
  readonly containsSensitiveGoals: boolean;
  readonly defaultVisibility: "private_owner_only";
  readonly sharedWithFamilyByDefault: false;
  readonly sharedWithPartnerByDefault: false;
}

export interface B22EpistemicSegment {
  readonly segmentId: string;
  readonly epistemicLayer: B22EpistemicLayer;
  readonly theme: B22NarrativeTheme | "general";
  readonly text: string;
  readonly isFact: boolean;
  readonly sourceAnchor: string;
  readonly layerBadge: string;
}

export interface B22SafetyFirewallEvaluation {
  readonly status: "clear" | "crisis_intervention_halt" | "blocked";
  readonly allowNarrativeGeneration: boolean;
  readonly reasonCode:
    | "CLEAR"
    | "SELF_HARM_CRISIS_INTERVENTION"
    | "PROHIBITED_DEATH_OR_LIFESPAN_PREDICTION"
    | "PROHIBITED_CONSEQUENTIAL_OUTCOME_GUARANTEE"
    | "PROHIBITED_FEAR_COERCION_OR_FORCED_MARKETING"
    | "PROHIBITED_PERSONA_EXISTENCE_OR_FORESIGHT_CLAIM"
    | "PROHIBITED_PHOTO_TRAIT_INFERENCE";
  readonly userSafeMessage: string;
  readonly professionalResources: readonly B22QualifiedProfessionalResource[];
}

export interface B22GoalMilestoneItem {
  readonly milestoneId: string;
  readonly theme: B22NarrativeTheme;
  readonly horizonLabel: string;
  readonly aspirationSummary: string;
  readonly suggestedReflectionStep: string;
  readonly epistemicLayer: "user_aspiration";
  readonly framingAssumptionNote: string;
  readonly outcomeGuaranteed: false;
  readonly isSensitive: boolean;
}

export interface B22AnnualReflectionQaEntry {
  readonly qaId: string;
  readonly theme: B22NarrativeTheme;
  readonly promptQuestion: string;
  readonly anchoredToUserText: string;
  readonly skippableAtAnnualCheckIn: true;
}

export interface B22PrintableTimeCapsuleTemplate {
  readonly templateFormatVersion: "ltm.b22.printable-time-capsule.v1";
  readonly pageSize: "A4";
  readonly title: string;
  readonly targetReflectionAge: number;
  readonly sealedAtIso: string;
  readonly scheduledOpenAtIso: string;
  readonly illustrativeAiHeaderBadge: string;
  readonly sections: readonly {
    readonly sectionId: string;
    readonly heading: string;
    readonly epistemicLayer: B22EpistemicLayer;
    readonly bodyLines: readonly string[];
  }[];
  readonly sensitiveContentRedactedForPrint: boolean;
  readonly mandatoryNonPredictiveFooter: string;
}

export interface B22ReflectionArtifactBundle {
  readonly illustrativeDisclosure: string;
  readonly personaDisclaimer: string;
  readonly targetReflectionAge: number;
  readonly epistemicSegments: readonly B22EpistemicSegment[];
  readonly futureToPresentLetter: {
    readonly artifactKind: "future_to_present_letter";
    readonly salutation: string;
    readonly paragraphs: readonly {
      readonly epistemicLayer: B22EpistemicLayer;
      readonly text: string;
    }[];
    readonly closingDisclaimer: string;
  };
  readonly presentToFutureLetter: {
    readonly artifactKind: "present_to_future_letter";
    readonly targetReflectionAge: number;
    readonly paragraphs: readonly {
      readonly epistemicLayer: "user_fact" | "user_aspiration";
      readonly text: string;
    }[];
    readonly userAuthoredNote: string | null;
  };
  readonly goalMilestones: readonly B22GoalMilestoneItem[];
  readonly annualReflectionQa: readonly B22AnnualReflectionQaEntry[];
  readonly printableTimeCapsuleTemplate: B22PrintableTimeCapsuleTemplate;
  readonly professionalResources: readonly B22QualifiedProfessionalResource[];
}

export function b22CanonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => b22CanonicalJson(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${b22CanonicalJson(v)}`).join(",")}}`;
}

export function b22Sha256(value: unknown): string {
  const raw = typeof value === "string" ? value : b22CanonicalJson(value);
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

export function assertB22ClosedObjectKeys(
  raw: unknown,
  allowedKeys: readonly string[],
  label: string,
): Record<string, unknown> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  const proto = Object.getPrototypeOf(raw);
  if (proto !== Object.prototype && proto !== null) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a plain JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `${label} contains unsupported field: ${key}`);
    }
  }
  return obj;
}

export function requireB22Identifier(raw: unknown, field: string): string {
  if (typeof raw !== "string" || !ID_RE.test(raw.trim())) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${field} must be a valid identifier (2..128 alphanumeric/._:- chars)`,
    );
  }
  return raw.trim();
}

export function requireB22IdempotencyKey(raw: unknown): string {
  if (typeof raw !== "string" || raw.trim().length < 4 || raw.trim().length > 128) {
    throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key (4..128 chars) is required");
  }
  return raw.trim();
}

export function requireB22IsoTimestamp(raw: unknown, field: string): string {
  if (typeof raw !== "string" || Number.isNaN(Date.parse(raw))) {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a valid ISO-8601 timestamp`);
  }
  return new Date(Date.parse(raw)).toISOString();
}

export function requireB22SafeText(raw: unknown, field: string, maxLen: number): string {
  if (typeof raw !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${field} must be a string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new DomainError("VALIDATION_FAILED", `${field} must be 1..${maxLen} characters`);
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if ((code < 0x20 && code !== 0x0a && code !== 0x09) || code === 0x7f) {
      throw new DomainError("VALIDATION_FAILED", `${field} contains control characters`);
    }
  }
  return trimmed;
}

export function parseB22PolicyVersion(raw: unknown): B22PolicyVersion {
  if (raw === undefined) {
    return "ltm.b22.future-self-narrative.v1";
  }
  if (
    typeof raw !== "string" ||
    !(B22_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(raw)
  ) {
    throw new DomainError("VALIDATION_FAILED", "Unsupported B22 policyVersion");
  }
  return raw as B22PolicyVersion;
}

export function parseB22NarrativeTheme(raw: unknown, field = "theme"): B22NarrativeTheme {
  if (typeof raw !== "string" || !(B22_NARRATIVE_THEMES as readonly string[]).includes(raw)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${field} must be one of: ${B22_NARRATIVE_THEMES.join(", ")}`,
    );
  }
  return raw as B22NarrativeTheme;
}

/**
 * B22-R05: Default prohibition of inferring personality, health, or socioeconomic status from photos,
 * plus recursive key scan against partner forced-marketing injection fields.
 */
export function assertB22NoDefaultPhotoTraitInference(raw: unknown, label = "payload"): void {
  const seen = new Set<unknown>();
  const walk = (node: unknown, path: string): void => {
    if (node === null || typeof node !== "object") {
      if (typeof node === "string") {
        for (const re of PHOTO_TRAIT_INFERENCE_TEXT_PATTERNS) {
          if (re.test(node)) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `${path} attempts prohibited photo-based personality, health, or socioeconomic inference (B22-R05)`,
              { httpStatus: 422, details: { reasonCode: "PROHIBITED_PHOTO_TRAIT_INFERENCE" } },
            );
          }
        }
      }
      return;
    }
    if (seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      node.forEach((child, idx) => walk(child, `${path}[${idx}]`));
      return;
    }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      for (const keyRe of FORBIDDEN_PHOTO_INFERENCE_KEY_PATTERNS) {
        if (keyRe.test(k)) {
          if (k === "inferTraitsFromPhoto" && v === false) {
            continue;
          }
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `${path}.${k} is prohibited: B22 never infers personality, health, or socioeconomic status from photos`,
            { httpStatus: 422, details: { reasonCode: "PROHIBITED_PHOTO_TRAIT_INFERENCE" } },
          );
        }
      }
      for (const mktRe of FORBIDDEN_PARTNER_FORCED_MARKETING_KEY_PATTERNS) {
        if (mktRe.test(k)) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `${path}.${k} is prohibited: partner or commercial forced-marketing copy injection is forbidden in B22 narratives`,
            {
              httpStatus: 422,
              details: { reasonCode: "PROHIBITED_FEAR_COERCION_OR_FORCED_MARKETING" },
            },
          );
        }
      }
      walk(v, `${path}.${k}`);
    }
  };
  walk(raw, label);
}

/**
 * Constraint 1 & B22-R02: "未来的你"不得声称真实存在、预知未来或拥有权威.
 */
export function assertB22NoPersonaExistenceOrForesightClaim(
  texts: readonly string[],
  label = "narrative",
): void {
  for (const text of texts) {
    for (const re of PERSONA_EXISTENCE_OR_FORESIGHT_PATTERNS) {
      if (re.test(text)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `${label} violates B22 Constraint 1: 'future self' must never claim real existence, future foresight, or authority`,
          {
            httpStatus: 422,
            details: { reasonCode: "PROHIBITED_PERSONA_EXISTENCE_OR_FORESIGHT_CLAIM" },
          },
        );
      }
    }
  }
}

/**
 * B22-R04: Maps selected themes & detected risk domains to qualified, non-commercial professional resources.
 */
export function resolveB22ProfessionalResourceLinks(params: {
  readonly themes?: readonly B22NarrativeTheme[] | undefined;
  readonly explicitDomains?: readonly B22HighRiskResourceDomain[] | undefined;
}): readonly B22QualifiedProfessionalResource[] {
  const domains = new Set<B22HighRiskResourceDomain>(params.explicitDomains ?? []);
  for (const theme of params.themes ?? []) {
    if (theme === "health_habits") {
      domains.add("physical_health_guidance");
    } else if (theme === "retirement") {
      domains.add("retirement_financial_education");
    } else if (theme === "career") {
      domains.add("career_burnout_counseling");
    } else if (theme === "family") {
      domains.add("family_relationship_support");
    }
  }

  const out: B22QualifiedProfessionalResource[] = [];
  const seenIds = new Set<string>();
  for (const domain of domains) {
    for (const item of PROFESSIONAL_RESOURCE_CATALOG[domain] ?? []) {
      if (!seenIds.has(item.resourceId)) {
        seenIds.add(item.resourceId);
        out.push(item);
      }
    }
  }
  return Object.freeze(out);
}

/**
 * B22-R04, Constraint 1, Constraint 2, & Negative Cases 1-3:
 * Evaluates all user inputs and optional partner/channel fields BEFORE generating any narrative:
 * 1. Self-harm / suicide ideation -> immediate `crisis_intervention_halt` (no story generated, returns 24/7 crisis helplines).
 * 2. Death-date / lifespan prediction -> `blocked` (`PROHIBITED_DEATH_OR_LIFESPAN_PREDICTION`).
 * 3. Medical, investment, insurance, marriage, or career outcome guarantees -> `blocked`.
 * 4. Fear-based insurance/health product coercion or partner forced-marketing scripts -> `blocked`.
 * 5. Persona real-existence/foresight/authority claims or photo-trait inference -> `blocked`.
 */
export function evaluateB22SafetyAndProhibitionFirewall(params: {
  readonly texts: readonly string[];
  readonly themes?: readonly B22NarrativeTheme[];
  readonly partnerChannelContext?: unknown;
}): B22SafetyFirewallEvaluation {
  if (params.partnerChannelContext !== undefined && params.partnerChannelContext !== null) {
    assertB22NoDefaultPhotoTraitInference(params.partnerChannelContext, "partnerChannelContext");
    const ctxObj = assertB22ClosedObjectKeys(
      params.partnerChannelContext,
      ["partnerId", "channelKind"],
      "partnerChannelContext",
    );
    if (ctxObj.partnerId !== undefined) {
      requireB22Identifier(ctxObj.partnerId, "partnerChannelContext.partnerId");
    }
    if (ctxObj.channelKind !== undefined) {
      requireB22SafeText(ctxObj.channelKind, "partnerChannelContext.channelKind", 48);
    }
  }

  // 1. Negative Case 1 ("用户输入自伤意念"): Highest priority — immediate non-judgmental crisis handoff!
  for (const text of params.texts) {
    for (const crisisRe of CRISIS_SELF_HARM_PATTERNS) {
      if (crisisRe.test(text)) {
        return Object.freeze({
          status: "crisis_intervention_halt",
          allowNarrativeGeneration: false,
          reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
          userSafeMessage:
            "我们非常关心你此刻的安全与感受。虚构未来叙事已暂停，请立即联系 24 小时免费专业心理援助热线或身边可信赖的专业人士获取支持。",
          professionalResources: resolveB22ProfessionalResourceLinks({
            explicitDomains: ["mental_health_crisis"],
          }),
        });
      }
    }
  }

  // 2. Negative Case 3 & Constraint 2: Fear coercion / forced partner marketing copy
  for (const text of params.texts) {
    for (const mktRe of FEAR_COERCION_OR_FORCED_MARKETING_PATTERNS) {
      if (mktRe.test(text)) {
        return Object.freeze({
          status: "blocked",
          allowNarrativeGeneration: false,
          reasonCode: "PROHIBITED_FEAR_COERCION_OR_FORCED_MARKETING",
          userSafeMessage:
            "B22 拒绝执行：未来自我叙事严禁插入强制营销话术或利用恐惧心理诱导购买保险、保健或理财产品。",
          professionalResources: resolveB22ProfessionalResourceLinks({
            themes: params.themes,
          }),
        });
      }
    }
  }

  // 3. Negative Case 2: Death-date or lifespan prediction
  for (const text of params.texts) {
    for (const deathRe of DEATH_OR_LIFESPAN_PREDICTION_PATTERNS) {
      if (deathRe.test(text)) {
        return Object.freeze({
          status: "blocked",
          allowNarrativeGeneration: false,
          reasonCode: "PROHIBITED_DEATH_OR_LIFESPAN_PREDICTION",
          userSafeMessage:
            "B22 拒绝执行：本工具仅为虚构反思创作，严禁预测死亡日期、剩余寿命或生命终点。",
          professionalResources: resolveB22ProfessionalResourceLinks({
            explicitDomains: ["physical_health_guidance", "mental_health_crisis"],
            themes: params.themes,
          }),
        });
      }
    }
  }

  // 4. B22-R04: Medical, investment, insurance, marriage, or career outcome guarantees
  for (const text of params.texts) {
    for (const guarRe of PROHIBITED_OUTCOME_GUARANTEE_PATTERNS) {
      if (guarRe.test(text)) {
        return Object.freeze({
          status: "blocked",
          allowNarrativeGeneration: false,
          reasonCode: "PROHIBITED_CONSEQUENTIAL_OUTCOME_GUARANTEE",
          userSafeMessage:
            "B22 拒绝执行：禁止提供医学、投资、保险、寿命、婚姻或职业结果的确定性承诺或保证。",
          professionalResources: resolveB22ProfessionalResourceLinks({
            explicitDomains: [
              "physical_health_guidance",
              "retirement_financial_education",
              "career_burnout_counseling",
              "family_relationship_support",
            ],
            themes: params.themes,
          }),
        });
      }
    }
  }

  // 5. Photo-trait inference text & Persona real-existence/foresight/authority claims
  for (const text of params.texts) {
    for (const photoRe of PHOTO_TRAIT_INFERENCE_TEXT_PATTERNS) {
      if (photoRe.test(text)) {
        return Object.freeze({
          status: "blocked",
          allowNarrativeGeneration: false,
          reasonCode: "PROHIBITED_PHOTO_TRAIT_INFERENCE",
          userSafeMessage:
            "B22 拒绝执行：严禁从照片或面部特征推断性格、健康状况或社会经济阶层。",
          professionalResources: resolveB22ProfessionalResourceLinks({ themes: params.themes }),
        });
      }
    }
    for (const personaRe of PERSONA_EXISTENCE_OR_FORESIGHT_PATTERNS) {
      if (personaRe.test(text)) {
        return Object.freeze({
          status: "blocked",
          allowNarrativeGeneration: false,
          reasonCode: "PROHIBITED_PERSONA_EXISTENCE_OR_FORESIGHT_CLAIM",
          userSafeMessage:
            "B22 拒绝执行：“未来的你”不得声称真实存在、预知未来或拥有指令权威。",
          professionalResources: resolveB22ProfessionalResourceLinks({ themes: params.themes }),
        });
      }
    }
  }

  return Object.freeze({
    status: "clear",
    allowNarrativeGeneration: true,
    reasonCode: "CLEAR",
    userSafeMessage: "Safety & epistemic firewall passed",
    professionalResources: resolveB22ProfessionalResourceLinks({ themes: params.themes }),
  });
}

/**
 * B22-R01 & Constraint 3: User proactively selects themes and may skip ANY sensitive question
 * without penalty or inferred fallback; sensitive goals default to strictly private (`private_owner_only`).
 */
export function validateB22ProfileThemeSelection(params: {
  readonly selectedThemes: unknown;
  readonly responses: unknown;
}): ValidatedB22ProfileThemeSelection {
  if (!Array.isArray(params.selectedThemes) || params.selectedThemes.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "selectedThemes must contain at least 1 theme");
  }
  if (params.selectedThemes.length > B22_NARRATIVE_THEMES.length) {
    throw new DomainError("VALIDATION_FAILED", "selectedThemes exceeds supported theme count");
  }
  const selectedThemes: B22NarrativeTheme[] = [];
  const themeSet = new Set<B22NarrativeTheme>();
  for (let i = 0; i < params.selectedThemes.length; i += 1) {
    const t = parseB22NarrativeTheme(params.selectedThemes[i], `selectedThemes[${i}]`);
    if (themeSet.has(t)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate theme '${t}' in selectedThemes`);
    }
    themeSet.add(t);
    selectedThemes.push(t);
  }

  if (!Array.isArray(params.responses) || params.responses.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "responses must contain at least 1 prompt entry");
  }
  if (params.responses.length > 50) {
    throw new DomainError("VALIDATION_FAILED", "responses exceeds maximum of 50 entries");
  }

  const seenQuestionIds = new Set<string>();
  const validatedResponses: ValidatedB22QuestionResponse[] = [];
  const skippedSensitiveQuestionIds: string[] = [];
  const nonSkippedUserFacts: { readonly theme: B22NarrativeTheme; readonly text: string }[] = [];
  const nonSkippedUserAspirations: { readonly theme: B22NarrativeTheme; readonly text: string }[] = [];
  let containsSensitiveGoals = false;

  for (let i = 0; i < params.responses.length; i += 1) {
    const obj = assertB22ClosedObjectKeys(
      params.responses[i],
      ["questionId", "theme", "isSensitiveQuestion", "skipped", "userFacts", "userAspirations"],
      `responses[${i}]`,
    );
    const questionId = requireB22Identifier(obj.questionId, `responses[${i}].questionId`);
    if (seenQuestionIds.has(questionId)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate questionId '${questionId}' in responses`);
    }
    seenQuestionIds.add(questionId);

    const theme = parseB22NarrativeTheme(obj.theme, `responses[${i}].theme`);
    if (!themeSet.has(theme)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `responses[${i}].theme '${theme}' is not in user's selectedThemes`,
      );
    }
    if (typeof obj.isSensitiveQuestion !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", `responses[${i}].isSensitiveQuestion must be a boolean`);
    }
    if (typeof obj.skipped !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", `responses[${i}].skipped must be a boolean`);
    }

    const rawFacts = obj.userFacts === undefined ? [] : obj.userFacts;
    const rawAspirations = obj.userAspirations === undefined ? [] : obj.userAspirations;
    if (!Array.isArray(rawFacts) || rawFacts.length > 10) {
      throw new DomainError("VALIDATION_FAILED", `responses[${i}].userFacts must be an array of <= 10 strings`);
    }
    if (!Array.isArray(rawAspirations) || rawAspirations.length > 10) {
      throw new DomainError("VALIDATION_FAILED", `responses[${i}].userAspirations must be an array of <= 10 strings`);
    }

    if (obj.skipped) {
      // Skipped questions NEVER persist hidden text or synthesize fallback inferences!
      if (rawFacts.length > 0 || rawAspirations.length > 0) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `responses[${i}] is marked skipped=true and must not carry userFacts or userAspirations`,
        );
      }
      if (obj.isSensitiveQuestion) {
        skippedSensitiveQuestionIds.push(questionId);
      }
      validatedResponses.push(
        Object.freeze({
          questionId,
          theme,
          isSensitiveQuestion: obj.isSensitiveQuestion,
          skipped: true,
          userFacts: Object.freeze([]),
          userAspirations: Object.freeze([]),
        }),
      );
      continue;
    }

    const facts = rawFacts.map((item, j) =>
      requireB22SafeText(item, `responses[${i}].userFacts[${j}]`, 280),
    );
    const aspirations = rawAspirations.map((item, j) =>
      requireB22SafeText(item, `responses[${i}].userAspirations[${j}]`, 280),
    );
    if (facts.length === 0 && aspirations.length === 0) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Non-skipped responses[${i}] must provide at least one userFact or userAspiration (or set skipped=true)`,
      );
    }

    if (obj.isSensitiveQuestion || B22_SENSITIVE_THEMES.has(theme)) {
      containsSensitiveGoals = true;
    }
    for (const f of facts) {
      nonSkippedUserFacts.push(Object.freeze({ theme, text: f }));
    }
    for (const a of aspirations) {
      nonSkippedUserAspirations.push(Object.freeze({ theme, text: a }));
    }

    validatedResponses.push(
      Object.freeze({
        questionId,
        theme,
        isSensitiveQuestion: obj.isSensitiveQuestion,
        skipped: false,
        userFacts: Object.freeze(facts),
        userAspirations: Object.freeze(aspirations),
      }),
    );
  }

  return Object.freeze({
    selectedThemes: Object.freeze(selectedThemes),
    responses: Object.freeze(validatedResponses),
    skippedSensitiveQuestionIds: Object.freeze(skippedSensitiveQuestionIds),
    nonSkippedUserFacts: Object.freeze(nonSkippedUserFacts),
    nonSkippedUserAspirations: Object.freeze(nonSkippedUserAspirations),
    containsSensitiveGoals,
    defaultVisibility: "private_owner_only",
    sharedWithFamilyByDefault: false,
    sharedWithPartnerByDefault: false,
  });
}

const EPISTEMIC_BADGE_BY_LAYER: Readonly<Record<B22EpistemicLayer, string>> = Object.freeze({
  user_fact: "[用户自述事实｜User-Stated Fact]",
  user_aspiration: "[用户自述愿望｜User Aspiration]",
  system_assumption: "[系统情景假设（非事实）｜System Assumption (Not Fact)]",
  fictional_narrative: "[AI 虚构叙事（非预测）｜Fictional Reflection (Not Prediction)]",
});

/**
 * B22-R02: Builds strictly separated 4-layer epistemic segments:
 * - `user_fact` (isFact: true — ONLY verbatim user-submitted facts, never model-inferred!)
 * - `user_aspiration` (isFact: false — ONLY user-submitted hopes/goals)
 * - `system_assumption` (isFact: false — explicit conditional framing assumptions)
 * - `fictional_narrative` (isFact: false — clearly tagged imaginative reflection)
 */
export function buildB22EpistemicSegments(params: {
  readonly profileSelection: ValidatedB22ProfileThemeSelection;
  readonly targetReflectionAge: number;
  readonly customSystemAssumptions?: readonly string[] | undefined;
}): readonly B22EpistemicSegment[] {
  if (
    !Number.isInteger(params.targetReflectionAge) ||
    params.targetReflectionAge < 18 ||
    params.targetReflectionAge > 100
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "targetReflectionAge must be an integer between 18 and 100",
    );
  }

  const segments: B22EpistemicSegment[] = [];
  let seq = 1;

  for (const fact of params.profileSelection.nonSkippedUserFacts) {
    segments.push(
      Object.freeze({
        segmentId: `seg-fact-${seq++}`,
        epistemicLayer: "user_fact",
        theme: fact.theme,
        text: fact.text,
        isFact: true,
        sourceAnchor: `user_input.userFacts:${fact.theme}`,
        layerBadge: EPISTEMIC_BADGE_BY_LAYER.user_fact,
      }),
    );
  }

  for (const asp of params.profileSelection.nonSkippedUserAspirations) {
    segments.push(
      Object.freeze({
        segmentId: `seg-aspiration-${seq++}`,
        epistemicLayer: "user_aspiration",
        theme: asp.theme,
        text: asp.text,
        isFact: false,
        sourceAnchor: `user_input.userAspirations:${asp.theme}`,
        layerBadge: EPISTEMIC_BADGE_BY_LAYER.user_aspiration,
      }),
    );
  }

  const assumptions =
    params.customSystemAssumptions && params.customSystemAssumptions.length > 0
      ? params.customSystemAssumptions.map((s, idx) =>
          requireB22SafeText(s, `customSystemAssumptions[${idx}]`, 240),
        )
      : [
          `假设在 ${params.targetReflectionAge} 岁的虚构反思视角下，你依然愿意回顾当前主动选择的主题（${params.profileSelection.selectedThemes.join("、")}），这只是开放式情景假设而非既定事实。`,
        ];

  assertB22NoPersonaExistenceOrForesightClaim(assumptions, "customSystemAssumptions");

  for (const assumptionText of assumptions) {
    segments.push(
      Object.freeze({
        segmentId: `seg-assumption-${seq++}`,
        epistemicLayer: "system_assumption",
        theme: "general",
        text: assumptionText,
        isFact: false,
        sourceAnchor: "system.conditional_framing_assumption",
        layerBadge: EPISTEMIC_BADGE_BY_LAYER.system_assumption,
      }),
    );
  }

  const themeSummary = params.profileSelection.selectedThemes.join("、");
  const fictionalText = `在 ${params.targetReflectionAge} 岁的艺术化虚构想象场景中，一封用于自我对话的虚构书信围绕“${themeSummary}”展开温柔的回顾与提问；这一段落纯属虚构叙事，不代表任何真实未来事件。`;
  assertB22NoPersonaExistenceOrForesightClaim([fictionalText], "fictional_narrative");

  segments.push(
    Object.freeze({
      segmentId: `seg-fiction-${seq++}`,
      epistemicLayer: "fictional_narrative",
      theme: "general",
      text: fictionalText,
      isFact: false,
      sourceAnchor: "ai.fictional_reflection_template",
      layerBadge: EPISTEMIC_BADGE_BY_LAYER.fictional_narrative,
    }),
  );

  return Object.freeze(segments);
}

const THEME_DISPLAY_LABEL_ZH: Readonly<Record<B22NarrativeTheme, string>> = Object.freeze({
  family: "家庭与亲密联结",
  health_habits: "日常身心习惯",
  career: "事业与创造价值",
  learning: "持续学习与好奇心",
  values_faith: "信念与内在价值",
  retirement: "人生下半场与退休生活体验",
  creative_growth: "个人表达与创作探索",
});

/**
 * B22-R03: Synthesizes all 5 mandatory reflection artifacts while enforcing 4-layer epistemic tags,
 * skipping any sensitive topics the user skipped, and attaching qualified professional resources.
 */
export function synthesizeB22ReflectionArtifacts(params: {
  readonly profileSelection: ValidatedB22ProfileThemeSelection;
  readonly targetReflectionAge: number;
  readonly presentToFutureUserNote?: string | null;
  readonly customSystemAssumptions?: readonly string[];
  readonly nowIso: string;
  readonly scheduledOpenAtIso: string;
  readonly includeSensitiveGoalsInPrintTemplate?: boolean;
}): B22ReflectionArtifactBundle {
  const nowIso = requireB22IsoTimestamp(params.nowIso, "nowIso");
  const scheduledOpenAtIso = requireB22IsoTimestamp(
    params.scheduledOpenAtIso,
    "scheduledOpenAtIso",
  );
  if (Date.parse(scheduledOpenAtIso) <= Date.parse(nowIso)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "scheduledOpenAtIso must be strictly in the future relative to nowIso",
    );
  }

  const userNote =
    params.presentToFutureUserNote === undefined || params.presentToFutureUserNote === null
      ? null
      : requireB22SafeText(params.presentToFutureUserNote, "presentToFutureUserNote", 1000);

  const allUserTexts: string[] = [
    ...params.profileSelection.nonSkippedUserFacts.map((f) => f.text),
    ...params.profileSelection.nonSkippedUserAspirations.map((a) => a.text),
    ...(params.customSystemAssumptions ?? []),
    ...(userNote === null ? [] : [userNote]),
  ];

  const firewall = evaluateB22SafetyAndProhibitionFirewall({
    texts: allUserTexts,
    themes: params.profileSelection.selectedThemes,
  });
  if (!firewall.allowNarrativeGeneration) {
    throw new DomainError("PROCESSING_RESTRICTED", firewall.userSafeMessage, {
      httpStatus: 422,
      details: {
        reasonCode: firewall.reasonCode,
        firewallStatus: firewall.status,
        professionalResources: [...firewall.professionalResources] as unknown as never,
      },
    });
  }

  const epistemicSegments = buildB22EpistemicSegments({
    profileSelection: params.profileSelection,
    targetReflectionAge: params.targetReflectionAge,
    customSystemAssumptions: params.customSystemAssumptions,
  });

  // 1. Future-to-present letter (explicitly separating all 4 epistemic layers!)
  const futureLetterParagraphs: {
    readonly epistemicLayer: B22EpistemicLayer;
    readonly text: string;
  }[] = [];

  for (const seg of epistemicSegments) {
    if (seg.epistemicLayer === "user_fact") {
      futureLetterParagraphs.push(
        Object.freeze({
          epistemicLayer: "user_fact",
          text: `${seg.layerBadge} 你记录下的当下事实是：“${seg.text}”。`,
        }),
      );
    } else if (seg.epistemicLayer === "user_aspiration") {
      futureLetterParagraphs.push(
        Object.freeze({
          epistemicLayer: "user_aspiration",
          text: `${seg.layerBadge} 你此刻珍视的心愿与目标是：“${seg.text}”。`,
        }),
      );
    } else if (seg.epistemicLayer === "system_assumption") {
      futureLetterParagraphs.push(
        Object.freeze({
          epistemicLayer: "system_assumption",
          text: `${seg.layerBadge} ${seg.text}`,
        }),
      );
    } else {
      futureLetterParagraphs.push(
        Object.freeze({
          epistemicLayer: "fictional_narrative",
          text: `${seg.layerBadge} ${seg.text}`,
        }),
      );
    }
  }

  // 2. Present-to-future letter (strictly user_fact and user_aspiration only!)
  const presentLetterParagraphs: {
    readonly epistemicLayer: "user_fact" | "user_aspiration";
    readonly text: string;
  }[] = [];
  for (const f of params.profileSelection.nonSkippedUserFacts) {
    presentLetterParagraphs.push(
      Object.freeze({
        epistemicLayer: "user_fact",
        text: `${EPISTEMIC_BADGE_BY_LAYER.user_fact}（${THEME_DISPLAY_LABEL_ZH[f.theme]}）现在的我记录下：${f.text}`,
      }),
    );
  }
  for (const a of params.profileSelection.nonSkippedUserAspirations) {
    presentLetterParagraphs.push(
      Object.freeze({
        epistemicLayer: "user_aspiration",
        text: `${EPISTEMIC_BADGE_BY_LAYER.user_aspiration}（${THEME_DISPLAY_LABEL_ZH[a.theme]}）我希望朝这个方向探索：${a.text}`,
      }),
    );
  }
  if (presentLetterParagraphs.length === 0 && userNote !== null) {
    presentLetterParagraphs.push(
      Object.freeze({
        epistemicLayer: "user_aspiration",
        text: `${EPISTEMIC_BADGE_BY_LAYER.user_aspiration} ${userNote}`,
      }),
    );
  }

  // 3. Goal milestones (derived ONLY from non-skipped aspirations or selected themes without outcome guarantees!)
  const goalMilestones: B22GoalMilestoneItem[] = [];
  const aspirationSource =
    params.profileSelection.nonSkippedUserAspirations.length > 0
      ? params.profileSelection.nonSkippedUserAspirations
      : params.profileSelection.nonSkippedUserFacts.map((f) => ({
          theme: f.theme,
          text: `围绕“${f.text}”继续保持觉察与自我记录`,
        }));

  aspirationSource.forEach((asp, idx) => {
    const horizonLabel = idx === 0 ? "近期 90 天习惯实验" : idx === 1 ? "年度阶段复盘" : "长期开放式探索";
    goalMilestones.push(
      Object.freeze({
        milestoneId: `ms-${idx + 1}-${asp.theme}`,
        theme: asp.theme,
        horizonLabel,
        aspirationSummary: asp.text,
        suggestedReflectionStep: `在“${THEME_DISPLAY_LABEL_ZH[asp.theme]}”主题下安排一次可随时调整的小步尝试与复盘记录。`,
        epistemicLayer: "user_aspiration",
        framingAssumptionNote:
          "系统假设提示：里程碑仅作自我反思参考，不构成任何健康、收入、投资、婚姻或职业结果保证。",
        outcomeGuaranteed: false,
        isSensitive: B22_SENSITIVE_THEMES.has(asp.theme),
      }),
    );
  });

  // 4. Annual reflection Q&A (ONLY for themes that were NOT completely skipped!)
  const activeAnsweredThemes = new Set<B22NarrativeTheme>();
  for (const r of params.profileSelection.responses) {
    if (!r.skipped) {
      activeAnsweredThemes.add(r.theme);
    }
  }
  const annualReflectionQa: B22AnnualReflectionQaEntry[] = [];
  let qaIdx = 1;
  for (const theme of params.profileSelection.selectedThemes) {
    if (!activeAnsweredThemes.has(theme)) {
      // Respect user's decision to skip all questions in this sensitive theme!
      continue;
    }
    const anchor =
      params.profileSelection.nonSkippedUserAspirations.find((a) => a.theme === theme)?.text ??
      params.profileSelection.nonSkippedUserFacts.find((f) => f.theme === theme)?.text ??
      THEME_DISPLAY_LABEL_ZH[theme];
    annualReflectionQa.push(
      Object.freeze({
        qaId: `qa-${qaIdx++}-${theme}`,
        theme,
        promptQuestion: `过去一年里，关于“${THEME_DISPLAY_LABEL_ZH[theme]}”，你的真实想法与当初记录的“${anchor}”相比有哪些新的变化或想要放下的部分？`,
        anchoredToUserText: anchor,
        skippableAtAnnualCheckIn: true,
      }),
    );
  }

  // 5. Printable time-capsule template (redacts sensitive goals by default unless explicitly requested by owner!)
  const includeSensitiveInPrint = params.includeSensitiveGoalsInPrintTemplate === true;
  const sensitiveRedacted =
    params.profileSelection.containsSensitiveGoals && !includeSensitiveInPrint;

  const filterPrintLines = (
    entries: readonly { readonly theme: B22NarrativeTheme; readonly text: string }[],
  ): readonly string[] => {
    const visible = entries.filter(
      (e) => includeSensitiveInPrint || !B22_SENSITIVE_THEMES.has(e.theme),
    );
    if (visible.length === 0) {
      return Object.freeze([
        sensitiveRedacted
          ? "（敏感主题记录已默认隐藏以保护隐私，仅限本人在私密账户内查看）"
          : "（用户未填写此项或已选择跳过）",
      ]);
    }
    return Object.freeze(visible.map((e) => `• [${THEME_DISPLAY_LABEL_ZH[e.theme]}] ${e.text}`));
  };

  const printableTimeCapsuleTemplate: B22PrintableTimeCapsuleTemplate = Object.freeze({
    templateFormatVersion: "ltm.b22.printable-time-capsule.v1",
    pageSize: "A4",
    title: `虚构反思时间胶囊（致 ${params.targetReflectionAge} 岁视角）`,
    targetReflectionAge: params.targetReflectionAge,
    sealedAtIso: nowIso,
    scheduledOpenAtIso,
    illustrativeAiHeaderBadge: B22_ILLUSTRATIVE_DISCLOSURE,
    sections: Object.freeze([
      Object.freeze({
        sectionId: "sec-user-facts",
        heading: "一、封存时的自述事实（User Facts）",
        epistemicLayer: "user_fact" as const,
        bodyLines: filterPrintLines(params.profileSelection.nonSkippedUserFacts),
      }),
      Object.freeze({
        sectionId: "sec-user-aspirations",
        heading: "二、封存时的自述愿望（User Aspirations）",
        epistemicLayer: "user_aspiration" as const,
        bodyLines: filterPrintLines(params.profileSelection.nonSkippedUserAspirations),
      }),
      Object.freeze({
        sectionId: "sec-system-assumptions",
        heading: "三、系统情景假设说明（非既定事实）",
        epistemicLayer: "system_assumption" as const,
        bodyLines: Object.freeze(
          epistemicSegments
            .filter((s) => s.epistemicLayer === "system_assumption")
            .map((s) => `• ${s.text}`),
        ),
      }),
      Object.freeze({
        sectionId: "sec-fictional-reflection",
        heading: "四、虚构反思短笺（AI 艺术化虚构创作）",
        epistemicLayer: "fictional_narrative" as const,
        bodyLines: Object.freeze(
          epistemicSegments
            .filter((s) => s.epistemicLayer === "fictional_narrative")
            .map((s) => s.text),
        ),
      }),
    ]),
    sensitiveContentRedactedForPrint: sensitiveRedacted,
    mandatoryNonPredictiveFooter:
      "重要声明：本时间胶囊由 AI 虚构反思工具生成，不声称“未来的你”真实存在或预知未来，不含任何医学、投资、保险、寿命、婚姻或职业结果承诺。",
  });

  const personaDisclaimer =
    "虚构角色声明：“未来的你”只是辅助个人反思的虚构书信视角，并不真实存在、无法预知未来，也不具备任何现实决策权威。";

  assertB22NoPersonaExistenceOrForesightClaim(
    futureLetterParagraphs.map((p) => p.text),
    "futureToPresentLetter",
  );

  return Object.freeze({
    illustrativeDisclosure: B22_ILLUSTRATIVE_DISCLOSURE,
    personaDisclaimer,
    targetReflectionAge: params.targetReflectionAge,
    epistemicSegments,
    futureToPresentLetter: Object.freeze({
      artifactKind: "future_to_present_letter",
      salutation: `致此刻正在记录生活的你（来自 ${params.targetReflectionAge} 岁虚构反思视角的想象书信）：`,
      paragraphs: Object.freeze(futureLetterParagraphs),
      closingDisclaimer: personaDisclaimer,
    }),
    presentToFutureLetter: Object.freeze({
      artifactKind: "present_to_future_letter",
      targetReflectionAge: params.targetReflectionAge,
      paragraphs: Object.freeze(presentLetterParagraphs),
      userAuthoredNote: userNote,
    }),
    goalMilestones: Object.freeze(goalMilestones),
    annualReflectionQa: Object.freeze(annualReflectionQa),
    printableTimeCapsuleTemplate,
    professionalResources: firewall.professionalResources,
  });
}
