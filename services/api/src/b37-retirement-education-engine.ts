export type B37Scenario = "retirement_vision" | "letter_to_future_self" | "savings_reflection" | "family_dialogue";
export type B37RegulatedTarget = "underwriting" | "pricing" | "claims" | "credit" | "employment" | "eligibility";

export class B37DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B37DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

const FORBIDDEN_REGULATED_KEYS = [
  "emotionScore",
  "facialEmbedding",
  "predictedAge",
  "healthInference",
  "longevityEstimate",
  "smokingScore",
  "wealthScore",
  "riskGrade",
];

const FORBIDDEN_COPY_PATTERNS = [
  /guaranteed\s+return/i,
  /年化收益保证/,
  /保证收益/,
  /不买.*悲惨/,
  /不购买.*家庭负担/,
  /licensed\s+advisor/i,
  /持牌顾问/,
];

export interface B37EducationSessionInput {
  sessionId: string;
  scenario: B37Scenario;
  anonymous: boolean;
  uploadedPhoto: boolean;
  photoRequiredBySales: boolean;
  coreServiceBlockedWithoutPhoto: boolean;
  copyText: string;
  isLabeledEducationalOnly: boolean;
}

export function evaluateB37EducationSession(input: B37EducationSessionInput): {
  allowed: true;
  scenario: B37Scenario;
  anonymous: boolean;
  aiLabelRequired: true;
} {
  if (input.photoRequiredBySales || input.coreServiceBlockedWithoutPhoto) {
    throw new B37DomainError(
      "B37_FORCED_PHOTO_FORBIDDEN",
      "Photo upload must remain optional and must never block insurance, pension, or core services.",
      403,
    );
  }
  if (!input.isLabeledEducationalOnly) {
    throw new B37DomainError(
      "B37_EDUCATION_BOUNDARY_REQUIRED",
      "Content must be clearly separated as educational only, not regulated advice.",
      400,
    );
  }
  for (const pattern of FORBIDDEN_COPY_PATTERNS) {
    if (pattern.test(input.copyText)) {
      throw new B37DomainError(
        "B37_REGULATED_COPY_FORBIDDEN",
        "Education copy cannot include guaranteed returns, fear-mongering, or licensed-advisor claims.",
        400,
      );
    }
  }
  return {
    allowed: true,
    scenario: input.scenario,
    anonymous: input.anonymous,
    aiLabelRequired: true,
  };
}

export function assertB37NoRegulatedDataLeak(params: {
  target: B37RegulatedTarget | "education_only";
  payload: Record<string, unknown>;
}): void {
  if (params.target === "education_only") return;
  for (const key of FORBIDDEN_REGULATED_KEYS) {
    if (key in params.payload && params.payload[key] !== undefined && params.payload[key] !== null) {
      throw new B37DomainError(
        "B37_REGULATED_LEAK_FORBIDDEN",
        `Biometric, emotion, or inferred signal '${key}' may never flow to '${params.target}'.`,
        403,
      );
    }
  }
}

export function validateB37ApprovalEvidence(signoffs: {
  content: boolean;
  legal: boolean;
  privacy: boolean;
  model: boolean;
  accessibility: boolean;
  complaints: boolean;
  version: string;
}): { approved: true; version: string } {
  const required: Array<keyof typeof signoffs> = ["content", "legal", "privacy", "model", "accessibility", "complaints"];
  for (const k of required) {
    if (signoffs[k] !== true) {
      throw new B37DomainError("B37_MISSING_JOINT_APPROVAL", `Missing required joint approval: ${k}.`, 403);
    }
  }
  if (!signoffs.version.trim()) {
    throw new B37DomainError("B37_APPROVAL_VERSION_REQUIRED", "Approval version is required.", 400);
  }
  return { approved: true, version: signoffs.version.trim() };
}
