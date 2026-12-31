export type B40MessageCategory = "transactional" | "service" | "security" | "family_invite" | "marketing";

export class B40DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B40DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface B40EligibilityInput {
  category: B40MessageCategory;
  localHour: number; // 0..23 in recipient's local timezone
  quietHoursStart?: number; // default 22
  quietHoursEnd?: number; // default 8
  globalUnsubscribed: boolean;
  partnerAttemptsOverride: boolean;
  categoryConsented: boolean;
  hasHiddenMarketing: boolean;
  inCrisisOrDisputeOrDeletion: boolean;
  recipientDeceased: boolean;
  isMinorRestricted: boolean;
}

export function evaluateB40MessageEligibility(input: B40EligibilityInput): { allowed: true; category: B40MessageCategory } {
  if (input.partnerAttemptsOverride && input.globalUnsubscribed) {
    throw new B40DomainError(
      "B40_GLOBAL_UNSUBSCRIBE_OVERRIDE_FORBIDDEN",
      "Partners may never override a platform global unsubscribe.",
      403,
    );
  }
  if (input.recipientDeceased && input.category !== "security" && input.category !== "transactional") {
    throw new B40DomainError(
      "B40_DECEASED_MEMBER_SUPPRESSED",
      "Growth or marketing reminders must never be sent for a deceased member.",
      403,
    );
  }
  if (input.category === "service" && input.hasHiddenMarketing) {
    throw new B40DomainError(
      "B40_HIDDEN_MARKETING_FORBIDDEN",
      "Service notifications must never embed hidden marketing.",
      400,
    );
  }
  if (input.category === "marketing") {
    if (input.globalUnsubscribed || !input.categoryConsented || input.isMinorRestricted) {
      throw new B40DomainError("B40_MARKETING_SUPPRESSED", "Marketing message suppressed by consent, unsubscribe, or minor policy.", 403);
    }
    if (input.inCrisisOrDisputeOrDeletion) {
      throw new B40DomainError("B40_PAUSED_DURING_INCIDENT", "Non-essential marketing paused during crisis, dispute, or deletion.", 403);
    }
  }
  const qStart = input.quietHoursStart ?? 22;
  const qEnd = input.quietHoursEnd ?? 8;
  const isQuiet = qStart > qEnd ? input.localHour >= qStart || input.localHour < qEnd : input.localHour >= qStart && input.localHour < qEnd;
  if (isQuiet && input.category !== "security" && input.category !== "transactional") {
    throw new B40DomainError("B40_QUIET_HOURS_BLOCKED", `Message blocked during recipient local quiet hours (${qStart}:00-${qEnd}:00).`, 422);
  }
  return { allowed: true, category: input.category };
}

export function validateB40AnnualReminderSource(source: {
  sourceType: "explicit_user_date" | "inferred_from_photo" | "inferred_from_email" | "inferred_from_family_event";
  dateIso: string;
}): { accepted: true; dateIso: string } {
  if (source.sourceType !== "explicit_user_date") {
    throw new B40DomainError(
      "B40_IMPLICIT_REMINDER_FORBIDDEN",
      "Annual reminders must originate only from explicit user dates/choices.",
      400,
    );
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(source.dateIso)) {
    throw new B40DomainError("B40_INVALID_DATE", "dateIso must be YYYY-MM-DD.", 400);
  }
  return { accepted: true, dateIso: source.dateIso };
}

export function renderB40TemplateSafely(params: {
  template: string;
  aiDisclosure: string;
  expectedTenantId: string;
  expectedFamilyId: string;
  vars: {
    tenantId: string;
    familyId: string;
    values: Record<string, string>;
  };
}): string {
  if (!params.aiDisclosure.trim()) {
    throw new B40DomainError("B40_AI_DISCLOSURE_REQUIRED", "Template must include non-empty AI disclosure.", 400);
  }
  if (params.vars.tenantId !== params.expectedTenantId || params.vars.familyId !== params.expectedFamilyId) {
    throw new B40DomainError(
      "B40_CROSS_FAMILY_TEMPLATE_LEAK",
      "Template variable context does not match recipient tenant/family.",
      403,
    );
  }
  const rendered = params.template.replace(/\{\{(\w+)\}\}/g, (_m, key) => params.vars.values[key] ?? "Friend");
  return `${rendered}\n\n${params.aiDisclosure.trim()}`;
}
