export type B30IssueType = "generation_failure" | "quality_defect" | "delivery_damage" | "unauthorized_share" | "billing_dispute" | "privacy_erasure";
export type B30RemedyAction = "retry" | "redo" | "credit" | "refund" | "reprint" | "takedown" | "delete_data" | "escalate";

export class B30DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B30DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface B30TimelineEventInput {
  eventId: string;
  domain: "consent" | "order" | "job" | "quality" | "payment" | "delivery" | "share" | "report" | "communication";
  summary: string;
  rawMediaUri?: string | null;
  customerEmail?: string | null;
  occurredAtIso: string;
}

export function buildB30RedactedCustomerTimeline(events: B30TimelineEventInput[]) {
  return events.map((ev) => ({
    eventId: ev.eventId,
    domain: ev.domain,
    summary: ev.summary.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[REDACTED_EMAIL]"),
    mediaBlurredByDefault: true,
    maskedEmail: ev.customerEmail ? `${ev.customerEmail[0] ?? "*"}***@***` : null,
    rawMediaExposed: false,
    occurredAtIso: ev.occurredAtIso,
  }));
}

export function evaluateB30SupportRemedy(params: {
  issueType: B30IssueType;
  requestedActions: B30RemedyAction[];
  amountMinor: number;
  highValueThresholdMinor?: number;
  requiresLegalHold?: boolean;
  proposerActorId: string;
  secondApproverActorId?: string | null;
  b04ConsentActive: boolean;
  b17SafetyPassed: boolean;
  requestsIdOrRawPhotoViaInsecureChannel?: boolean;
}): {
  approvedActions: B30RemedyAction[];
  twoPersonVerified: boolean;
} {
  if (params.requestsIdOrRawPhotoViaInsecureChannel) {
    throw new B30DomainError(
      "B30_INSECURE_PII_COLLECTION_FORBIDDEN",
      "Support must never ask users to send ID documents or raw photos over insecure channels.",
      400,
    );
  }
  const hasRefund = params.requestedActions.includes("refund");
  const hasReprint = params.requestedActions.includes("reprint");
  if (hasRefund && hasReprint) {
    throw new B30DomainError(
      "B30_SIMULTANEOUS_REFUND_AND_REPRINT_FORBIDDEN",
      "Refund and physical reprint cannot be triggered simultaneously on the same item.",
      409,
    );
  }
  if (
    (params.requestedActions.includes("retry") || params.requestedActions.includes("redo") || hasReprint) &&
    (!params.b04ConsentActive || !params.b17SafetyPassed)
  ) {
    throw new B30DomainError(
      "B30_CONSENT_OR_SAFETY_BYPASS_FORBIDDEN",
      "Support cannot bypass B04 consent or B17 safety checks to force regeneration or publishing.",
      403,
    );
  }
  const threshold = params.highValueThresholdMinor ?? 10_000;
  const needsTwoPerson = (hasRefund && params.amountMinor >= threshold) || Boolean(params.requiresLegalHold);
  if (needsTwoPerson) {
    if (!params.secondApproverActorId || params.secondApproverActorId === params.proposerActorId) {
      throw new B30DomainError(
        "B30_TWO_PERSON_APPROVAL_REQUIRED",
        "High-value refunds, settlement adjustments, and legal holds require two distinct approvers.",
        403,
      );
    }
  }
  return {
    approvedActions: [...params.requestedActions],
    twoPersonVerified: needsTwoPerson,
  };
}

export function issueB30MediaUnlockGrant(params: {
  caseId: string;
  assignedAgentId: string;
  requestingAgentId: string;
  reason: string;
  customerRequestedSupport: boolean;
  isVipOrCelebrityAccount: boolean;
  nowMs: number;
  ttlSeconds?: number;
}): {
  unlocked: true;
  watermark: string;
  expiresAtMs: number;
  auditAction: "support_media_temp_unlock";
} {
  if (!params.customerRequestedSupport || params.assignedAgentId !== params.requestingAgentId || !params.reason.trim()) {
    throw new B30DomainError(
      "B30_UNAUTHORIZED_SNOOPING_FORBIDDEN",
      "Temporary media unlock denied: active customer ticket assignment and explicit reason are required.",
      403,
    );
  }
  const maxTtl = params.isVipOrCelebrityAccount ? 300 : 900;
  const ttl = Math.min(Math.max(params.ttlSeconds ?? 300, 60), maxTtl);
  return {
    unlocked: true,
    watermark: `SUPPORT:${params.requestingAgentId}:${params.caseId}:${params.nowMs}`,
    expiresAtMs: params.nowMs + ttl * 1000,
    auditAction: "support_media_temp_unlock",
  };
}

export function evaluateB30DisputeAndDeletionPolicy(params: {
  disputeActive: boolean;
  userRequestedDeletion: boolean;
  disputeResolvedAtMs?: number | null;
  retentionAfterResolutionMs?: number;
  nowMs: number;
}): {
  generalAccessRevoked: boolean;
  evidenceDisposition: "active" | "quarantined_dispute_only" | "purged";
} {
  if (params.disputeActive && params.userRequestedDeletion) {
    return {
      generalAccessRevoked: true,
      evidenceDisposition: "quarantined_dispute_only",
    };
  }
  const retention = params.retentionAfterResolutionMs ?? 30 * 86_400_000;
  if (!params.disputeActive && params.userRequestedDeletion) {
    if (!params.disputeResolvedAtMs || params.nowMs >= params.disputeResolvedAtMs + retention) {
      return { generalAccessRevoked: true, evidenceDisposition: "purged" };
    }
    return { generalAccessRevoked: true, evidenceDisposition: "quarantined_dispute_only" };
  }
  return { generalAccessRevoked: false, evidenceDisposition: "active" };
}

export function computeB30SlaAndRootCauseRouting(params: {
  severity: "sev1" | "sev2" | "sev3";
  openedAtMs: number;
  nowMs: number;
  rootCause: "model_quality" | "product_ux" | "print_vendor" | "fraud_abuse";
}): {
  slaMinutes: number;
  breached: boolean;
  escalate: boolean;
  feedbackTarget: "quality" | "product" | "vendor" | "risk";
} {
  const slaMinutes = params.severity === "sev1" ? 30 : params.severity === "sev2" ? 240 : 1440;
  const elapsedMinutes = (params.nowMs - params.openedAtMs) / 60_000;
  const breached = elapsedMinutes > slaMinutes;
  const targetMap = {
    model_quality: "quality",
    product_ux: "product",
    print_vendor: "vendor",
    fraud_abuse: "risk",
  } as const;
  return {
    slaMinutes,
    breached,
    escalate: breached || params.severity === "sev1",
    feedbackTarget: targetMap[params.rootCause],
  };
}
