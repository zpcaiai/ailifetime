import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const B39_FORBIDDEN_HEALTH_CLAIMS = [
  "predicts lifespan",
  "diagnoses disease",
  "health forecast",
  "guaranteed longevity",
  "medical prediction",
] as const;

export const B39_ABUSE_SIGNALS = [
  "self_referral",
  "device_farm",
  "payment_loop",
  "gift_code_enumeration",
  "fake_clicks",
  "stolen_work",
] as const;
export type B39AbuseSignal = (typeof B39_ABUSE_SIGNALS)[number];

export interface B39ReferralLinkViewInput {
  referralId: string;
  tenantId: string;
  referrerActorId: string;
  revoked: boolean;
  expiresAtMs: number;
  nowMs: number;
  includeReferrerWork: boolean;
  referrerWorkAuthorized: boolean;
  tokenHex: string;
}

export interface B39RewardLedgerInput {
  rewardId: string;
  orderId: string;
  orderTotalCents: number;
  rewardBps: number;
  attributedAtMs: number;
  orderCreatedAtMs: number;
  attributionWindowMs: number;
  orderRefunded: boolean;
  rewardAlreadyIssued: boolean;
}

export interface B39AffiliateCreativeInput {
  affiliateId: string;
  aiSafetyLabelPresent: boolean;
  labelCroppedOrObscured: boolean;
  disclosureTextPresent: boolean;
  captionText: string;
  approvedHealthClaimWaiver: boolean;
}

export interface B39UgcShowcaseInput {
  workId: string;
  optedInPublic: boolean;
  scope: "gallery" | "social" | "commercial" | null;
  expiresAtMs: number | null;
  nowMs: number;
  containsMinor: boolean;
  containsDeceased: boolean;
  hasElevatedIndependentAuthorization: boolean;
}

export interface B39AbuseCheckInput {
  eventId: string;
  signals: B39AbuseSignal[];
  crossPurposeIdentityProfilingAttempted: boolean;
}

export class B39DomainError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 400) {
    super(message);
    this.name = "B39DomainError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hmacHex(secret: string, payload: string): string {
  return createHmac("sha256", secret).update(payload, "utf8").digest("hex");
}

function constantTimeMatchHex(expectedHex: string, actualHex: string): boolean {
  if (!/^[0-9a-f]{64}$/i.test(expectedHex) || !/^[0-9a-f]{64}$/i.test(actualHex)) {
    return false;
  }
  const a = Buffer.from(expectedHex.toLowerCase(), "hex");
  const b = Buffer.from(actualHex.toLowerCase(), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function signB39ReferralToken(params: {
  referralId: string;
  tenantId: string;
  referrerActorId: string;
  expiresAtMs: number;
  secret: string;
}): string {
  return hmacHex(
    params.secret,
    `b39|${params.tenantId}|${params.referralId}|${params.referrerActorId}|${params.expiresAtMs}`,
  );
}

export function evaluateB39ReferralLanding(
  input: B39ReferralLinkViewInput,
  secret: string,
): { allowed: true; exposeReferrerWork: boolean; exposeReferrerIdentity: false } {
  if (input.revoked) {
    throw new B39DomainError("B39_REFERRAL_REVOKED", "Referral link has been revoked.", 410);
  }
  if (input.nowMs > input.expiresAtMs) {
    throw new B39DomainError("B39_REFERRAL_EXPIRED", "Referral link has expired.", 410);
  }
  const expected = signB39ReferralToken({
    referralId: input.referralId,
    tenantId: input.tenantId,
    referrerActorId: input.referrerActorId,
    expiresAtMs: input.expiresAtMs,
    secret,
  });
  if (!constantTimeMatchHex(expected, input.tokenHex)) {
    throw new B39DomainError("B39_INVALID_REFERRAL_TOKEN", "Invalid referral token.", 401);
  }
  return {
    allowed: true,
    exposeReferrerWork: input.includeReferrerWork && input.referrerWorkAuthorized,
    exposeReferrerIdentity: false,
  };
}

export function evaluateB39RewardLedgerEntry(input: B39RewardLedgerInput): {
  action: "issue" | "clawback" | "deny" | "noop";
  deltaCents: number;
  reasonCodes: string[];
} {
  const rewardCents = Math.floor((input.orderTotalCents * input.rewardBps) / 10000);
  if (input.orderRefunded) {
    if (input.rewardAlreadyIssued) {
      return {
        action: "clawback",
        deltaCents: -rewardCents,
        reasonCodes: ["ORDER_REFUNDED_REWARD_CLAWBACK"],
      };
    }
    return { action: "deny", deltaCents: 0, reasonCodes: ["ORDER_REFUNDED_NO_REWARD"] };
  }
  if (
    input.orderCreatedAtMs < input.attributedAtMs ||
    input.orderCreatedAtMs - input.attributedAtMs > input.attributionWindowMs
  ) {
    return { action: "deny", deltaCents: 0, reasonCodes: ["OUTSIDE_ATTRIBUTION_WINDOW"] };
  }
  if (input.rewardAlreadyIssued) {
    return { action: "noop", deltaCents: 0, reasonCodes: ["REWARD_ALREADY_ISSUED"] };
  }
  return { action: "issue", deltaCents: rewardCents, reasonCodes: ["ATTRIBUTION_VERIFIED"] };
}

export function validateB39AffiliateCreative(input: B39AffiliateCreativeInput): {
  approved: true;
  creativeHash: string;
} {
  if (!input.aiSafetyLabelPresent || input.labelCroppedOrObscured) {
    throw new B39DomainError(
      "B39_AI_LABEL_INTEGRITY_VIOLATION",
      "Safety/AI labels must remain intact and uncropped on all affiliate creatives.",
      422,
    );
  }
  if (!input.disclosureTextPresent) {
    throw new B39DomainError(
      "B39_DISCLOSURE_REQUIRED",
      "Affiliate creative must include commercial disclosure text.",
      422,
    );
  }
  const lower = input.captionText.toLowerCase();
  if (!input.approvedHealthClaimWaiver) {
    for (const phrase of B39_FORBIDDEN_HEALTH_CLAIMS) {
      if (lower.includes(phrase)) {
        throw new B39DomainError(
          "B39_MISLEADING_HEALTH_CLAIM_FORBIDDEN",
          `Unapproved health/longevity claim forbidden: '${phrase}'.`,
          422,
        );
      }
    }
  }
  return { approved: true, creativeHash: sha256Hex(JSON.stringify(input)) };
}

export function evaluateB39UgcShowcase(input: B39UgcShowcaseInput): {
  publishToDiscovery: boolean;
  reasonCodes: string[];
} {
  if (!input.optedInPublic || !input.scope) {
    return { publishToDiscovery: false, reasonCodes: ["DEFAULT_PRIVATE_NO_OPT_IN"] };
  }
  if (input.expiresAtMs === null || input.nowMs > input.expiresAtMs) {
    return { publishToDiscovery: false, reasonCodes: ["PUBLIC_AUTHORIZATION_EXPIRED"] };
  }
  if (
    (input.containsMinor || input.containsDeceased) &&
    !input.hasElevatedIndependentAuthorization
  ) {
    throw new B39DomainError(
      "B39_ELEVATED_PROMOTION_AUTH_REQUIRED",
      "Minor or deceased works cannot be used for public promotion without elevated independent authorization.",
      403,
    );
  }
  return { publishToDiscovery: true, reasonCodes: ["PUBLIC_SHOWCASE_AUTHORIZED"] };
}

export function evaluateB39AbuseRisk(input: B39AbuseCheckInput): {
  flagged: boolean;
  appealEligible: true;
  signals: B39AbuseSignal[];
} {
  if (input.crossPurposeIdentityProfilingAttempted) {
    throw new B39DomainError(
      "B39_CROSS_PURPOSE_PROFILING_FORBIDDEN",
      "Anti-abuse features must not build cross-purpose sensitive identity profiles.",
      422,
    );
  }
  return {
    flagged: input.signals.length > 0,
    appealEligible: true,
    signals: [...input.signals],
  };
}
