export type B73Purpose = "transactional" | "generation" | "family" | "security" | "marketing" | "annual_ritual" | "partner_service";
export type B73Channel = "email" | "sms" | "push" | "wechat" | "in_app";

export class B73DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B73DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface B73PreferenceSnapshot {
  globalUnsubscribed: boolean;
  unsubscribedPurposes: B73Purpose[];
  unsubscribedChannels: B73Channel[];
  marketingOptInExplicit: boolean;
  isMinor: boolean;
  quietHoursStart: number; // default 22
  quietHoursEnd: number; // default 8
  dailyCap: number;
  sentLast24h: number;
  contactIsolatedOrDeleted: boolean;
}

export function evaluateB73RealtimeSendEligibility(params: {
  purpose: B73Purpose;
  channel: B73Channel;
  utcTimestampMs: number;
  recipientUtcOffsetMinutes: number;
  partnerAttemptsOverride: boolean;
  embedsMarketingCopy: boolean;
  preferences: B73PreferenceSnapshot;
}): { allowed: true; localHour: number } {
  if (params.preferences.contactIsolatedOrDeleted) {
    throw new B73DomainError("B73_CONTACT_ISOLATED", "Contact point is isolated due to email/phone change, revoked invite, or deletion.", 403);
  }
  if (params.purpose === "security" && params.embedsMarketingCopy) {
    throw new B73DomainError("B73_SECURITY_MARKETING_MIX_FORBIDDEN", "Core security notifications must never embed marketing.", 400);
  }
  if (params.partnerAttemptsOverride && params.preferences.globalUnsubscribed) {
    throw new B73DomainError("B73_PARTNER_GLOBAL_OVERRIDE_FORBIDDEN", "Partners may never override a user's global unsubscribe.", 403);
  }

  const localDate = new Date(params.utcTimestampMs + params.recipientUtcOffsetMinutes * 60_000);
  const localHour = localDate.getUTCHours();

  if (params.purpose === "security") {
    return { allowed: true, localHour };
  }

  if (params.purpose === "marketing") {
    if (params.preferences.isMinor && !params.preferences.marketingOptInExplicit) {
      throw new B73DomainError("B73_MINOR_MARKETING_DEFAULT_OFF", "Minor marketing is disabled by default.", 403);
    }
    if (!params.preferences.marketingOptInExplicit) {
      throw new B73DomainError("B73_MARKETING_CONSENT_REQUIRED", "Explicit marketing opt-in required.", 403);
    }
  }

  if (
    params.preferences.globalUnsubscribed ||
    params.preferences.unsubscribedPurposes.includes(params.purpose) ||
    params.preferences.unsubscribedChannels.includes(params.channel)
  ) {
    throw new B73DomainError("B73_UNSUBSCRIBED", "Recipient unsubscribed globally, for purpose, or for channel.", 403);
  }

  if (params.purpose !== "transactional") {
    const qs = params.preferences.quietHoursStart;
    const qe = params.preferences.quietHoursEnd;
    const inQuiet = qs > qe ? localHour >= qs || localHour < qe : localHour >= qs && localHour < qe;
    if (inQuiet) {
      throw new B73DomainError("B73_QUIET_HOURS_ACTIVE", `Blocked by recipient quiet hours (localHour=${localHour}).`, 422);
    }
    if (params.preferences.sentLast24h >= params.preferences.dailyCap) {
      throw new B73DomainError("B73_FREQUENCY_CAP_REACHED", "Daily notification frequency cap reached.", 429);
    }
  }

  return { allowed: true, localHour };
}

export function mergeB73AccountPreferences(primary: B73PreferenceSnapshot, secondary: B73PreferenceSnapshot): B73PreferenceSnapshot {
  const globalUnsubscribed = primary.globalUnsubscribed || secondary.globalUnsubscribed;
  const unsubscribedPurposes = [...new Set([...primary.unsubscribedPurposes, ...secondary.unsubscribedPurposes])];
  const unsubscribedChannels = [...new Set([...primary.unsubscribedChannels, ...secondary.unsubscribedChannels])];
  const marketingDenied =
    globalUnsubscribed ||
    unsubscribedPurposes.includes("marketing") ||
    !primary.marketingOptInExplicit ||
    !secondary.marketingOptInExplicit;
  return {
    ...primary,
    globalUnsubscribed,
    unsubscribedPurposes,
    unsubscribedChannels,
    marketingOptInExplicit: !marketingDenied,
    isMinor: primary.isMinor || secondary.isMinor,
    dailyCap: Math.min(primary.dailyCap, secondary.dailyCap),
  };
}

export function processB73AnonymousUnsubscribe(params: {
  tokenFormatValid: boolean;
  contactExistsInStore: boolean;
}): {
  httpStatus: 200;
  publicMessage: "If a matching subscription exists, it has been updated.";
  appliedInternally: boolean;
} {
  if (!params.tokenFormatValid) {
    throw new B73DomainError("B73_INVALID_UNSUBSCRIBE_TOKEN", "Malformed unsubscribe token.", 400);
  }
  return {
    httpStatus: 200,
    publicMessage: "If a matching subscription exists, it has been updated.",
    appliedInternally: params.contactExistsInStore,
  };
}
