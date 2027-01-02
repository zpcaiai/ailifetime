export type B38Channel = "email" | "phone" | "sms" | "wechat";

export class B38DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B38DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export function evaluateB38LeadCtaConsent(params: {
  ctaWasStandaloneAndUnprechecked: boolean;
  serviceConsentBundledWithMarketing: boolean;
  hasCrisisOrVulnerabilitySignal: boolean;
  disclosedRecipientPartnerId: string;
  disclosedPurpose: string;
  consentedChannels: B38Channel[];
  expiresAtMs: number;
  nowMs: number;
}): {
  valid: true;
  consentedChannels: B38Channel[];
  expiresAtMs: number;
} {
  if (params.hasCrisisOrVulnerabilitySignal) {
    throw new B38DomainError(
      "B38_CRISIS_SIGNAL_LEAD_FORBIDDEN",
      "Crisis or vulnerability signals must never trigger a sales or CRM lead.",
      403,
    );
  }
  if (!params.ctaWasStandaloneAndUnprechecked || params.serviceConsentBundledWithMarketing) {
    throw new B38DomainError(
      "B38_SEPARATE_UNPRECHECKED_CTA_REQUIRED",
      "Lead handoff requires a standalone, explicit, un-prechecked CTA separate from service consent.",
      400,
    );
  }
  if (
    !params.disclosedRecipientPartnerId.trim() ||
    !params.disclosedPurpose.trim() ||
    params.consentedChannels.length === 0 ||
    params.expiresAtMs <= params.nowMs
  ) {
    throw new B38DomainError("B38_CONSENT_DISCLOSURE_INCOMPLETE", "Recipient, purpose, channels, and future expiry are required.", 400);
  }
  return {
    valid: true,
    consentedChannels: [...new Set(params.consentedChannels)],
    expiresAtMs: params.expiresAtMs,
  };
}

export function projectB38MinimalLeadPayload(input: {
  name: string;
  contact: string;
  selectedTopic: string;
  sourceSessionId: string;
  rawPhoto?: unknown;
  facialEmbedding?: unknown;
  chatTranscript?: unknown;
  crisisSignal?: unknown;
  familyPrivacyNotes?: unknown;
}) {
  if (
    input.rawPhoto !== undefined ||
    input.facialEmbedding !== undefined ||
    input.chatTranscript !== undefined ||
    input.crisisSignal !== undefined ||
    input.familyPrivacyNotes !== undefined
  ) {
    throw new B38DomainError(
      "B38_SENSITIVE_FIELDS_FORBIDDEN",
      "Raw photos, facial embeddings, chat transcripts, crisis signals, and family privacy data must never be sent to CRM.",
      403,
    );
  }
  return {
    name: input.name.trim(),
    contact: input.contact.trim(),
    selectedTopic: input.selectedTopic.trim(),
    sourceSessionId: input.sourceSessionId.trim(),
  };
}

export function evaluateB38PartnerContactAttempt(params: {
  attemptedChannel: B38Channel;
  consentedChannels: B38Channel[];
  expiresAtMs: number;
  nowMs: number;
  globallySuppressedOrWithdrawn: boolean;
  complaintBlocked: boolean;
}): { allowed: true; channel: B38Channel } {
  if (params.globallySuppressedOrWithdrawn || params.complaintBlocked) {
    throw new B38DomainError(
      "B38_SUPPRESSED_CONTACT_BLOCKED",
      "Contact blocked by withdrawal, global suppression, or complaint block across lists, journeys, and remarketing.",
      403,
    );
  }
  if (params.nowMs >= params.expiresAtMs) {
    throw new B38DomainError("B38_LEAD_CONSENT_EXPIRED", "Lead contact authorization has expired.", 403);
  }
  if (!params.consentedChannels.includes(params.attemptedChannel)) {
    throw new B38DomainError(
      "B38_CHANNEL_NOT_CONSENTED",
      `Partner attempted contact via '${params.attemptedChannel}', which was not consented.`,
      403,
    );
  }
  return { allowed: true, channel: params.attemptedChannel };
}

export function computeB38LeadAttribution(params: {
  impressions: number;
  explicitLeadRequests: number;
  validContacts: number;
  closedDeals: number;
  usesSensitivePsychographicScoring: boolean;
}) {
  if (params.usesSensitivePsychographicScoring) {
    throw new B38DomainError(
      "B38_SENSITIVE_PRESSURE_OPTIMIZATION_FORBIDDEN",
      "Attribution must not optimize sales pressure using sensitive emotional or psychographic profiling.",
      403,
    );
  }
  return {
    requestRate: params.impressions > 0 ? params.explicitLeadRequests / params.impressions : 0,
    conversionRate: params.explicitLeadRequests > 0 ? params.closedDeals / params.explicitLeadRequests : 0,
    validContacts: params.validContacts,
  };
}
