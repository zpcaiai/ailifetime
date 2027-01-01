import assert from "node:assert/strict";
import test from "node:test";

import {
  B38DomainError,
  computeB38LeadAttribution,
  evaluateB38LeadCtaConsent,
  evaluateB38PartnerContactAttempt,
  projectB38MinimalLeadPayload,
} from "../dist/b38-crm-lead-handoff-engine.js";

test("B38 requires standalone un-prechecked CTA, blocks crisis leads, and strips sensitive CRM fields", () => {
  assert.throws(
    () =>
      evaluateB38LeadCtaConsent({
        ctaWasStandaloneAndUnprechecked: true,
        serviceConsentBundledWithMarketing: false,
        hasCrisisOrVulnerabilitySignal: true,
        disclosedRecipientPartnerId: "partner-1",
        disclosedPurpose: "retirement_consultation",
        consentedChannels: ["email"],
        expiresAtMs: 2_000_000,
        nowMs: 1_000_000,
      }),
    (err) => err instanceof B38DomainError && err.code === "B38_CRISIS_SIGNAL_LEAD_FORBIDDEN",
  );

  assert.throws(
    () =>
      projectB38MinimalLeadPayload({
        name: "Sato",
        contact: "sato@example.com",
        selectedTopic: "pension",
        sourceSessionId: "sess-1",
        chatTranscript: "private chat",
      }),
    (err) => err instanceof B38DomainError && err.code === "B38_SENSITIVE_FIELDS_FORBIDDEN",
  );
});

test("B38 blocks phone calls when user consented only to email and blocks suppressed contacts", () => {
  assert.throws(
    () =>
      evaluateB38PartnerContactAttempt({
        attemptedChannel: "phone",
        consentedChannels: ["email"],
        expiresAtMs: 2_000_000,
        nowMs: 1_000_000,
        globallySuppressedOrWithdrawn: false,
        complaintBlocked: false,
      }),
    (err) => err instanceof B38DomainError && err.code === "B38_CHANNEL_NOT_CONSENTED",
  );

  assert.throws(
    () =>
      evaluateB38PartnerContactAttempt({
        attemptedChannel: "email",
        consentedChannels: ["email"],
        expiresAtMs: 2_000_000,
        nowMs: 1_000_000,
        globallySuppressedOrWithdrawn: true,
        complaintBlocked: false,
      }),
    (err) => err instanceof B38DomainError && err.code === "B38_SUPPRESSED_CONTACT_BLOCKED",
  );

  const attr = computeB38LeadAttribution({
    impressions: 100,
    explicitLeadRequests: 10,
    validContacts: 8,
    closedDeals: 2,
    usesSensitivePsychographicScoring: false,
  });
  assert.equal(attr.conversionRate, 0.2);
});
