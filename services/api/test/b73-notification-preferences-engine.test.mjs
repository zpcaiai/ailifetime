import assert from "node:assert/strict";
import test from "node:test";

import {
  B73DomainError,
  evaluateB73RealtimeSendEligibility,
  mergeB73AccountPreferences,
  processB73AnonymousUnsubscribe,
} from "../dist/b73-notification-preferences-engine.js";

const BASE_PREF = {
  globalUnsubscribed: false,
  unsubscribedPurposes: [],
  unsubscribedChannels: [],
  marketingOptInExplicit: true,
  isMinor: false,
  quietHoursStart: 22,
  quietHoursEnd: 8,
  dailyCap: 3,
  sentLast24h: 0,
  contactIsolatedOrDeleted: false,
};

test("B73 blocks nighttime send in recipient timezone, blocks security+marketing mix, and prevents account-merge resurrection", () => {
  // 18:00 UTC + 9h (JST) = 03:00 local -> blocked by quiet hours!
  const utc18 = Date.parse("2027-01-01T18:00:00.000Z");
  assert.throws(
    () =>
      evaluateB73RealtimeSendEligibility({
        purpose: "marketing",
        channel: "push",
        utcTimestampMs: utc18,
        recipientUtcOffsetMinutes: 540,
        partnerAttemptsOverride: false,
        embedsMarketingCopy: false,
        preferences: BASE_PREF,
      }),
    (err) => err instanceof B73DomainError && err.code === "B73_QUIET_HOURS_ACTIVE",
  );

  // Urgent security bypasses quiet hours ONLY when free of marketing
  assert.equal(
    evaluateB73RealtimeSendEligibility({
      purpose: "security",
      channel: "sms",
      utcTimestampMs: utc18,
      recipientUtcOffsetMinutes: 540,
      partnerAttemptsOverride: false,
      embedsMarketingCopy: false,
      preferences: BASE_PREF,
    }).allowed,
    true,
  );

  assert.throws(
    () =>
      evaluateB73RealtimeSendEligibility({
        purpose: "security",
        channel: "sms",
        utcTimestampMs: utc18,
        recipientUtcOffsetMinutes: 540,
        partnerAttemptsOverride: false,
        embedsMarketingCopy: true,
        preferences: BASE_PREF,
      }),
    (err) => err instanceof B73DomainError && err.code === "B73_SECURITY_MARKETING_MIX_FORBIDDEN",
  );

  // Account merge must NEVER resurrect unsubscribed marketing
  const merged = mergeB73AccountPreferences(BASE_PREF, {
    ...BASE_PREF,
    unsubscribedPurposes: ["marketing"],
    marketingOptInExplicit: false,
  });
  assert.equal(merged.marketingOptInExplicit, false);
  assert.ok(merged.unsubscribedPurposes.includes("marketing"));
});

test("B73 prevents email enumeration on anonymous unsubscribe and enforces minor marketing default-off", () => {
  const existingResp = processB73AnonymousUnsubscribe({ tokenFormatValid: true, contactExistsInStore: true });
  const missingResp = processB73AnonymousUnsubscribe({ tokenFormatValid: true, contactExistsInStore: false });
  assert.equal(existingResp.httpStatus, missingResp.httpStatus);
  assert.equal(existingResp.publicMessage, missingResp.publicMessage);

  assert.throws(
    () =>
      evaluateB73RealtimeSendEligibility({
        purpose: "marketing",
        channel: "email",
        utcTimestampMs: Date.parse("2027-01-01T04:00:00.000Z"),
        recipientUtcOffsetMinutes: 540,
        partnerAttemptsOverride: false,
        embedsMarketingCopy: false,
        preferences: { ...BASE_PREF, isMinor: true, marketingOptInExplicit: false },
      }),
    (err) => err instanceof B73DomainError && err.code === "B73_MINOR_MARKETING_DEFAULT_OFF",
  );
});
