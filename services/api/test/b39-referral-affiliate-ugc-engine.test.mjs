import assert from "node:assert/strict";
import test from "node:test";

import {
  B39DomainError,
  evaluateB39AbuseRisk,
  evaluateB39ReferralLanding,
  evaluateB39RewardLedgerEntry,
  evaluateB39UgcShowcase,
  signB39ReferralToken,
  validateB39AffiliateCreative,
} from "../dist/b39-referral-affiliate-ugc-engine.js";

test("B39-R01: referral link verifies token, hides identity, and blocks unauthorized referrer works", () => {
  const secret = "b39-ref-secret";
  const nowMs = Date.parse("2026-12-31T12:00:00.000Z");
  const expiresAtMs = nowMs + 86_400_000;
  const token = signB39ReferralToken({
    referralId: "ref-1",
    tenantId: "t1",
    referrerActorId: "usr-ref",
    expiresAtMs,
    secret,
  });

  const view = evaluateB39ReferralLanding(
    {
      referralId: "ref-1",
      tenantId: "t1",
      referrerActorId: "usr-ref",
      revoked: false,
      expiresAtMs,
      nowMs,
      includeReferrerWork: true,
      referrerWorkAuthorized: false,
      tokenHex: token,
    },
    secret,
  );
  assert.deepEqual(view, { allowed: true, exposeReferrerWork: false, exposeReferrerIdentity: false });

  assert.throws(
    () =>
      evaluateB39ReferralLanding(
        {
          referralId: "ref-1",
          tenantId: "t1",
          referrerActorId: "usr-ref",
          revoked: true,
          expiresAtMs,
          nowMs,
          includeReferrerWork: false,
          referrerWorkAuthorized: false,
          tokenHex: token,
        },
        secret,
      ),
    (err) => err instanceof B39DomainError && err.code === "B39_REFERRAL_REVOKED",
  );
});

test("B39-R02: reward ledger claws back issued rewards on refund and enforces attribution window", () => {
  const issued = evaluateB39RewardLedgerEntry({
    rewardId: "rw-1",
    orderId: "ord-1",
    orderTotalCents: 10000,
    rewardBps: 1000,
    attributedAtMs: 1000,
    orderCreatedAtMs: 5000,
    attributionWindowMs: 86_400_000,
    orderRefunded: false,
    rewardAlreadyIssued: false,
  });
  assert.equal(issued.action, "issue");
  assert.equal(issued.deltaCents, 1000);

  const clawback = evaluateB39RewardLedgerEntry({
    rewardId: "rw-1",
    orderId: "ord-1",
    orderTotalCents: 10000,
    rewardBps: 1000,
    attributedAtMs: 1000,
    orderCreatedAtMs: 5000,
    attributionWindowMs: 86_400_000,
    orderRefunded: true,
    rewardAlreadyIssued: true,
  });
  assert.equal(clawback.action, "clawback");
  assert.equal(clawback.deltaCents, -1000);

  const outside = evaluateB39RewardLedgerEntry({
    rewardId: "rw-2",
    orderId: "ord-2",
    orderTotalCents: 10000,
    rewardBps: 1000,
    attributedAtMs: 0,
    orderCreatedAtMs: 99_000_000,
    attributionWindowMs: 86_400_000,
    orderRefunded: false,
    rewardAlreadyIssued: false,
  });
  assert.equal(outside.action, "deny");
});

test("B39-R03: forbids cropped AI labels and misleading health/longevity claims", () => {
  assert.throws(
    () =>
      validateB39AffiliateCreative({
        affiliateId: "aff-1",
        aiSafetyLabelPresent: true,
        labelCroppedOrObscured: true,
        disclosureTextPresent: true,
        captionText: "Try our memorial photo app",
        approvedHealthClaimWaiver: false,
      }),
    (err) => err instanceof B39DomainError && err.code === "B39_AI_LABEL_INTEGRITY_VIOLATION",
  );
  assert.throws(
    () =>
      validateB39AffiliateCreative({
        affiliateId: "aff-1",
        aiSafetyLabelPresent: true,
        labelCroppedOrObscured: false,
        disclosureTextPresent: true,
        captionText: "This app predicts lifespan accurately!",
        approvedHealthClaimWaiver: false,
      }),
    (err) => err instanceof B39DomainError && err.code === "B39_MISLEADING_HEALTH_CLAIM_FORBIDDEN",
  );
  const ok = validateB39AffiliateCreative({
    affiliateId: "aff-1",
    aiSafetyLabelPresent: true,
    labelCroppedOrObscured: false,
    disclosureTextPresent: true,
    captionText: "Illustrative AI family keepsake experience (sponsored)",
    approvedHealthClaimWaiver: false,
  });
  assert.equal(ok.approved, true);
});

test("B39-R04 & R05: default-private UGC, expired public auth, minor/deceased block, and anti-profiling", () => {
  const nowMs = Date.parse("2026-12-31T12:00:00.000Z");
  assert.equal(
    evaluateB39UgcShowcase({
      workId: "w-1",
      optedInPublic: false,
      scope: null,
      expiresAtMs: null,
      nowMs,
      containsMinor: false,
      containsDeceased: false,
      hasElevatedIndependentAuthorization: false,
    }).publishToDiscovery,
    false,
  );
  assert.equal(
    evaluateB39UgcShowcase({
      workId: "w-1",
      optedInPublic: true,
      scope: "gallery",
      expiresAtMs: nowMs - 1000,
      nowMs,
      containsMinor: false,
      containsDeceased: false,
      hasElevatedIndependentAuthorization: false,
    }).publishToDiscovery,
    false,
  );
  assert.throws(
    () =>
      evaluateB39UgcShowcase({
        workId: "w-minor",
        optedInPublic: true,
        scope: "commercial",
        expiresAtMs: nowMs + 86_400_000,
        nowMs,
        containsMinor: true,
        containsDeceased: false,
        hasElevatedIndependentAuthorization: false,
      }),
    (err) => err instanceof B39DomainError && err.code === "B39_ELEVATED_PROMOTION_AUTH_REQUIRED",
  );
  assert.throws(
    () =>
      evaluateB39AbuseRisk({
        eventId: "ab-1",
        signals: ["self_referral"],
        crossPurposeIdentityProfilingAttempted: true,
      }),
    (err) => err instanceof B39DomainError && err.code === "B39_CROSS_PURPOSE_PROFILING_FORBIDDEN",
  );
  const flagged = evaluateB39AbuseRisk({
    eventId: "ab-2",
    signals: ["device_farm", "payment_loop"],
    crossPurposeIdentityProfilingAttempted: false,
  });
  assert.equal(flagged.flagged, true);
  assert.equal(flagged.appealEligible, true);
});
