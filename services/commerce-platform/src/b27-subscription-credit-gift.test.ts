import assert from "node:assert/strict";
import test from "node:test";
import {
  CatalogPricingService,
  hmac,
  InMemoryCommerceFinanceRepository,
  OrderDeliveryService,
  PaymentLedgerService,
  sha256,
  stableJson,
  SubscriptionCreditGiftService,
  type PaymentAdapter,
} from "./index.js";

const BASE_TIME = "2026-12-20T06:00:00.000Z";
const PEPPER = "b27-synthetic-gift-pepper-at-least-thirty-two-bytes";
const SECRET = "b27-synthetic-payment-secret-at-least-thirty-two-bytes";

function createTestPaymentAdapter(): PaymentAdapter {
  let seq = 0;
  return {
    async createTokenizedIntent() {
      seq += 1;
      return { providerIntentId: `pi_b27_${seq}` };
    },
    async refund(input) {
      seq += 1;
      return { providerRefundId: `re_b27_${seq}`, receiptSha256: sha256(stableJson(input)) };
    },
  };
}

test("B27-R01 & Negative Case 2 (升级降级同时发生) & Constraint 1 (订阅取消不应删除已购买永久作品): full lifecycle, concurrent upgrade/downgrade revision guard, and permanent purchased artwork preservation", async () => {
  let clock = new Date(BASE_TIME);
  const now = () => new Date(clock);
  const repository = new InMemoryCommerceFinanceRepository();
  const payments = new PaymentLedgerService(createTestPaymentAdapter(), SECRET, repository, now);
  const orders = new OrderDeliveryService(SECRET, repository, now);
  const catalog = new CatalogPricingService(now);

  // Create and pay for a permanent one-time artwork order + delivery asset
  const entitlement = {
    ageNodes: 10,
    participants: 2,
    resolution: "4k",
    redoCount: 2,
    retentionDays: 365,
    exportAllowed: true,
    printAllowed: true,
    supportTier: "priority" as const,
  };
  catalog.publishSku({
    sku: "PERMANENT_ALBUM_4K",
    version: 1,
    tenantId: "tenant-b27",
    kind: "one_time_artwork",
    title: "Permanent 0-100 Family Time Album",
    activeFrom: BASE_TIME,
    entitlement,
  });
  catalog.publishPrice({
    id: "price-perm-1",
    tenantId: "tenant-b27",
    sku: "PERMANENT_ALBUM_4K",
    skuVersion: 1,
    version: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    unitAmountMinor: 19_900,
    estimatedCostMinor: 3_500,
    taxBasisPoints: 600,
    activeFrom: BASE_TIME,
  });
  const quote = catalog.quote({
    tenantId: "tenant-b27",
    sku: "PERMANENT_ALBUM_4K",
    skuVersion: 1,
    priceVersion: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    promotionIds: [],
    ttlSeconds: 600,
  });
  const permanentOrder = await orders.create({
    id: "order-permanent-001",
    tenantId: "tenant-b27",
    quote,
    participantConsentEvidenceSha256: sha256("consent-permanent-001"),
    items: [
      {
        id: "item-perm-1",
        sku: quote.sku,
        skuVersion: quote.skuVersion,
        priceVersion: quote.priceVersion,
        entitlement: quote.entitlement,
        templateVersion: "tpl-v1",
        participantIds: ["p-1"],
        deliveryPromise: "instant",
        generationJobIds: ["job-perm-1"],
        shareIds: [],
      },
    ],
  });
  const payIntent = await payments.createIntent({
    tenantId: "tenant-b27",
    quoteId: quote.id,
    providerPaymentToken: "tok_perm_001",
    amountMinor: quote.totalMinor,
    currency: quote.currency,
    idempotencyKey: "idem-perm-pay-001",
  });
  await orders.linkPayment("tenant-b27", permanentOrder.id, payIntent.id);
  const paidPayload = stableJson({
    tenantId: "tenant-b27",
    eventId: "evt-perm-paid-1",
    providerIntentId: payIntent.providerIntentId,
    sequence: 1,
    type: "paid",
    occurredAt: BASE_TIME,
    amountMinor: quote.totalMinor,
  });
  await payments.processWebhook(
    {
      tenantId: "tenant-b27",
      eventId: "evt-perm-paid-1",
      providerIntentId: payIntent.providerIntentId,
      sequence: 1,
      type: "paid",
      occurredAt: BASE_TIME,
      amountMinor: quote.totalMinor,
      rawBody: paidPayload,
      signature: hmac(SECRET, paidPayload),
    },
    { taxMinor: quote.taxMinor, channelShareMinor: 0 },
  );
  await orders.confirmPaid("tenant-b27", permanentOrder.id);
  await orders.registerAsset("tenant-b27", {
    id: "asset-permanent-001",
    orderId: permanentOrder.id,
    itemId: "item-perm-1",
    artifactSha256: sha256("permanent-4k-bytes"),
    objectReference: "object_ref_permanent_4k",
    maximumDownloads: 5,
    expiresAt: "2027-12-20T06:00:00.000Z",
  });

  // Publish plans (including dark-pattern rejection check for B27-R05)
  const service = new SubscriptionCreditGiftService(PEPPER, now);
  assert.throws(
    () =>
      service.publishPlan({
        id: "dark-plan",
        version: 1,
        periodDays: 30,
        trialDays: 0,
        graceDays: 3,
        autoRenew: true,
        entitlementEffective: "immediate",
        cancellationEffective: "period_end",
        cancellationStepsRequired: 4,
      }),
    /DARK_PATTERN_PROHIBITED/,
  );

  await service.transactInRepository(repository, "tenant-b27", (svc) => {
    svc.publishPlan({
      id: "standard-monthly",
      version: 1,
      periodDays: 30,
      trialDays: 7,
      graceDays: 5,
      autoRenew: true,
      entitlementEffective: "immediate",
      cancellationEffective: "period_end",
      tierRank: 20,
      priceMinor: 2_900,
    });
    svc.publishPlan({
      id: "pro-annual",
      version: 1,
      periodDays: 365,
      trialDays: 0,
      graceDays: 7,
      autoRenew: true,
      entitlementEffective: "immediate",
      cancellationEffective: "period_end",
      tierRank: 30,
      priceMinor: 19_900,
    });
    svc.publishPlan({
      id: "lite-monthly",
      version: 1,
      periodDays: 30,
      trialDays: 0,
      graceDays: 3,
      autoRenew: true,
      entitlementEffective: "next_period",
      cancellationEffective: "period_end",
      tierRank: 10,
      priceMinor: 990,
    });

    const sub = svc.subscribe({
      id: "sub-holder-1",
      accountId: "acc-holder",
      planId: "standard-monthly",
      planVersion: 1,
      startsAt: BASE_TIME,
    });
    assert.equal(sub.state, "trial");
    assert.equal(sub.revision, 1);

    // Trial -> active -> grace (payment_failed) -> active (payment_recovered) -> pause -> resume
    const active = svc.transition("sub-holder-1", "trial_convert");
    assert.equal(active.state, "active");
    const grace = svc.transition("sub-holder-1", "payment_failed");
    assert.equal(grace.state, "grace");
    assert.ok(grace.graceEndsAt !== undefined);
    const recovered = svc.transition("sub-holder-1", "payment_recovered");
    assert.equal(recovered.state, "active");
    assert.equal(svc.transition("sub-holder-1", "pause").state, "paused");
    const resumed = svc.transition("sub-holder-1", "resume");
    assert.equal(resumed.state, "active");

    // Negative Case 2 (`升级降级同时发生`):
    // Two concurrent requests read expectedRevision = resumed.revision; upgrade wins, concurrent downgrade with stale revision fails closed!
    const staleRevision = resumed.revision!;
    const upgraded = svc.changePlan("sub-holder-1", "pro-annual", 1, "immediate", {
      expectedRevision: staleRevision,
    });
    assert.equal(upgraded.planId, "pro-annual");
    assert.equal(upgraded.lastChangeDirection, "upgrade");
    assert.throws(
      () =>
        svc.changePlan("sub-holder-1", "lite-monthly", 1, "next_period", {
          expectedRevision: staleRevision,
        }),
      /SUBSCRIPTION_CONCURRENT_PLAN_CHANGE/,
    );

    // Schedule downgrade at current revision -> concurrent upgrade while pendingPlanId exists also fails closed
    const downgradedNext = svc.changePlan("sub-holder-1", "lite-monthly", 1, "next_period", {
      expectedRevision: upgraded.revision,
    });
    assert.equal(downgradedNext.pendingPlanId, "lite-monthly:1");
    assert.equal(downgradedNext.lastChangeDirection, "downgrade");
    assert.throws(
      () => svc.changePlan("sub-holder-1", "standard-monthly", 1, "next_period"),
      /SUBSCRIPTION_CONCURRENT_PLAN_CHANGE/,
    );
  });

  // Hydrate into a fresh service instance (proving durable round-trip) and cancel in 1 click
  const reloaded = new SubscriptionCreditGiftService(PEPPER, now);
  const cancelResult = await reloaded.transactInRepository(repository, "tenant-b27", (svc, state) =>
    svc.cancelOneClick(
      {
        subscriptionId: "sub-holder-1",
        accountId: "acc-holder",
        immediate: true,
        reason: "user_one_click_exit",
      },
      state,
    ),
  );
  assert.equal(cancelResult.subscription.state, "cancelled");
  assert.equal(cancelResult.oneStepExitConfirmed, true);
  assert.deepEqual(cancelResult.preservedOrderIds, ["order-permanent-001"]);
  assert.deepEqual(cancelResult.preservedDeliveryAssetIds, ["asset-permanent-001"]);

  // Verify permanent purchased work download STILL works after subscription cancellation!
  const dlToken = await orders.issueDownload("tenant-b27", "asset-permanent-001", 300);
  const downloaded = await orders.download(dlToken, async () => ({
    succeeded: true,
    bytesSha256: sha256("permanent-4k-bytes"),
  }));
  assert.equal(downloaded.objectReference, "object_ref_permanent_4k");
  assert.equal(downloaded.artifactSha256, sha256("permanent-4k-bytes"));
});

test("B27-R02 & Constraint 2 & Negative Case 3 (支付失败但额度已发放): immutable hash-chained credit ledger, payment-captured gate, anomaly clawback, expiry disclosure, and statutory non-forfeiture", async () => {
  const now = () => new Date(BASE_TIME);
  const repository = new InMemoryCommerceFinanceRepository();
  const payments = new PaymentLedgerService(createTestPaymentAdapter(), SECRET, repository, now);
  const service = new SubscriptionCreditGiftService(PEPPER, now);

  // Create two payment intents: one pending/failed, one paid
  const failedIntent = await payments.createIntent({
    tenantId: "tenant-b27",
    quoteId: "quote-credits-fail",
    providerPaymentToken: "tok_fail_credits",
    amountMinor: 5_000,
    currency: "CNY",
    idempotencyKey: "idem-credits-fail",
  });
  const failedWebhookBody = stableJson({
    tenantId: "tenant-b27",
    eventId: "evt-credits-failed-1",
    providerIntentId: failedIntent.providerIntentId,
    sequence: 1,
    type: "failed",
    occurredAt: BASE_TIME,
    amountMinor: 5_000,
  });
  await payments.processWebhook(
    {
      tenantId: "tenant-b27",
      eventId: "evt-credits-failed-1",
      providerIntentId: failedIntent.providerIntentId,
      sequence: 1,
      type: "failed",
      occurredAt: BASE_TIME,
      amountMinor: 5_000,
      rawBody: failedWebhookBody,
      signature: hmac(SECRET, failedWebhookBody),
    },
    { taxMinor: 0, channelShareMinor: 0 },
  );

  const paidIntent = await payments.createIntent({
    tenantId: "tenant-b27",
    quoteId: "quote-credits-ok",
    providerPaymentToken: "tok_paid_credits",
    amountMinor: 5_000,
    currency: "CNY",
    idempotencyKey: "idem-credits-ok",
  });
  const paidWebhookBody = stableJson({
    tenantId: "tenant-b27",
    eventId: "evt-credits-paid-1",
    providerIntentId: paidIntent.providerIntentId,
    sequence: 1,
    type: "paid",
    occurredAt: BASE_TIME,
    amountMinor: 5_000,
  });
  await payments.processWebhook(
    {
      tenantId: "tenant-b27",
      eventId: "evt-credits-paid-1",
      providerIntentId: paidIntent.providerIntentId,
      sequence: 1,
      type: "paid",
      occurredAt: BASE_TIME,
      amountMinor: 5_000,
      rawBody: paidWebhookBody,
      signature: hmac(SECRET, paidWebhookBody),
    },
    { taxMinor: 300, channelShareMinor: 0, liabilityAccount: "credit_liability" },
  );

  await service.transactInRepository(repository, "tenant-b27", (svc, state) => {
    // Negative Case 3a: Failed payment MUST NOT issue credits
    assert.throws(
      () =>
        svc.grantCreditsFromPayment(state, {
          id: "grant-from-failed",
          tenantId: "tenant-b27",
          accountId: "acc-buyer",
          paymentId: failedIntent.id,
          amount: 50,
          expiresAt: "2027-06-01T00:00:00.000Z",
          expiryRuleDisclosedBeforePurchase: true,
        }),
      /PAYMENT_NOT_CAPTURED/,
    );
    assert.equal(svc.balance("acc-buyer"), 0);

    // Constraint 2a: Undisclosed expiry rules MUST be rejected before purchase
    assert.throws(
      () =>
        svc.grantCreditsFromPayment(state, {
          id: "grant-undisclosed-expiry",
          tenantId: "tenant-b27",
          accountId: "acc-buyer",
          paymentId: paidIntent.id,
          amount: 50,
          expiresAt: "2027-06-01T00:00:00.000Z",
          expiryRuleDisclosedBeforePurchase: false,
        }),
      /CREDIT_EXPIRY_UNDISCLOSED/,
    );

    // Valid captured payment + disclosed expiry + statutoryNonForfeiture
    const granted = svc.grantCreditsFromPayment(state, {
      id: "grant-paid-ok",
      tenantId: "tenant-b27",
      accountId: "acc-buyer",
      paymentId: paidIntent.id,
      amount: 50,
      expiresAt: "2027-06-01T00:00:00.000Z",
      expiryRuleDisclosedBeforePurchase: true,
      statutoryNonForfeiture: true,
    });
    assert.equal(granted.amount, 50);
    assert.equal(svc.balance("acc-buyer"), 50);

    // Constraint 2b: Statutory non-forfeiture prevents forfeiting paid credits on expiry
    assert.throws(
      () =>
        svc.credit({
          id: "expire-statutory-blocked",
          accountId: "acc-buyer",
          kind: "expire",
          amount: 20,
          sourceId: "grant-paid-ok",
        }),
      /CREDIT_FORFEITURE_PROHIBITED/,
    );

    // Negative Case 3b: Simulate an anomalous out-of-band credit grant referencing failedIntent.id -> reconciliation claws it back!
    svc.credit({
      id: "anomalous-grant-1",
      accountId: "acc-anomaly",
      kind: "grant",
      amount: 30,
      sourceId: `payment:${failedIntent.id}`,
    });
    assert.equal(svc.balance("acc-anomaly"), 30);
    const reconciled = svc.reconcilePaymentCreditGrant(state, {
      tenantId: "tenant-b27",
      accountId: "acc-anomaly",
      paymentId: failedIntent.id,
      reversalEntryId: "clawback-anomaly-1",
    });
    assert.equal(reconciled.anomalyDetected, true);
    assert.equal(reconciled.clawbackEntry?.kind, "clawback");
    assert.equal(svc.balance("acc-anomaly"), 0);
    assert.equal(svc.verifyLedgerIntegrity("acc-anomaly").valid, true);
  });

  // Mutation / anti-cheating check: Tampering with a persisted ledger entry's amount breaks hash-chain verification on hydration!
  await assert.rejects(
    repository.transaction("tenant-b27", (state) => {
      const snapshot = state.subscriptionCreditGiftState!;
      const tamperedEntries = snapshot.creditsByAccount["acc-buyer"]!.map((entry) => ({
        ...entry,
        amount: 9_999,
      }));
      const mutated = {
        ...snapshot,
        creditsByAccount: {
          ...snapshot.creditsByAccount,
          "acc-buyer": tamperedEntries,
        },
      };
      const verifier = new SubscriptionCreditGiftService(PEPPER, now);
      verifier.hydrateState(mutated);
    }),
    /CREDIT_LEDGER_TAMPERED/,
  );
});

test("B27-R03, B27-R04, B27-R05, Constraint 3 & Negative Case 1 (重复兑换礼品码): gift terms, duplicate redemption block, policy non-bypass, anti-brute-force rate limit, family credit cap without payment-detail leakage, and 1-step billing portal", () => {
  let clock = new Date(BASE_TIME);
  const service = new SubscriptionCreditGiftService(PEPPER, () => new Date(clock));

  // Constraint 3: Cannot issue a gift unlocking a consent- or safety-prohibited feature
  assert.throws(
    () =>
      service.issueGift({
        tenantId: "tenant-b27",
        type: "sku",
        sku: "BYPASS_SKU",
        unlockedFeature: "unconsented_face_transform",
        regions: ["CN"],
        expiresAt: "2027-03-01T00:00:00.000Z",
        maximumRedemptions: 1,
        termsVersion: "gift-terms-2026-v1",
        code: "PROHIBITED-GIFT-999",
      }),
    /GIFT_POLICY_PROHIBITED/,
  );

  const gift = service.issueGift({
    tenantId: "tenant-b27",
    type: "denomination",
    amountMinor: 9_900,
    creditAmount: 25,
    regions: ["CN", "SG"],
    expiresAt: "2027-03-01T00:00:00.000Z",
    maximumRedemptions: 2,
    allowMultiplePerAccount: false,
    termsVersion: "gift-terms-2026-v1",
    code: "FESTIVAL-2026-GIFT-ABCD",
  });

  // Pre-redemption complete terms inspection
  const terms = service.giftTerms({
    code: "FESTIVAL-2026-GIFT-ABCD",
    tenantId: "tenant-b27",
  });
  assert.equal(terms.remainingRedemptions, 2);
  assert.match(terms.fullTermsSummary, /gift-terms-2026-v1/);
  assert.match(terms.policyNotice, /consent/);

  // Constraint 3 at redeem time: active consent / safety check cannot be bypassed by a valid gift code
  assert.throws(
    () =>
      service.redeemGift({
        code: "FESTIVAL-2026-GIFT-ABCD",
        tenantId: "tenant-b27",
        accountId: "acc-recipient-1",
        region: "CN",
        acceptedTermsVersion: "gift-terms-2026-v1",
        requesterFingerprint: "fp-recipient-1",
        idempotencyKey: "idem-gift-no-consent",
        consentActive: false,
      }),
    /GIFT_POLICY_PROHIBITED/,
  );

  // Valid redemption #1 mints 25 gift credits into immutable ledger
  const redeemed1 = service.redeemGift({
    code: "FESTIVAL-2026-GIFT-ABCD",
    tenantId: "tenant-b27",
    accountId: "acc-recipient-1",
    region: "CN",
    acceptedTermsVersion: "gift-terms-2026-v1",
    requesterFingerprint: "fp-recipient-1",
    idempotencyKey: "idem-gift-ok-1",
    consentActive: true,
    safetyPolicyAllowed: true,
  });
  assert.equal(redeemed1.id, gift.id);
  assert.equal(service.balance("acc-recipient-1"), 25);

  // Negative Case 1 (`重复兑换礼品码`):
  // 1) Same account attempting a second redemption with a new idempotencyKey fails closed (even when remainingRedemptions === 1)!
  assert.throws(
    () =>
      service.redeemGift({
        code: "FESTIVAL-2026-GIFT-ABCD",
        tenantId: "tenant-b27",
        accountId: "acc-recipient-1",
        region: "CN",
        acceptedTermsVersion: "gift-terms-2026-v1",
        requesterFingerprint: "fp-recipient-1",
        idempotencyKey: "idem-gift-dup-same-user",
      }),
    /GIFT_ALREADY_REDEEMED/,
  );
  assert.equal(service.balance("acc-recipient-1"), 25);

  // 2) Second distinct account consumes the 2nd and final redemption; 3rd account fails closed with GIFT_ALREADY_REDEEMED
  service.redeemGift({
    code: "FESTIVAL-2026-GIFT-ABCD",
    tenantId: "tenant-b27",
    accountId: "acc-recipient-2",
    region: "SG",
    acceptedTermsVersion: "gift-terms-2026-v1",
    requesterFingerprint: "fp-recipient-2",
    idempotencyKey: "idem-gift-ok-2",
  });
  assert.throws(
    () =>
      service.redeemGift({
        code: "FESTIVAL-2026-GIFT-ABCD",
        tenantId: "tenant-b27",
        accountId: "acc-recipient-3",
        region: "CN",
        acceptedTermsVersion: "gift-terms-2026-v1",
        requesterFingerprint: "fp-recipient-3",
        idempotencyKey: "idem-gift-exhausted-3",
      }),
    /GIFT_ALREADY_REDEEMED/,
  );

  // Brute-force enumeration protection: >5 attempts within 60s from same fingerprint triggers RATE_LIMIT
  for (let i = 0; i < 5; i += 1) {
    assert.throws(
      () =>
        service.redeemGift({
          code: `GUESSED-CODE-000${i}`,
          tenantId: "tenant-b27",
          accountId: "acc-attacker",
          region: "CN",
          acceptedTermsVersion: "gift-terms-2026-v1",
          requesterFingerprint: "fp-brute-force",
          idempotencyKey: `idem-guess-${i}-abcd`,
        }),
      /cannot be redeemed/,
    );
  }
  assert.throws(
    () =>
      service.redeemGift({
        code: "GUESSED-CODE-0006",
        tenantId: "tenant-b27",
        accountId: "acc-attacker",
        region: "CN",
        acceptedTermsVersion: "gift-terms-2026-v1",
        requesterFingerprint: "fp-brute-force",
        idempotencyKey: "idem-guess-6-abcd",
      }),
    /rate limited/,
  );

  // B27-R04: Family credit sharing requires holder authorization, enforces member cap, and hides holder payment details
  assert.throws(
    () =>
      service.setFamilyLimit({
        holderAccountId: "acc-recipient-1",
        memberAccountId: "acc-family-child",
        limit: 10,
        holderAuthorized: false,
      }),
    /explicit holder authorization/,
  );
  service.setFamilyLimit({
    holderAccountId: "acc-recipient-1",
    memberAccountId: "acc-family-spouse",
    limit: 10,
    holderAuthorized: true,
  });
  const consumed = service.consumeFamilyCredit({
    id: "fam-use-1",
    holderAccountId: "acc-recipient-1",
    memberAccountId: "acc-family-spouse",
    amount: 6,
    sourceId: "timeline-gen-001",
  });
  assert.equal(consumed.memberRemainingLimit, 4);
  assert.equal(service.balance("acc-recipient-1"), 19);

  // Exceeding remaining member limit (4) fails closed even though holder still has 19 credits!
  assert.throws(
    () =>
      service.consumeFamilyCredit({
        id: "fam-use-over-cap",
        holderAccountId: "acc-recipient-1",
        memberAccountId: "acc-family-spouse",
        amount: 5,
        sourceId: "timeline-gen-002",
      }),
    /FAMILY_MEMBER_LIMIT_EXCEEDED/,
  );
  const memberView = service.familyView("acc-recipient-1", "acc-family-spouse");
  assert.equal(memberView.used, 6);
  assert.equal(memberView.remaining, 4);
  assert.deepEqual(memberView.paymentDetails, []);

  // B27-R05: Billing portal view exposes 1-step non-dark-pattern cancel contract
  const portal = service.billingPortalView("acc-recipient-1");
  assert.equal(portal.creditBalance, 19);
  assert.equal(portal.cancelFlow.maxStepsRequired, 1);
  assert.equal(portal.cancelFlow.darkPatternsProhibited, true);
  assert.equal(portal.cancelFlow.requiresSupportCall, false);
});
