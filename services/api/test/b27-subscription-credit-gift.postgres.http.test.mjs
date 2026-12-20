import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { hmac, sha256, stableJson } from "@ltm/commerce-platform";
import { LifeTimeMachineRuntime } from "@ltm/core";
import { ProductionDomainRuntime, StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const WEBHOOK_SECRET = "b27-pg-http-webhook-secret-at-least-32-bytes-long!";

const TOKENS = {
  adminA: "b27-pg-platform-admin-token-0001",
  holderA: "b27-pg-account-holder-token-0002",
  memberA: "b27-pg-family-member-token-00003",
  otherBuyerA: "b27-pg-other-consumer-token-0004",
  adminB: "b27-pg-tenant-b-admin-tok-000005",
};

test(
  "B27 PostgreSQL 17 FORCE RLS + HTTP E2E: subscription lifecycle, concurrent upgrade/downgrade conflict, permanent works preserved on 1-click cancel, payment-gated hash-chained credit ledger, peppered gift terms/duplicate/policy/rate-limit guards, and payment-redacted family credit caps",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for PostgreSQL 17 B27 verification");
    const dir = mkdtempSync(join(tmpdir(), "ltm-b27-pg-http-"));
    const pool = new Pool({ connectionString, max: 4, application_name: "ltm-b27-pg-http-test" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });
    const runtime = new LifeTimeMachineRuntime({
      databasePath: join(dir, "core.sqlite"),
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
      allowLegacyConsentPolicy: true,
    });

    const tenantA = `tenant-b27-api-a-${randomUUID()}`;
    const tenantB = `tenant-b27-api-b-${randomUUID()}`;
    const nowIso = "2026-12-20T06:30:00.000Z";
    const clock = () => new Date(nowIso);

    let intentSeq = 0;
    const paymentAdapter = {
      async createTokenizedIntent() {
        intentSeq += 1;
        return { providerIntentId: `pi_b27_pg_${intentSeq}_${randomUUID().slice(0, 8)}` };
      },
      async refund(input) {
        intentSeq += 1;
        return {
          providerRefundId: `re_b27_pg_${intentSeq}_${randomUUID().slice(0, 8)}`,
          receiptSha256: sha256(stableJson(input)),
        };
      },
    };

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.adminA,
        actorId: "commerce-admin-a",
        tenantId: tenantA,
        roles: ["platform_admin"],
        permissions: ["commerce.catalog.manage", "commerce.entitlement.issue"],
        allowedPurposes: ["commerce", "product_operation"],
      },
      {
        token: TOKENS.holderA,
        actorId: "holder-a-1",
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["commerce", "product_operation"],
      },
      {
        token: TOKENS.memberA,
        actorId: "family-member-a-2",
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["commerce", "product_operation"],
      },
      {
        token: TOKENS.otherBuyerA,
        actorId: "buyer-a-3",
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["commerce", "product_operation"],
      },
      {
        token: TOKENS.adminB,
        actorId: "commerce-admin-b",
        tenantId: tenantB,
        roles: ["platform_admin"],
        permissions: ["commerce.catalog.manage"],
        allowedPurposes: ["commerce"],
      },
    ]);

    const server = createApiServer({
      runtime,
      authenticator,
      capabilityRegistry: createCapabilityRegistry(),
      domainRuntime,
      paymentAdapter,
      paymentWebhookSecret: WEBHOOK_SECRET,
      clock,
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");

    t.after(async () => {
      server.close();
      await once(server, "close").catch(() => undefined);
      runtime.close();
      await pool.end();
      rmSync(dir, { recursive: true, force: true });
    });

    const address = server.address();
    assert.ok(address && typeof address === "object");
    const base = `http://127.0.0.1:${address.port}`;

    async function apiJson(path, { method = "GET", token = TOKENS.holderA, idem, body, headers = {} } = {}) {
      const reqHeaders = {
        authorization: `Bearer ${token}`,
        "x-purpose": "commerce",
        ...headers,
      };
      if (idem !== undefined) {
        reqHeaders["idempotency-key"] = idem;
      }
      if (body !== undefined) {
        reqHeaders["content-type"] = "application/json";
      }
      const res = await fetch(`${base}${path}`, {
        method,
        headers: reqHeaders,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const json = await res.json();
      return { status: res.status, json };
    }

    // -------------------------------------------------------------------------
    // 1. Setup a paid permanent one-time 0-100 artwork order + delivery asset
    //    so we prove Deterministic Constraint 1 (订阅取消不应删除已购买永久作品) over PG17!
    // -------------------------------------------------------------------------
    const b25PermRes = await apiJson("/v1/capabilities/B25", {
      method: "POST",
      token: TOKENS.adminA,
      idem: "b27-b25-permanent-1",
      body: {
        sku: "PERMANENT_PORTRAIT_4K",
        priceMinor: 12_800,
        currency: "CNY",
        currencyDecimals: 2,
        displayMajorAmount: "128.00",
        region: "CN",
        quoteVersion: "1.0.0",
        effectiveAt: nowIso,
        taxMode: "inclusive",
      },
    });
    assert.equal(b25PermRes.status, 200);

    const b25CreditsRes = await apiJson("/v1/capabilities/B25", {
      method: "POST",
      token: TOKENS.adminA,
      idem: "b27-b25-credits-pack-1",
      body: {
        sku: "CREDITS_PACK_40",
        priceMinor: 6_800,
        currency: "CNY",
        currencyDecimals: 2,
        displayMajorAmount: "68.00",
        region: "CN",
        quoteVersion: "1.0.0",
        effectiveAt: nowIso,
        taxMode: "inclusive",
      },
    });
    assert.equal(b25CreditsRes.status, 200);

    const quoteRes = await apiJson("/v1/commerce/quotes", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-quote-permanent-1",
      body: {
        sku: "PERMANENT_PORTRAIT_4K",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "web",
        promotionIds: [],
        ttlSeconds: 1800,
      },
    });
    assert.equal(quoteRes.status, 201);
    const permQuote = quoteRes.json.data;

    const permIntentRes = await apiJson("/v1/commerce/payments/intents", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-pay-permanent-1",
      body: {
        quoteId: permQuote.id,
        orderId: "order-perm-holder-1",
        consentEvidenceSha256: sha256("consent-holder-a-1"),
        providerPaymentToken: "tok_perm_holder_a1",
      },
    });
    assert.equal(permIntentRes.status, 201);
    const permIntent = permIntentRes.json.data.intent;

    const permWebhookRaw = stableJson({
      tenantId: tenantA,
      eventId: "evt-b27-perm-paid-1",
      providerIntentId: permIntent.providerIntentId,
      sequence: 1,
      type: "paid",
      occurredAt: nowIso,
      amountMinor: permQuote.totalMinor,
    });
    const permWebhookRes = await fetch(`${base}/v1/commerce/payments/webhooks`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-ltm-webhook-signature": hmac(WEBHOOK_SECRET, permWebhookRaw),
      },
      body: permWebhookRaw,
    });
    assert.equal(permWebhookRes.status, 200);

    const assetBytesSha = sha256("permanent-holder-4k-artwork-bytes");
    const regAssetRes = await apiJson("/v1/commerce/orders/order-perm-holder-1/assets", {
      method: "POST",
      token: TOKENS.adminA,
      idem: "b27-reg-perm-asset-1",
      body: {
        id: "asset-perm-holder-1",
        itemId: "order-perm-holder-1:item-1",
        artifactSha256: assetBytesSha,
        objectReference: "obj_ref_perm_holder_4k",
        maximumDownloads: 5,
        expiresAt: "2027-12-20T06:30:00.000Z",
      },
    });
    assert.equal(regAssetRes.status, 201);

    // -------------------------------------------------------------------------
    // 2. B27-R01 & B27-R05 & Negative Case 2 (`升级降级同时发生`) & Constraint 1
    // -------------------------------------------------------------------------
    // Reject dark-pattern multi-step cancellation plan (B27-R05)
    const darkPlanRes = await apiJson("/v1/commerce/subscriptions/plans", {
      method: "POST",
      token: TOKENS.adminA,
      idem: "b27-dark-plan-reject",
      body: {
        id: "dark-maze-plan",
        version: 1,
        periodDays: 30,
        trialDays: 0,
        graceDays: 3,
        autoRenew: true,
        entitlementEffective: "immediate",
        cancellationEffective: "period_end",
        cancellationStepsRequired: 3,
      },
    });
    assert.equal(darkPlanRes.status, 422);
    assert.match(darkPlanRes.json.error.message, /DARK_PATTERN_PROHIBITED/);

    for (const plan of [
      {
        id: "family-plus-monthly",
        version: 1,
        periodDays: 30,
        trialDays: 7,
        graceDays: 5,
        autoRenew: true,
        entitlementEffective: "immediate",
        cancellationEffective: "period_end",
        tierRank: 20,
        priceMinor: 3_900,
        currency: "CNY",
      },
      {
        id: "family-pro-annual",
        version: 1,
        periodDays: 365,
        trialDays: 0,
        graceDays: 7,
        autoRenew: true,
        entitlementEffective: "immediate",
        cancellationEffective: "period_end",
        tierRank: 30,
        priceMinor: 29_900,
        currency: "CNY",
      },
      {
        id: "solo-lite-monthly",
        version: 1,
        periodDays: 30,
        trialDays: 0,
        graceDays: 3,
        autoRenew: true,
        entitlementEffective: "next_period",
        cancellationEffective: "period_end",
        tierRank: 10,
        priceMinor: 1_200,
        currency: "CNY",
      },
    ]) {
      const pRes = await apiJson("/v1/commerce/subscriptions/plans", {
        method: "POST",
        token: TOKENS.adminA,
        idem: `b27-plan-${plan.id}`,
        body: plan,
      });
      assert.equal(pRes.status, 201);
    }

    const createSubRes = await apiJson("/v1/commerce/subscriptions", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-create-sub-1",
      body: {
        id: "sub-holder-pg-1",
        planId: "family-plus-monthly",
        planVersion: 1,
        startsAt: nowIso,
      },
    });
    assert.equal(createSubRes.status, 201);
    assert.equal(createSubRes.json.data.subscription.state, "trial");

    // Convert trial -> active -> payment_failed (grace) -> payment_recovered -> pause -> resume
    for (const [step, token, expectedState] of [
      ["trial_convert", TOKENS.adminA, "active"],
      ["payment_failed", TOKENS.adminA, "grace"],
      ["payment_recovered", TOKENS.adminA, "active"],
      ["pause", TOKENS.holderA, "paused"],
      ["resume", TOKENS.holderA, "active"],
    ]) {
      const trRes = await apiJson("/v1/commerce/subscriptions/sub-holder-pg-1/transition", {
        method: "POST",
        token,
        idem: `b27-sub-tr-${step}`,
        body: { action: step },
      });
      assert.equal(trRes.status, 200);
      assert.equal(trRes.json.data.subscription.state, expectedState);
    }

    const currentSubRes = await apiJson("/v1/commerce/subscriptions/sub-holder-pg-1");
    assert.equal(currentSubRes.status, 200);
    const baseRevision = currentSubRes.json.data.subscription.revision;

    // Negative Case 2 (`升级降级同时发生`):
    // Concurrent upgrade + downgrade using the same expectedRevision -> serialized by PG17 advisory lock & optimistic revision, one succeeds (200) and the conflicting one fails closed (409)!
    const [upRes, downRes] = await Promise.all([
      apiJson("/v1/commerce/subscriptions/sub-holder-pg-1/change-plan", {
        method: "POST",
        token: TOKENS.holderA,
        idem: "b27-concurrent-upgrade-1",
        body: {
          targetPlanId: "family-pro-annual",
          targetPlanVersion: 1,
          effective: "immediate",
          expectedRevision: baseRevision,
        },
      }),
      apiJson("/v1/commerce/subscriptions/sub-holder-pg-1/change-plan", {
        method: "POST",
        token: TOKENS.holderA,
        idem: "b27-concurrent-downgrade-1",
        body: {
          targetPlanId: "solo-lite-monthly",
          targetPlanVersion: 1,
          effective: "next_period",
          expectedRevision: baseRevision,
        },
      }),
    ]);
    const statuses = [upRes.status, downRes.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [200, 409]);
    const conflictRes = upRes.status === 409 ? upRes : downRes;
    assert.match(conflictRes.json.error.message, /SUBSCRIPTION_CONCURRENT_PLAN_CHANGE/);

    // B27-R05: Issue renewal & price-change notices and inspect transparent billing portal
    assert.equal(
      (
        await apiJson("/v1/commerce/subscriptions/sub-holder-pg-1/transition", {
          method: "POST",
          token: TOKENS.adminA,
          idem: "b27-sub-renewal-notice",
          body: { action: "renewal_notice" },
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await apiJson("/v1/commerce/subscriptions/sub-holder-pg-1/transition", {
          method: "POST",
          token: TOKENS.adminA,
          idem: "b27-sub-price-notice",
          body: { action: "price_change_notice", newPriceSummary: "CNY 39.00 -> CNY 45.00 next cycle" },
        })
      ).status,
      200,
    );

    const portalBeforeCancel = await apiJson("/v1/commerce/billing-portal/holder-a-1");
    assert.equal(portalBeforeCancel.status, 200);
    assert.equal(portalBeforeCancel.json.data.cancelFlow.maxStepsRequired, 1);
    assert.equal(portalBeforeCancel.json.data.cancelFlow.darkPatternsProhibited, true);
    assert.deepEqual(
      new Set(portalBeforeCancel.json.data.notifications.map((n) => n.type)),
      new Set(["payment_failed", "renewal", "price_change"]),
    );

    // 1-step direct self-service cancellation & Constraint 1 verification (permanent work preserved!)
    const cancelRes = await apiJson("/v1/commerce/subscriptions/sub-holder-pg-1/cancel", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-sub-one-click-cancel",
      body: { immediate: true, reason: "one_click_self_service_cancel" },
    });
    assert.equal(cancelRes.status, 200);
    assert.equal(cancelRes.json.data.subscription.state, "cancelled");
    assert.equal(cancelRes.json.data.oneStepExitConfirmed, true);
    assert.deepEqual(cancelRes.json.data.preservedOrderIds, ["order-perm-holder-1"]);
    assert.deepEqual(cancelRes.json.data.preservedDeliveryAssetIds, ["asset-perm-holder-1"]);

    const downloadAfterCancel = await apiJson(
      "/v1/commerce/orders/order-perm-holder-1/assets/asset-perm-holder-1/download",
      {
        method: "POST",
        token: TOKENS.holderA,
        idem: "b27-download-perm-after-cancel",
        body: { expectedBytesSha256: assetBytesSha },
      },
    );
    assert.equal(downloadAfterCancel.status, 200);
    assert.equal(downloadAfterCancel.json.data.objectReference, "obj_ref_perm_holder_4k");

    // -------------------------------------------------------------------------
    // 3. B27-R02, Constraint 2 & Negative Case 3 (`支付失败但额度已发放`)
    // -------------------------------------------------------------------------
    const failCreditsQuoteRes = await apiJson("/v1/commerce/quotes", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-quote-credits-fail-1",
      body: {
        sku: "CREDITS_PACK_40",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "web",
        promotionIds: [],
        ttlSeconds: 1800,
      },
    });
    assert.equal(failCreditsQuoteRes.status, 201);
    const failCreditsQuote = failCreditsQuoteRes.json.data;

    // Failed payment intent + webhook
    const failPayRes = await apiJson("/v1/commerce/payments/intents", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-pay-credits-failed",
      body: {
        quoteId: failCreditsQuote.id,
        providerPaymentToken: "tok_credits_fail_pg",
      },
    });
    assert.equal(failPayRes.status, 201);
    const failPay = failPayRes.json.data.intent;
    const failWebhookRaw = stableJson({
      tenantId: tenantA,
      eventId: "evt-b27-credits-fail-1",
      providerIntentId: failPay.providerIntentId,
      sequence: 1,
      type: "failed",
      occurredAt: nowIso,
      amountMinor: failCreditsQuote.totalMinor,
    });
    assert.equal(
      (
        await fetch(`${base}/v1/commerce/payments/webhooks`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-ltm-webhook-signature": hmac(WEBHOOK_SECRET, failWebhookRaw),
          },
          body: failWebhookRaw,
        })
      ).status,
      200,
    );

    // Negative Case 3a: Attempting to grant credits for a failed payment fails closed (409 PAYMENT_NOT_CAPTURED)
    const blockedCreditGrant = await apiJson("/v1/commerce/credits/grant-from-payment", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-grant-failed-pay",
      body: {
        id: "credit-grant-failed-1",
        paymentId: failPay.id,
        amount: 40,
        expiresAt: "2027-06-20T00:00:00.000Z",
        expiryRuleDisclosedBeforePurchase: true,
      },
    });
    assert.equal(blockedCreditGrant.status, 409);
    assert.match(blockedCreditGrant.json.error.message, /PAYMENT_NOT_CAPTURED/);

    const okCreditsQuoteRes = await apiJson("/v1/commerce/quotes", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-quote-credits-ok-1",
      body: {
        sku: "CREDITS_PACK_40",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "web",
        promotionIds: [],
        ttlSeconds: 1800,
      },
    });
    assert.equal(okCreditsQuoteRes.status, 201);
    const okCreditsQuote = okCreditsQuoteRes.json.data;

    // Paid credit pack intent + webhook
    const okPayRes = await apiJson("/v1/commerce/payments/intents", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-pay-credits-ok",
      body: {
        quoteId: okCreditsQuote.id,
        providerPaymentToken: "tok_credits_ok_pg",
      },
    });
    assert.equal(okPayRes.status, 201);
    const okPay = okPayRes.json.data.intent;
    const okWebhookRaw = stableJson({
      tenantId: tenantA,
      eventId: "evt-b27-credits-paid-1",
      providerIntentId: okPay.providerIntentId,
      sequence: 1,
      type: "paid",
      occurredAt: nowIso,
      amountMinor: okCreditsQuote.totalMinor,
    });
    assert.equal(
      (
        await fetch(`${base}/v1/commerce/payments/webhooks`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-ltm-webhook-signature": hmac(WEBHOOK_SECRET, okWebhookRaw),
          },
          body: okWebhookRaw,
        })
      ).status,
      200,
    );

    // Constraint 2: Undisclosed expiry rule fails closed (422 CREDIT_EXPIRY_UNDISCLOSED)
    const undisclosedGrant = await apiJson("/v1/commerce/credits/grant-from-payment", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-grant-undisclosed",
      body: {
        id: "credit-grant-undisclosed-1",
        paymentId: okPay.id,
        amount: 40,
        expiresAt: "2027-06-20T00:00:00.000Z",
        expiryRuleDisclosedBeforePurchase: false,
      },
    });
    assert.equal(undisclosedGrant.status, 422);
    assert.match(undisclosedGrant.json.error.message, /CREDIT_EXPIRY_UNDISCLOSED/);

    // Grant 40 credits from verified paid payment with statutory non-forfeiture
    const validGrant = await apiJson("/v1/commerce/credits/grant-from-payment", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-grant-paid-ok",
      body: {
        id: "credit-grant-ok-1",
        paymentId: okPay.id,
        amount: 40,
        expiresAt: "2027-06-20T00:00:00.000Z",
        expiryRuleDisclosedBeforePurchase: true,
        statutoryNonForfeiture: true,
      },
    });
    assert.equal(validGrant.status, 201);
    assert.equal(validGrant.json.data.balance, 40);

    // Reserve 10 -> consume 4 -> release 6 -> refund 2 -> verify computed balance === 38 & statutory non-forfeiture blocks expire
    assert.equal(
      (
        await apiJson("/v1/commerce/credits/entries", {
          method: "POST",
          token: TOKENS.holderA,
          idem: "b27-credit-reserve-1",
          body: { id: "ce-res-1", kind: "reserve", amount: 10, reservationId: "resv-1", sourceId: "gen-job-1" },
        })
      ).status,
      201,
    );
    assert.equal(
      (
        await apiJson("/v1/commerce/credits/entries", {
          method: "POST",
          token: TOKENS.holderA,
          idem: "b27-credit-consume-1",
          body: { id: "ce-con-1", kind: "consume", amount: 4, reservationId: "resv-1", sourceId: "gen-job-1" },
        })
      ).status,
      201,
    );
    assert.equal(
      (
        await apiJson("/v1/commerce/credits/entries", {
          method: "POST",
          token: TOKENS.holderA,
          idem: "b27-credit-release-1",
          body: { id: "ce-rel-1", kind: "release", amount: 6, reservationId: "resv-1", sourceId: "gen-job-1" },
        })
      ).status,
      201,
    );
    assert.equal(
      (
        await apiJson("/v1/commerce/credits/entries", {
          method: "POST",
          token: TOKENS.adminA,
          idem: "b27-credit-refund-1",
          body: { id: "ce-ref-1", accountId: "holder-a-1", kind: "refund", amount: 2, sourceId: "quality-redo-1" },
        })
      ).status,
      201,
    );

    const blockedForfeiture = await apiJson("/v1/commerce/credits/entries", {
      method: "POST",
      token: TOKENS.adminA,
      idem: "b27-credit-expire-blocked",
      body: { id: "ce-exp-1", accountId: "holder-a-1", kind: "expire", amount: 5, sourceId: "credit-grant-ok-1" },
    });
    assert.equal(blockedForfeiture.status, 409);
    assert.match(blockedForfeiture.json.error.message, /CREDIT_FORFEITURE_PROHIBITED/);

    // Negative Case 3b: Admin seeding anomalous uncaptured grant on buyer-a-3 -> reconcile-payment claws it back to 0!
    await apiJson("/v1/commerce/credits/entries", {
      method: "POST",
      token: TOKENS.adminA,
      idem: "b27-anomaly-seed",
      body: {
        id: "ce-anomaly-1",
        accountId: "buyer-a-3",
        kind: "grant",
        amount: 15,
        sourceId: `payment:${failPay.id}`,
      },
    });
    const reconcileRes = await apiJson("/v1/commerce/credits/reconcile-payment", {
      method: "POST",
      token: TOKENS.adminA,
      idem: "b27-anomaly-reconcile",
      body: {
        accountId: "buyer-a-3",
        paymentId: failPay.id,
        reversalEntryId: "ce-anomaly-clawback-1",
      },
    });
    assert.equal(reconcileRes.status, 200);
    assert.equal(reconcileRes.json.data.anomalyDetected, true);
    assert.equal(reconcileRes.json.data.balance, 0);

    const holderLedger = await apiJson("/v1/commerce/credits/holder-a-1");
    assert.equal(holderLedger.status, 200);
    assert.equal(holderLedger.json.data.balance, 38);
    assert.equal(holderLedger.json.data.integrity.valid, true);
    assert.equal(holderLedger.json.data.integrity.entryCount, 5);

    // -------------------------------------------------------------------------
    // 4. B27-R03, Constraint 3 & Negative Case 1 (`重复兑换礼品码`)
    // -------------------------------------------------------------------------
    const issueGiftRes = await apiJson("/v1/commerce/gifts", {
      method: "POST",
      token: TOKENS.adminA,
      idem: "b27-issue-gift-1",
      body: {
        type: "denomination",
        amountMinor: 8_800,
        creditAmount: 20,
        regions: ["CN"],
        expiresAt: "2027-02-20T00:00:00.000Z",
        maximumRedemptions: 1,
        termsVersion: "holiday-2026-v1",
        code: "NEWYEAR-2026-GIFT-8800",
      },
    });
    assert.equal(issueGiftRes.status, 201);

    // Pre-claim full terms display
    const termsRes = await apiJson("/v1/commerce/gifts/terms", {
      method: "POST",
      token: TOKENS.memberA,
      idem: "b27-gift-terms-1",
      body: { code: "NEWYEAR-2026-GIFT-8800", requesterFingerprint: "fp-member-a" },
    });
    assert.equal(termsRes.status, 200);
    assert.equal(termsRes.json.data.terms.termsVersion, "holiday-2026-v1");
    assert.equal(termsRes.json.data.terms.remainingRedemptions, 1);

    // Constraint 3: Attempting to redeem gift to unlock prohibited unconsented/biometric feature fails closed (403)
    const prohibitedRedeem = await apiJson("/v1/commerce/gifts/redeem", {
      method: "POST",
      token: TOKENS.memberA,
      idem: "b27-gift-redeem-prohibited",
      body: {
        code: "NEWYEAR-2026-GIFT-8800",
        region: "CN",
        acceptedTermsVersion: "holiday-2026-v1",
        requesterFingerprint: "fp-member-a",
        requestedFeature: "unconsented_face_transform",
      },
    });
    assert.equal(prohibitedRedeem.status, 403);
    assert.match(prohibitedRedeem.json.error.message, /GIFT_POLICY_PROHIBITED/);

    // D2 check: Client-supplied consentActive / safetyPolicyAllowed assertions are strictly rejected (422)
    const untrustedClientPolicyRes = await apiJson("/v1/commerce/gifts/redeem", {
      method: "POST",
      token: TOKENS.memberA,
      idem: "b27-gift-untrusted-policy-bool",
      body: {
        code: "NEWYEAR-2026-GIFT-8800",
        region: "CN",
        acceptedTermsVersion: "holiday-2026-v1",
        consentActive: true,
        safetyPolicyAllowed: true,
      },
    });
    assert.equal(untrustedClientPolicyRes.status, 422);
    assert.match(untrustedClientPolicyRes.json.error.message, /CLIENT_POLICY_ASSERTION_FORBIDDEN/);

    // Valid gift redemption by memberA (server resolves policy; zero client policy booleans)
    const okRedeem = await apiJson("/v1/commerce/gifts/redeem", {
      method: "POST",
      token: TOKENS.memberA,
      idem: "b27-gift-redeem-ok-1",
      body: {
        code: "NEWYEAR-2026-GIFT-8800",
        region: "CN",
        acceptedTermsVersion: "holiday-2026-v1",
      },
    });
    assert.equal(okRedeem.status, 200);
    assert.equal(okRedeem.json.data.creditBalance, 20);

    // Negative Case 1 (`重复兑换礼品码`): both same user with new idempotencyKey AND another user fail closed with 409 GIFT_ALREADY_REDEEMED!
    const dupRedeemSame = await apiJson("/v1/commerce/gifts/redeem", {
      method: "POST",
      token: TOKENS.memberA,
      idem: "b27-gift-redeem-dup-same",
      body: {
        code: "NEWYEAR-2026-GIFT-8800",
        region: "CN",
        acceptedTermsVersion: "holiday-2026-v1",
      },
    });
    assert.equal(dupRedeemSame.status, 409);
    assert.match(dupRedeemSame.json.error.message, /GIFT_ALREADY_REDEEMED/);

    // Attempt #1 for otherBuyerA (`buyer-a-3`)
    const dupRedeemOther = await apiJson("/v1/commerce/gifts/redeem", {
      method: "POST",
      token: TOKENS.otherBuyerA,
      idem: "b27-gift-redeem-dup-other",
      body: {
        code: "NEWYEAR-2026-GIFT-8800",
        region: "CN",
        acceptedTermsVersion: "holiday-2026-v1",
        requesterFingerprint: "fp-rotating-spoof-0",
      },
    });
    assert.equal(dupRedeemOther.status, 409);
    assert.match(dupRedeemOther.json.error.message, /GIFT_ALREADY_REDEEMED/);

    // Brute-force enumeration rate limit (D2 anti-bypass):
    // Even if the client rotates `requesterFingerprint` on EVERY single request, server-actor rate limiting caps otherBuyerA at 5 attempts/60s (1 above + 4 below = 5 -> 6th returns 429)!
    for (let i = 1; i <= 4; i += 1) {
      const guessRes = await apiJson("/v1/commerce/gifts/redeem", {
        method: "POST",
        token: TOKENS.otherBuyerA,
        idem: `b27-gift-brute-${i}-abcd`,
        body: {
          code: `ENUMERATE-GUESS-000${i}`,
          region: "CN",
          acceptedTermsVersion: "holiday-2026-v1",
          requesterFingerprint: `fp-rotating-spoof-${i}`,
        },
      });
      assert.equal(guessRes.status, 403);
    }
    const throttledRes = await apiJson("/v1/commerce/gifts/redeem", {
      method: "POST",
      token: TOKENS.otherBuyerA,
      idem: "b27-gift-brute-6-abcd",
      body: {
        code: "ENUMERATE-GUESS-0006",
        region: "CN",
        acceptedTermsVersion: "holiday-2026-v1",
        requesterFingerprint: "fp-rotating-spoof-fresh-999",
      },
    });
    assert.equal(throttledRes.status, 429);

    // -------------------------------------------------------------------------
    // 5. B27-R04: Family shared credits with explicit holder auth, member cap, and zero payment leakage
    // -------------------------------------------------------------------------
    // Member cannot self-authorize a limit on holder's account
    const unauthorizedLimit = await apiJson("/v1/commerce/family-credits/limits", {
      method: "POST",
      token: TOKENS.memberA,
      idem: "b27-fam-self-auth-blocked",
      body: {
        holderAccountId: "holder-a-1",
        memberAccountId: "family-member-a-2",
        limit: 15,
        holderAuthorized: true,
      },
    });
    assert.equal(unauthorizedLimit.status, 403);

    const setLimitRes = await apiJson("/v1/commerce/family-credits/limits", {
      method: "POST",
      token: TOKENS.holderA,
      idem: "b27-fam-holder-auth-ok",
      body: {
        holderAccountId: "holder-a-1",
        memberAccountId: "family-member-a-2",
        limit: 12,
        holderAuthorized: true,
      },
    });
    assert.equal(setLimitRes.status, 200);

    const consumeFamRes = await apiJson("/v1/commerce/family-credits/consume", {
      method: "POST",
      token: TOKENS.memberA,
      idem: "b27-fam-consume-ok-1",
      body: {
        id: "fam-spend-1",
        holderAccountId: "holder-a-1",
        amount: 8,
        sourceId: "family-scene-gen-1",
      },
    });
    assert.equal(consumeFamRes.status, 201);
    assert.equal(consumeFamRes.json.data.memberRemainingLimit, 4);

    // Over-cap spend blocked (403)
    const overCapRes = await apiJson("/v1/commerce/family-credits/consume", {
      method: "POST",
      token: TOKENS.memberA,
      idem: "b27-fam-consume-overcap",
      body: {
        id: "fam-spend-2",
        holderAccountId: "holder-a-1",
        amount: 5,
        sourceId: "family-scene-gen-2",
      },
    });
    assert.equal(overCapRes.status, 403);
    assert.match(overCapRes.json.error.message, /FAMILY_MEMBER_LIMIT_EXCEEDED/);

    // Member view contains zero holder payment details, tokens, or provider IDs!
    const famViewRes = await apiJson("/v1/commerce/family-credits/holder-a-1/members/family-member-a-2", {
      token: TOKENS.memberA,
    });
    assert.equal(famViewRes.status, 200);
    assert.equal(famViewRes.json.data.limit, 12);
    assert.equal(famViewRes.json.data.used, 8);
    assert.equal(famViewRes.json.data.remaining, 4);
    assert.deepEqual(famViewRes.json.data.paymentDetails, []);
    const serializedFamView = JSON.stringify(famViewRes.json);
    assert.ok(!serializedFamView.includes(okPay.providerIntentId));
    assert.ok(!serializedFamView.includes("tok_"));

    // -------------------------------------------------------------------------
    // 6. Cross-Tenant PostgreSQL 17 FORCE ROW LEVEL SECURITY & ltm.outbox verification
    // -------------------------------------------------------------------------
    const crossTenantSub = await apiJson("/v1/commerce/subscriptions/sub-holder-pg-1", {
      token: TOKENS.adminB,
    });
    assert.equal(crossTenantSub.status, 404);

    const client = await pool.connect();
    try {
      await client.query("BEGIN READ ONLY");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantA]);
      const outboxRows = await client.query(
        "SELECT aggregate_type, event_type FROM ltm.outbox WHERE tenant_id = $1 AND aggregate_type IN ('subscription', 'credit_ledger', 'gift_code', 'family_credits')",
        [tenantA],
      );
      const aggregateTypes = new Set(outboxRows.rows.map((r) => r.aggregate_type));
      assert.deepEqual(aggregateTypes, new Set(["subscription", "credit_ledger", "gift_code", "family_credits"]));
      await client.query("COMMIT");

      // Under tenantB RLS context, tenantA's ltm.commerce_finance_state and ltm.outbox rows are invisible!
      await client.query("BEGIN READ ONLY");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantB]);
      const leakedRows = await client.query(
        "SELECT count(*)::int AS cnt FROM ltm.commerce_finance_state WHERE tenant_id = $1",
        [tenantA],
      );
      assert.equal(leakedRows.rows[0].cnt, 0);
      await client.query("COMMIT");
    } finally {
      client.release();
    }
  },
);
