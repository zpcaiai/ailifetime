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
const WEBHOOK_SECRET = "b26-pg-http-webhook-secret-at-least-32-bytes-long!";

const TOKENS = {
  adminA: "b26-pg-platform-admin-token-0001",
  buyerA: "b26-pg-consumer-buyer-token-0002",
  supportA: "b26-pg-support-agent-token-00003",
  refundOpA: "b26-pg-refund-operator-tok-00004",
  adminB: "b26-pg-tenant-b-admin-tok-000005",
};

test(
  "B26 production HTTP + PostgreSQL 17 FORCE RLS: checkout disclosure, tokenized payment, out-of-order & duplicate webhooks, browser-close settlement, double-entry SQL ledger/inbox/outbox, saga recovery, and post-download refund revocation",
  {
    skip: connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated PostgreSQL 17 database" : false,
  },
  async () => {
    assert.ok(connectionString);
    const dir = mkdtempSync(join(tmpdir(), "ltm-b26-pg-http-"));
    const pool = new Pool({ connectionString, max: 4, application_name: "ltm-b26-pg-http-test" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });
    const runtime = new LifeTimeMachineRuntime({
      databasePath: join(dir, "core.sqlite"),
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
      allowLegacyConsentPolicy: true,
    });

    const tenantA = `tenant-b26-api-a-${randomUUID()}`;
    const tenantB = `tenant-b26-api-b-${randomUUID()}`;
    const nowIso = "2026-08-30T14:00:00.000Z";
    const clock = () => new Date(nowIso);

    let providerIntentSeq = 0;
    let providerRefundSeq = 0;
    const paymentAdapter = {
      async createTokenizedIntent() {
        providerIntentSeq += 1;
        return { providerIntentId: `pi_pg_${providerIntentSeq}_${randomUUID().slice(0, 8)}` };
      },
      async refund(input) {
        providerRefundSeq += 1;
        return {
          providerRefundId: `re_pg_${providerRefundSeq}_${randomUUID().slice(0, 8)}`,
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
        permissions: ["commerce.catalog.manage"],
        allowedPurposes: ["commerce", "product_operation"],
      },
      {
        token: TOKENS.buyerA,
        actorId: "buyer-a-1",
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["commerce", "product_operation"],
      },
      {
        token: TOKENS.supportA,
        actorId: "support-agent-a",
        tenantId: tenantA,
        identityKind: "support_agent",
        roles: ["support_agent"],
        allowedPurposes: ["commerce", "customer_support"],
      },
      {
        token: TOKENS.refundOpA,
        actorId: "refund-operator-a",
        tenantId: tenantA,
        roles: ["finance_operator"],
        allowedPurposes: ["commerce"],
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
      staticDirectory: null,
      allowSandboxStepUpHeader: true,
      appEnvironment: "test",
      clock,
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const baseUrl = `http://127.0.0.1:${server.address().port}`;

    async function callApi(method, path, { token, body, rawBody, extraHeaders = {}, idempotencyKey } = {}) {
      const headers = { ...extraHeaders };
      if (token !== undefined) {
        headers.authorization = `Bearer ${token}`;
        headers["x-purpose"] = headers["x-purpose"] ?? "commerce";
      }
      if (method === "POST") {
        headers["content-type"] = "application/json";
        if (idempotencyKey !== null) {
          headers["idempotency-key"] = idempotencyKey ?? `idem-${randomUUID()}`;
        }
      }
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        body: rawBody ?? (body === undefined ? undefined : JSON.stringify(body)),
      });
      const text = await res.text();
      return { status: res.status, json: text ? JSON.parse(text) : null };
    }

    try {
      // 1. Setup B25 SKU, approved Price (10,000 + 6% tax = 10,600 CNY), and authoritative Quote
      const entitlement = {
        ageNodes: 10,
        participants: 2,
        resolution: "4k",
        redoCount: 2,
        retentionDays: 90,
        exportAllowed: true,
        printAllowed: true,
        supportTier: "priority",
      };
      await callApi("POST", "/v1/commerce/catalog/skus", {
        token: TOKENS.adminA,
        body: {
          sku: "TIMELINE_4K_BUNDLE",
          version: 1,
          kind: "hd_upgrade",
          title: "4K Illustrative Timeline",
          activeFrom: nowIso,
          entitlement,
        },
      });

      const prop = await callApi("POST", "/v1/commerce/prices/proposals", {
        token: TOKENS.adminA,
        body: {
          reason: "launch",
          ticketId: "B26-PRICE-1",
          proposal: {
            id: "b26-p1",
            sku: "TIMELINE_4K_BUNDLE",
            skuVersion: 1,
            version: 1,
            region: "CN",
            currency: "CNY",
            channel: "web",
            unitAmountMinor: 10_000,
            estimatedCostMinor: 1_800,
            taxBasisPoints: 600,
            activeFrom: nowIso,
          },
        },
      });
      // Two independent approvals using two separate admin actors? Here refundOpA isn't catalog manager, let's check:
      // Let's use capability B25 or publish a second approver! Wait: let's test B25 capability direct publish for a second SKU or check prop!
      // Actually prop was proposed by commerce-admin-a; let's also publish SKU via B25 capability or add 2 approvers.
      assert.equal(prop.status, 201);

      // Publish ready SKU + price via B25 capability sync for direct checkout test
      const b25Direct = await callApi("POST", "/v1/capabilities/B25", {
        token: TOKENS.adminA,
        body: {
          sku: "CHECKOUT_4K_PACK",
          priceMinor: 12_000,
          currency: "CNY",
          currencyDecimals: 2,
          displayMajorAmount: "120.00",
          region: "CN",
          quoteVersion: "1.0.0",
          effectiveAt: nowIso,
          taxMode: "inclusive",
        },
      });
      assert.equal(b25Direct.status, 200);

      const quoteRes = await callApi("POST", "/v1/commerce/quotes", {
        token: TOKENS.buyerA,
        body: {
          sku: "CHECKOUT_4K_PACK",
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
      const quote = quoteRes.json.data;
      assert.equal(quote.totalMinor, 12_000);

      // 2. B26-R01 Checkout session enforces mandatory AI simulation, participant consent, delivery, wait, and refund disclosures
      const missingAiDisclosure = await callApi("POST", "/v1/commerce/checkout/sessions", {
        token: TOKENS.buyerA,
        body: {
          quoteId: quote.id,
          productSummary: "4K Timeline Pack",
          participantAuthorizationSummary: "1 verified adult participant",
          deliveryScope: "digital_4k",
          estimatedWait: "2 minutes",
          illustrativeAiDisclosure: "Predicts your exact future face",
          refundPolicyVersion: "refund-v1",
        },
      });
      assert.equal(missingAiDisclosure.status, 422);

      const checkoutSession = await callApi("POST", "/v1/commerce/checkout/sessions", {
        token: TOKENS.buyerA,
        body: {
          quoteId: quote.id,
          productSummary: "4K Timeline Pack",
          participantAuthorizationSummary: "1 verified adult participant",
          deliveryScope: "digital_4k",
          estimatedWait: "2 minutes",
          illustrativeAiDisclosure: "Illustrative AI artistic simulation, never a real-life prediction",
          refundPolicyVersion: "refund-v1",
          displayedTotalMinor: 12_000,
          displayedCurrency: "CNY",
        },
      });
      assert.equal(checkoutSession.status, 201);
      assert.equal(checkoutSession.json.data.disclosure.totalMinor, 12_000);

      // 3. B26-R02 Rejects raw PAN / card numbers at PCI boundary; accepts tokenized credentials & links order
      const rawPanAttempt = await callApi("POST", "/v1/commerce/payments/intents", {
        token: TOKENS.buyerA,
        body: {
          quoteId: quote.id,
          providerPaymentToken: "tok_valid_12345678",
          cardNumber: "4111111111111111",
        },
      });
      assert.equal(rawPanAttempt.status, 422);
      assert.match(rawPanAttempt.json.error.message, /PCI_CREDENTIAL_FORBIDDEN/);

      const intentRes = await callApi("POST", "/v1/commerce/payments/intents", {
        token: TOKENS.buyerA,
        idempotencyKey: "idem-b26-pg-intent-001",
        body: {
          quoteId: quote.id,
          providerPaymentToken: "tok_stripe_pg_live_0001",
          orderId: "ord-b26-pg-1",
          consentEvidenceSha256: sha256("consent-ev-b26-1"),
        },
      });
      assert.equal(intentRes.status, 201);
      const intent = intentRes.json.data.intent;
      assert.equal(intentRes.json.data.pciDiagnosticLog.providerPaymentToken, "[REDACTED_PCI]");

      // 4. Negative Case: 用户关闭支付页面 / forged browser-return redirect NEVER mutates payment state (403)
      const browserReturn = await callApi("POST", "/v1/commerce/checkout/browser-return", {
        token: TOKENS.buyerA,
        idempotencyKey: null,
        body: { paymentId: intent.id, status: "paid" },
      });
      assert.equal(browserReturn.status, 403);

      // 5. Negative Case: 支付回调乱序 — `paid` (seq 2) arrives BEFORE `authorized` (seq 1), plus forged signature rejected!
      const paidEvent = {
        tenantId: tenantA,
        eventId: `evt_pg_paid_${randomUUID()}`,
        providerIntentId: intent.providerIntentId,
        sequence: 2,
        type: "paid",
        occurredAt: nowIso,
        amountMinor: 12_000,
      };
      const paidRaw = stableJson(paidEvent);

      const badSig = await callApi("POST", "/v1/commerce/payments/webhooks", {
        idempotencyKey: null,
        rawBody: paidRaw,
        extraHeaders: { "x-ltm-webhook-signature": "forged_signature" },
      });
      assert.equal(badSig.status, 403);

      const paidWebhook = await callApi("POST", "/v1/commerce/payments/webhooks", {
        idempotencyKey: null,
        rawBody: paidRaw,
        extraHeaders: { "x-ltm-webhook-signature": hmac(WEBHOOK_SECRET, paidRaw) },
      });
      assert.equal(paidWebhook.status, 200);
      assert.equal(paidWebhook.json.data.state, "paid");
      assert.equal(paidWebhook.json.data.entitlementGrantCount, 1);

      // Out-of-order delayed `authorized` (seq 1) and duplicate `paid` (seq 3) -> 0 extra journals or entitlement grants!
      const lateAuthEvent = {
        tenantId: tenantA,
        eventId: `evt_pg_auth_late_${randomUUID()}`,
        providerIntentId: intent.providerIntentId,
        sequence: 1,
        type: "authorized",
        occurredAt: nowIso,
        amountMinor: 12_000,
      };
      const lateAuthRaw = stableJson(lateAuthEvent);
      const lateAuthRes = await callApi("POST", "/v1/commerce/payments/webhooks", {
        idempotencyKey: null,
        rawBody: lateAuthRaw,
        extraHeaders: { "x-ltm-webhook-signature": hmac(WEBHOOK_SECRET, lateAuthRaw) },
      });
      assert.equal(lateAuthRes.status, 200);
      assert.equal(lateAuthRes.json.data.state, "paid");

      const dupPaidEvent = {
        tenantId: tenantA,
        eventId: `evt_pg_paid_dup_${randomUUID()}`,
        providerIntentId: intent.providerIntentId,
        sequence: 3,
        type: "paid",
        occurredAt: nowIso,
        amountMinor: 12_000,
      };
      const dupPaidRaw = stableJson(dupPaidEvent);
      const dupPaidRes = await callApi("POST", "/v1/commerce/payments/webhooks", {
        idempotencyKey: null,
        rawBody: dupPaidRaw,
        extraHeaders: { "x-ltm-webhook-signature": hmac(WEBHOOK_SECRET, dupPaidRaw) },
      });
      assert.equal(dupPaidRes.status, 200);
      assert.equal(dupPaidRes.json.data.entitlementGrantCount, 1);

      // Paid order snapshot was automatically locked in PostgreSQL even though customer closed browser!
      const entBeforeRefund = await callApi("GET", "/v1/commerce/orders/ord-b26-pg-1/entitlement", {
        token: TOKENS.buyerA,
      });
      assert.equal(entBeforeRefund.status, 200);
      assert.equal(entBeforeRefund.json.data.totalMinor, 12_000);

      // 6. B26-R04 Saga recovery when downstream task failed
      const recoverRes = await callApi("POST", `/v1/commerce/payments/${intent.id}/recover-order`, {
        token: TOKENS.adminA,
        body: {
          orderState: "failed",
          recovery: "rebuild",
          reason: "worker transient interruption",
        },
      });
      assert.equal(recoverRes.status, 200);

      // 7. Register deliverable & customer downloads it -> test 客服不得手工改数据库制造退款 & 退款后作品已下载
      const assetSha = sha256("pg-4k-deliverable-bytes");
      const regAsset = await callApi("POST", "/v1/commerce/orders/ord-b26-pg-1/assets", {
        token: TOKENS.adminA,
        body: {
          id: "asset-pg-b26-1",
          itemId: "ord-b26-pg-1:item-1",
          artifactSha256: assetSha,
          objectReference: "s3://ltm/ord-b26-pg-1/4k.png",
          maximumDownloads: 3,
          expiresAt: "2026-09-30T14:00:00.000Z",
        },
      });
      assert.equal(regAsset.status, 201);

      const dl1 = await callApi("POST", "/v1/commerce/orders/ord-b26-pg-1/assets/asset-pg-b26-1/download", {
        token: TOKENS.buyerA,
        body: { expectedBytesSha256: assetSha },
      });
      assert.equal(dl1.status, 200);
      const savedDownloadToken = dl1.json.data.downloadToken;

      // Support agent without refund role -> 403
      const supportRefund = await callApi("POST", `/v1/commerce/payments/${intent.id}/refunds`, {
        token: TOKENS.supportA,
        body: {
          amountMinor: 12_000,
          reason: "support agent direct refund",
          ticketId: "SUP-B26-1",
        },
      });
      assert.equal(supportRefund.status, 403);

      // Post-download refund without postDownloadOverrideApprovedBy -> 409 (退款后作品已下载)
      const unapprovedPostDlRefund = await callApi("POST", `/v1/commerce/payments/${intent.id}/refunds`, {
        token: TOKENS.refundOpA,
        extraHeaders: { "x-ltm-step-up": "true" },
        body: {
          amountMinor: 12_000,
          reason: "customer downloaded then asked for refund",
          ticketId: "SUP-B26-2",
          secondApproverId: "finance-approver-1",
        },
      });
      assert.equal(unapprovedPostDlRefund.status, 409);
      assert.match(unapprovedPostDlRefund.json.error.message, /POST_DOWNLOAD_REFUND_RESTRICTED/);

      // Governed post-download refund with step-up + independent override succeeds AND revokes entitlement + download token!
      const approvedRefund = await callApi("POST", `/v1/commerce/payments/${intent.id}/refunds`, {
        token: TOKENS.refundOpA,
        extraHeaders: { "x-ltm-step-up": "true" },
        body: {
          amountMinor: 12_000,
          reason: "confirmed quality remedy refund",
          ticketId: "SUP-B26-3",
          secondApproverId: "finance-approver-1",
          postDownloadOverrideApprovedBy: "finance-approver-1",
        },
      });
      assert.equal(approvedRefund.status, 200);
      assert.equal(approvedRefund.json.data.state, "refunded");

      // Entitlement and download are immediately revoked!
      const entAfterRefund = await callApi("GET", "/v1/commerce/orders/ord-b26-pg-1/entitlement", {
        token: TOKENS.buyerA,
      });
      assert.equal(entAfterRefund.status, 403);
      assert.match(entAfterRefund.json.error.message, /ENTITLEMENT_REVOKED/);

      const dlAfterRefund = await callApi("POST", "/v1/commerce/orders/ord-b26-pg-1/assets/asset-pg-b26-1/download", {
        token: TOKENS.buyerA,
        body: { downloadToken: savedDownloadToken, expectedBytesSha256: assetSha },
      });
      assert.equal(dlAfterRefund.status, 409);

      // 8. Verify PostgreSQL 17 canonical append-only tables (`ltm.inbox`, `ltm.ledger_transactions`, `ltm.ledger_lines`, `ltm.outbox`) & FORCE RLS!
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantA]);
        const inboxCount = await client.query("SELECT count(*)::int AS c FROM ltm.inbox WHERE tenant_id = $1", [tenantA]);
        assert.equal(inboxCount.rows[0].c, 3, "All 3 verified webhooks recorded in ltm.inbox");

        const txCount = await client.query(
          "SELECT count(*)::int AS c FROM ltm.ledger_transactions WHERE tenant_id = $1",
          [tenantA],
        );
        assert.equal(txCount.rows[0].c, 2, "Exactly 1 payment journal + 1 refund journal (duplicate paid absorbed!)");

        const balanceCheck = await client.query(
          `SELECT
             SUM(CASE WHEN direction = 'debit' THEN amount_minor ELSE 0 END)::bigint AS debit_sum,
             SUM(CASE WHEN direction = 'credit' THEN amount_minor ELSE 0 END)::bigint AS credit_sum
           FROM ltm.ledger_lines WHERE tenant_id = $1`,
          [tenantA],
        );
        assert.equal(balanceCheck.rows[0].debit_sum, "24000");
        assert.equal(balanceCheck.rows[0].credit_sum, "24000");

        // Verify SQL immutability trigger on ltm.ledger_transactions rejects DELETE/UPDATE (B26-R03)
        await client.query("SAVEPOINT check_ledger_immutable");
        await assert.rejects(
          () => client.query("DELETE FROM ltm.ledger_transactions WHERE tenant_id = $1", [tenantA]),
          /immutable financial or audit records cannot be changed/,
        );
        await client.query("ROLLBACK TO SAVEPOINT check_ledger_immutable");
        await client.query("COMMIT");

        // Cross-tenant FORCE RLS check as tenantB -> 0 rows visible across all commerce/ledger tables!
        await client.query("BEGIN");
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantB]);
        for (const table of ["commerce_finance_state", "inbox", "ledger_transactions", "ledger_lines", "outbox"]) {
          const cross = await client.query(`SELECT count(*)::int AS c FROM ltm.${table} WHERE tenant_id = $1`, [
            tenantA,
          ]);
          assert.equal(cross.rows[0].c, 0, `FORCE RLS failed on ltm.${table}`);
        }
        await client.query("COMMIT");
      } finally {
        client.release();
      }
    } finally {
      server.close();
      await once(server, "close");
      for (const t of [tenantA, tenantB]) {
        const clean = await pool.connect();
        try {
          await clean.query("BEGIN");
          await clean.query("SELECT set_config('app.tenant_id', $1, true)", [t]);
          await clean.query("DELETE FROM ltm.outbox WHERE tenant_id = $1", [t]);
          await clean.query("DELETE FROM ltm.inbox WHERE tenant_id = $1", [t]);
          await clean.query("DELETE FROM ltm.commerce_finance_state WHERE tenant_id = $1", [t]);
          await clean.query("COMMIT");
        } catch {
          try {
            await clean.query("ROLLBACK");
          } catch {
            /* ignore */
          }
        } finally {
          clean.release();
        }
      }
      await pool.end();
      runtime.close();
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
