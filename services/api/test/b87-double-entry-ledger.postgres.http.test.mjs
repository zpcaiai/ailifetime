import assert from "node:assert/strict";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { PostgresLifeTimeMachineRuntime } from "@ltm/core";
import {
  B87_ACTIONS_COLLECTION,
  B87_CALLBACKS_COLLECTION,
  B87_CHARTS_COLLECTION,
  B87_JOURNALS_COLLECTION,
  B87_PERIODS_COLLECTION,
  B87_SOURCE_REFS_COLLECTION,
  b87Sha256,
} from "../dist/b87-double-entry-subledger.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  finAlice: "b87-pg-finance-operator-alice-001",
  adminBob: "b87-pg-platform-admin-bob-0000002",
  weakFin: "b87-pg-no-stepup-finance-op-00003",
  auditorEve: "b87-pg-auditor-eve-token-00000004",
  webhookSvc: "b87-pg-webhook-service-acct-00005",
  consumer1: "b87-pg-consumer-one-token-0000006",
  tenantBAdmin: "b87-pg-other-tenant-admin-0000007",
};

const FULL_ACCOUNTS = [
  { code: "1001", name: "Cash and Payment Clearing", accountClass: "asset", normalSide: "debit" },
  { code: "2201", name: "Deferred Revenue", accountClass: "liability", normalSide: "credit" },
  { code: "2202", name: "Credit Wallet Liability", accountClass: "liability", normalSide: "credit" },
  { code: "2203", name: "Gift Liability", accountClass: "liability", normalSide: "credit" },
  { code: "2204", name: "Output Tax Payable", accountClass: "liability", normalSide: "credit" },
  { code: "2205", name: "Partner Share Payable", accountClass: "liability", normalSide: "credit" },
  { code: "5001", name: "Payment Channel Fee", accountClass: "expense", normalSide: "debit" },
  { code: "5002", name: "Vendor Fulfillment Cost", accountClass: "expense", normalSide: "debit" },
  { code: "5003", name: "Partner Commission Expense", accountClass: "expense", normalSide: "debit" },
  { code: "6001", name: "Recognized Revenue", accountClass: "revenue", normalSide: "credit" },
  { code: "6002", name: "Sales Refund Contra", accountClass: "revenue", normalSide: "debit" },
];

const FULL_POSTING_RULES = [
  {
    eventKind: "payment",
    version: "v2026.1",
    splitLegs: [
      { accountCode: "1001", direction: "debit", componentKey: "cashNet" },
      { accountCode: "5001", direction: "debit", componentKey: "fee" },
      { accountCode: "2201", direction: "credit", componentKey: "deferredNet" },
      { accountCode: "2204", direction: "credit", componentKey: "tax" },
    ],
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "refund",
    version: "v2026.1",
    debitAccount: "6002",
    creditAccount: "1001",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "credit",
    version: "v2026.1",
    debitAccount: "1001",
    creditAccount: "2202",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "gift",
    version: "v2026.1",
    debitAccount: "1001",
    creditAccount: "2203",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "tax",
    version: "v2026.1",
    debitAccount: "2201",
    creditAccount: "2204",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "fee",
    version: "v2026.1",
    debitAccount: "5001",
    creditAccount: "1001",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "partner_share",
    version: "v2026.1",
    debitAccount: "5003",
    creditAccount: "2205",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "vendor_cost",
    version: "v2026.1",
    debitAccount: "5002",
    creditAccount: "1001",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
];

test(
  "B87 PostgreSQL 17 FORCE RLS + live HTTP E2E: stratified charts, 8 event kinds, exact ISO-4217 decimal precision, immutable reversals, sealed callbacks, 3 negative cases, dispatch fencing, cross-tenant RLS, restart durability & 1,000-entry scale",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B87 PostgreSQL 17 HTTP verification");

    const connectRuntime = (appName) =>
      PostgresLifeTimeMachineRuntime.connect({
        connectionString,
        allowLegacyConsentPolicy: true,
        applicationName: appName,
        evidencePolicy: "development",
        evidenceEnvironment: "sandbox",
      });

    let runtime = await connectRuntime("ltm-b87-pg17-primary");
    const registry = createCapabilityRegistry();
    const tenantA = `tenant-b87-a-${randomUUID()}`;
    const tenantB = `tenant-b87-b-${randomUUID()}`;
    const fixedNow = new Date("2026-08-20T12:00:00.000Z");

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.finAlice,
        actorId: "b87-fin-alice",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["ledger:*", "record:*", "audit:*"],
        allowedPurposes: ["finance_operations", "commerce"],
        stepUp: true,
      },
      {
        token: TOKENS.adminBob,
        actorId: "b87-admin-bob",
        tenantId: tenantA,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["finance_operations", "commerce"],
        stepUp: true,
      },
      {
        token: TOKENS.weakFin,
        actorId: "b87-fin-nostepup",
        tenantId: tenantA,
        roles: ["finance_operator"],
        permissions: ["ledger:*", "record:read"],
        allowedPurposes: ["finance_operations"],
        stepUp: false,
      },
      {
        token: TOKENS.auditorEve,
        actorId: "b87-auditor-eve",
        tenantId: tenantA,
        roles: ["auditor"],
        permissions: ["ledger:read", "record:read", "audit:read"],
        allowedPurposes: ["finance_operations"],
        stepUp: true,
      },
      {
        token: TOKENS.webhookSvc,
        actorId: "b87-payment-webhook-svc",
        tenantId: tenantA,
        roles: ["service_account"],
        permissions: ["ledger:post", "record:*", "audit:append"],
        allowedPurposes: ["finance_operations"],
      },
      {
        token: TOKENS.consumer1,
        actorId: "b87-consumer-1",
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["finance_operations", "age_transformation"],
      },
      {
        token: TOKENS.tenantBAdmin,
        actorId: "b87-tenant-b-admin",
        tenantId: tenantB,
        roles: ["platform_admin"],
        permissions: ["*"],
        allowedPurposes: ["finance_operations"],
        stepUp: true,
      },
    ]);

    let server;
    async function startServer() {
      server = createApiServer({
        runtime,
        authenticator,
        capabilityRegistry: registry,
        staticDirectory: null,
        appEnvironment: "test",
        clock: () => fixedNow,
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const address = server.address();
      assert.ok(address && typeof address === "object");
      return `http://127.0.0.1:${address.port}`;
    }

    let base = await startServer();

    t.after(async () => {
      server?.closeAllConnections?.();
      server?.close();
      await once(server, "close").catch(() => undefined);
      await runtime.close();
    });

    async function api(
      path,
      { method = "GET", token = TOKENS.finAlice, idem, body, purpose = "finance_operations" } = {},
    ) {
      const headers = {
        authorization: `Bearer ${token}`,
        "x-purpose": purpose,
      };
      if (idem !== undefined) headers["idempotency-key"] = idem;
      if (body !== undefined) headers["content-type"] = "application/json";
      const res = await fetch(`${base}${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      return { status: res.status, headers: res.headers, json: await res.json() };
    }

    // ---- 1. Purpose, RBAC, step-up, and /v1/commands + /v1/queries 403 fencing --------------------------
    await t.test("Purpose, RBAC, step-up, and dispatch collection fencing fail closed", async () => {
      const wrongPurpose = await api("/v1/finance/b87/charts", {
        method: "POST",
        purpose: "commerce",
        idem: "b87-wrong-purpose-01",
        body: {},
      });
      assert.equal(wrongPurpose.status, 403);

      const consumerBlocked = await api("/v1/finance/b87/charts", {
        method: "POST",
        token: TOKENS.consumer1,
        idem: "b87-consumer-blocked-01",
        body: {},
      });
      assert.equal(consumerBlocked.status, 403);

      const noStepUp = await api("/v1/finance/b87/charts", {
        method: "POST",
        token: TOKENS.weakFin,
        idem: "b87-nostepup-blocked-01",
        body: {},
      });
      assert.equal(noStepUp.status, 403);

      const auditorCannotPost = await api("/v1/finance/b87/charts", {
        method: "POST",
        token: TOKENS.auditorEve,
        idem: "b87-auditor-write-blocked",
        body: {},
      });
      assert.equal(auditorCannotPost.status, 403);

      for (const collection of [
        B87_CHARTS_COLLECTION,
        B87_PERIODS_COLLECTION,
        B87_CALLBACKS_COLLECTION,
        B87_JOURNALS_COLLECTION,
        B87_SOURCE_REFS_COLLECTION,
        B87_ACTIONS_COLLECTION,
      ]) {
        const cmdRes = await api("/v1/commands", {
          method: "POST",
          token: TOKENS.adminBob,
          idem: `fence-cmd-${collection}`,
          body: {
            command: "record.create",
            input: {
              collection,
              id: "bypass-1",
              processingPurpose: "finance_operations",
              data: { forged: true },
            },
          },
        });
        assert.equal(cmdRes.status, 403, `Expected 403 on /v1/commands for ${collection}`);

        const qryRes = await api("/v1/queries", {
          method: "POST",
          token: TOKENS.adminBob,
          body: {
            query: "record.list",
            input: { collection, limit: 10 },
          },
        });
        assert.equal(qryRes.status, 403, `Expected 403 on /v1/queries for ${collection}`);
      }
    });

    // ---- 2. Configure stratified charts (CNY 2-dec, JPY 0-dec, KWD 3-dec) & idempotency -----------------
    await t.test("B87-R01..R03: Configure CNY/JPY/KWD charts & enforce exact decimal minor-unit rules", async () => {
      const cnyRes = await api("/v1/finance/b87/charts", {
        method: "POST",
        idem: "b87-http-chart-cny-001",
        body: {
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          chartVersion: "chart-2026-v1",
          accounts: FULL_ACCOUNTS,
          postingRules: FULL_POSTING_RULES,
          reason: "Initialize CN statutory ledger chart",
        },
      });
      assert.equal(cnyRes.status, 201);
      assert.equal(cnyRes.json.data.chart.minorExponent, 2);

      // Idempotent replay returns 201 identical; conflicting payload on same Idempotency-Key returns 409
      const cnyReplay = await api("/v1/finance/b87/charts", {
        method: "POST",
        idem: "b87-http-chart-cny-001",
        body: {
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          chartVersion: "chart-2026-v1",
          accounts: FULL_ACCOUNTS,
          postingRules: FULL_POSTING_RULES,
          reason: "Initialize CN statutory ledger chart",
        },
      });
      assert.equal(cnyReplay.status, 201);

      const cnyConflict = await api("/v1/finance/b87/charts", {
        method: "POST",
        idem: "b87-http-chart-cny-001",
        body: {
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          chartVersion: "chart-2026-v2-tamper",
          accounts: FULL_ACCOUNTS,
          postingRules: FULL_POSTING_RULES,
          reason: "Conflicting chart version",
        },
      });
      assert.equal(cnyConflict.status, 409);
      assert.equal(cnyConflict.json.error.code, "IDEMPOTENCY_CONFLICT");

      // Configure JPY (0 decimals) and KWD (3 decimals)
      const jpyRes = await api("/v1/finance/b87/charts", {
        method: "POST",
        idem: "b87-http-chart-jpy-001",
        body: {
          legalEntityId: "ltm-jp-tokyo",
          currency: "JPY",
          chartVersion: "jp-2026-v1",
          accounts: FULL_ACCOUNTS.slice(0, 4),
          postingRules: [
            {
              eventKind: "credit",
              version: "v2026.1",
              debitAccount: "1001",
              creditAccount: "2202",
              effectiveFrom: "2026-01-01T00:00:00Z",
              effectiveUntil: null,
            },
          ],
          reason: "Initialize JP zero-decimal chart",
        },
      });
      assert.equal(jpyRes.status, 201);
      assert.equal(jpyRes.json.data.chart.minorExponent, 0);

      const kwdRes = await api("/v1/finance/b87/charts", {
        method: "POST",
        idem: "b87-http-chart-kwd-001",
        body: {
          legalEntityId: "ltm-mena-kw",
          currency: "KWD",
          chartVersion: "kw-2026-v1",
          accounts: FULL_ACCOUNTS.slice(0, 4),
          postingRules: [
            {
              eventKind: "gift",
              version: "v2026.1",
              debitAccount: "1001",
              creditAccount: "2203",
              effectiveFrom: "2026-01-01T00:00:00Z",
              effectiveUntil: null,
            },
          ],
          reason: "Initialize KWD three-decimal chart",
        },
      });
      assert.equal(kwdRes.status, 201);
      assert.equal(kwdRes.json.data.chart.minorExponent, 3);

      // Fractional minor unit violations fail closed with 422
      const badJpyFraction = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-bad-jpy-frac-001",
        body: {
          journalId: "j-bad-jpy",
          legalEntityId: "ltm-jp-tokyo",
          currency: "JPY",
          eventKind: "credit",
          ruleVersion: "v2026.1",
          amountDecimal: "1000.5",
          sourceReference: "jpy-bad-1",
          occurredAt: "2026-08-10T10:00:00Z",
        },
      });
      assert.equal(badJpyFraction.status, 422);

      const goodKwd = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-good-kwd-001",
        body: {
          journalId: "j-good-kwd-1",
          legalEntityId: "ltm-mena-kw",
          currency: "KWD",
          eventKind: "gift",
          ruleVersion: "v2026.1",
          amountDecimal: "15.375",
          sourceReference: "kwd-gift-1",
          occurredAt: "2026-08-10T10:00:00Z",
        },
      });
      assert.equal(goodKwd.status, 201);
      assert.equal(goodKwd.json.data.journal.debitTotalMinor, 15_375);
      assert.equal(goodKwd.json.data.journal.totalDecimal, "15.375");
    });

    // ---- 3. Negative Case 2 & Constraint 2: Refund before payment callback + immutable raw callbacks -----
    await t.test("Negative Case 2 & Constraint 2: Refund before payment callback fails closed; raw callback immutable", async () => {
      const earlyRefundCb = await api("/v1/finance/b87/callbacks", {
        method: "POST",
        token: TOKENS.webhookSvc,
        idem: "b87-early-refund-cb-001",
        body: {
          callbackId: "cb-early-ref-1",
          legalEntityId: "ltm-cn-main",
          provider: "wechatpay",
          providerTransactionId: "wx_ref_early_1",
          orderId: "order-pg-5001",
          callbackKind: "refund_settled",
          parentPaymentReference: "wx_pay_5001",
          currency: "CNY",
          amountDecimal: "40.00",
          occurredAt: "2026-08-12T09:00:00Z",
          rawPayloadSha256: b87Sha256("raw-early-ref-1"),
        },
      });
      assert.equal(earlyRefundCb.status, 409);
      assert.equal(earlyRefundCb.json.error.code, "PROCESSING_RESTRICTED");

      const earlyRefundJournal = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-early-refund-jrnl-001",
        body: {
          journalId: "jrnl-early-ref-1",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          eventKind: "refund",
          ruleVersion: "v2026.1",
          amountDecimal: "40.00",
          sourceReference: "wx_ref_early_1",
          orderId: "order-pg-5001",
          paymentReference: "wx_pay_5001",
          occurredAt: "2026-08-12T09:00:00Z",
        },
      });
      assert.equal(earlyRefundJournal.status, 409);
      assert.equal(earlyRefundJournal.json.error.code, "PROCESSING_RESTRICTED");

      // Ingest genuine payment callback via trusted webhook service account
      const payCb = await api("/v1/finance/b87/callbacks", {
        method: "POST",
        token: TOKENS.webhookSvc,
        idem: "b87-pay-cb-5001",
        body: {
          callbackId: "cb-pay-5001",
          legalEntityId: "ltm-cn-main",
          provider: "wechatpay",
          providerTransactionId: "wx_pay_5001",
          orderId: "order-pg-5001",
          callbackKind: "payment_succeeded",
          currency: "CNY",
          amountDecimal: "318.00",
          occurredAt: "2026-08-12T09:02:00Z",
          rawPayloadSha256: b87Sha256("raw-pay-5001"),
        },
      });
      assert.equal(payCb.status, 201);
      assert.equal(payCb.json.data.callback.amountMinor, 31_800);

      // Finance admin cannot PATCH/PUT/DELETE or overwrite raw callback (Constraint 2)
      for (const method of ["PATCH", "PUT", "DELETE"]) {
        const tamperRes = await api("/v1/finance/b87/callbacks/cb-pay-5001", {
          method,
          token: TOKENS.adminBob,
          ...(method === "DELETE" ? {} : { body: { amountDecimal: "1.00" } }),
        });
        assert.equal(tamperRes.status, 409);
        assert.equal(tamperRes.json.error.code, "LEDGER_IMMUTABLE");
      }

      const overwriteCb = await api("/v1/finance/b87/callbacks", {
        method: "POST",
        token: TOKENS.adminBob,
        idem: "b87-pay-cb-5001-overwrite",
        body: {
          callbackId: "cb-pay-5001",
          legalEntityId: "ltm-cn-main",
          provider: "wechatpay",
          providerTransactionId: "wx_pay_5001",
          orderId: "order-pg-5001",
          callbackKind: "payment_succeeded",
          currency: "CNY",
          amountDecimal: "9.99",
          occurredAt: "2026-08-12T09:02:00Z",
          rawPayloadSha256: b87Sha256("forged-pay-5001"),
        },
      });
      assert.equal(overwriteCb.status, 409);
      assert.equal(overwriteCb.json.error.code, "LEDGER_IMMUTABLE");
    });

    // ---- 4. Negative Case 1, Constraint 3 & full 8-kind lifecycle + contra-reversal + lineage ------------
    await t.test("Negative Case 1, Constraint 3, all 8 event kinds, immutable contra-reversal & lineage", async () => {
      // Negative Case 1: Unbalanced explicit journal -> 422 LEDGER_UNBALANCED
      const unbalRes = await api("/v1/finance/b87/journals/explicit", {
        method: "POST",
        idem: "b87-http-unbal-001",
        body: {
          journalId: "j-http-unbal",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          sourceType: "manual_adj",
          sourceReference: "unbal-ref-1",
          occurredAt: "2026-08-12T09:10:00Z",
          description: "Unbalanced debit and credit lines",
          lines: [
            { accountCode: "1001", direction: "debit", amountDecimal: "50.00", currency: "CNY" },
            { accountCode: "6001", direction: "credit", amountDecimal: "49.50", currency: "CNY" },
          ],
        },
      });
      assert.equal(unbalRes.status, 422);
      assert.equal(unbalRes.json.error.code, "LEDGER_UNBALANCED");

      // Constraint 3: Cross-currency lines -> 422 LEDGER_UNBALANCED
      const crossCcyRes = await api("/v1/finance/b87/journals/explicit", {
        method: "POST",
        idem: "b87-http-crossccy-001",
        body: {
          journalId: "j-http-crossccy",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          sourceType: "manual_adj",
          sourceReference: "crossccy-ref-1",
          occurredAt: "2026-08-12T09:10:00Z",
          description: "Illegal implicit FX conversion",
          lines: [
            { accountCode: "1001", direction: "debit", amountDecimal: "50.00", currency: "CNY" },
            { accountCode: "6001", direction: "credit", amountDecimal: "50.00", currency: "USD" },
          ],
        },
      });
      assert.equal(crossCcyRes.status, 422);
      assert.equal(crossCcyRes.json.error.code, "LEDGER_UNBALANCED");

      // Post 4-line compound payment journal
      const payJ = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-http-j-pay-5001",
        body: {
          journalId: "j-pay-5001",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          eventKind: "payment",
          ruleVersion: "v2026.1",
          componentAmountsDecimal: {
            cashNet: "312.00",
            fee: "6.00",
            deferredNet: "300.00",
            tax: "18.00",
          },
          sourceReference: "wx_pay_5001",
          orderId: "order-pg-5001",
          paymentReference: "wx_pay_5001",
          occurredAt: "2026-08-12T09:03:00Z",
        },
      });
      assert.equal(payJ.status, 201);
      assert.equal(payJ.json.data.journal.debitTotalMinor, 31_800);

      // Duplicate external sourceReference rejected even with a brand-new Idempotency-Key (B87-R04)
      const dupSource = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-http-j-pay-5001-dup",
        body: {
          journalId: "j-pay-5001-dup",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          eventKind: "payment",
          ruleVersion: "v2026.1",
          componentAmountsDecimal: {
            cashNet: "312.00",
            fee: "6.00",
            deferredNet: "300.00",
            tax: "18.00",
          },
          sourceReference: "wx_pay_5001",
          orderId: "order-pg-5001",
          paymentReference: "wx_pay_5001",
          occurredAt: "2026-08-12T09:04:00Z",
        },
      });
      assert.equal(dupSource.status, 409);
      assert.equal(dupSource.json.error.code, "IDEMPOTENCY_CONFLICT");

      // Post refund + all remaining 6 event kinds
      const refCb = await api("/v1/finance/b87/callbacks", {
        method: "POST",
        token: TOKENS.webhookSvc,
        idem: "b87-ref-cb-5001",
        body: {
          callbackId: "cb-ref-5001",
          legalEntityId: "ltm-cn-main",
          provider: "wechatpay",
          providerTransactionId: "wx_ref_5001",
          orderId: "order-pg-5001",
          callbackKind: "refund_settled",
          parentPaymentReference: "wx_pay_5001",
          currency: "CNY",
          amountDecimal: "53.00",
          occurredAt: "2026-08-12T10:00:00Z",
          rawPayloadSha256: b87Sha256("raw-ref-5001"),
        },
      });
      assert.equal(refCb.status, 201);

      const refJ = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-http-j-ref-5001",
        body: {
          journalId: "j-ref-5001",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          eventKind: "refund",
          ruleVersion: "v2026.1",
          amountDecimal: "53.00",
          sourceReference: "wx_ref_5001",
          orderId: "order-pg-5001",
          paymentReference: "wx_pay_5001",
          occurredAt: "2026-08-12T10:01:00Z",
        },
      });
      assert.equal(refJ.status, 201);

      for (const [kind, dec, ref] of [
        ["credit", "40.00", "pg-cred-5001"],
        ["gift", "99.00", "pg-gift-5001"],
        ["tax", "5.00", "pg-tax-5001"],
        ["fee", "2.50", "pg-fee-5001"],
        ["partner_share", "30.00", "pg-pshare-5001"],
        ["vendor_cost", "45.00", "pg-vcost-5001"],
      ]) {
        const res = await api("/v1/finance/b87/journals/events", {
          method: "POST",
          idem: `b87-http-${ref}`,
          body: {
            journalId: `j-${ref}`,
            legalEntityId: "ltm-cn-main",
            currency: "CNY",
            eventKind: kind,
            ruleVersion: "v2026.1",
            amountDecimal: dec,
            sourceReference: ref,
            orderId: "order-pg-5001",
            occurredAt: "2026-08-12T11:00:00Z",
          },
        });
        assert.equal(res.status, 201, `Failed posting ${kind}`);
      }

      // Direct PATCH/DELETE on posted journal is rejected with 409 LEDGER_IMMUTABLE
      const delJournal = await api("/v1/finance/b87/journals/j-pg-fee-5001", {
        method: "DELETE",
        token: TOKENS.adminBob,
      });
      assert.equal(delJournal.status, 409);
      assert.equal(delJournal.json.error.code, "LEDGER_IMMUTABLE");

      // Exact contra-reversal succeeds
      const revRes = await api("/v1/finance/b87/journals/j-pg-fee-5001/reversals", {
        method: "POST",
        idem: "b87-http-rev-fee-5001",
        body: {
          reversalJournalId: "j-pg-fee-5001-rev",
          reason: "waived duplicate settlement fee",
          ticketId: "FIN-TICKET-5001",
          occurredAt: "2026-08-12T12:00:00Z",
        },
      });
      assert.equal(revRes.status, 201);
      assert.equal(revRes.json.data.reversal.reversalOfJournalId, "j-pg-fee-5001");

      // Auditor can read journal, balances, trial balance, and decoupled order lineage
      const getJ = await api("/v1/finance/b87/journals/j-pg-fee-5001", {
        token: TOKENS.auditorEve,
      });
      assert.equal(getJ.status, 200);
      assert.equal(getJ.json.data.journal.status, "reversed");
      assert.equal(getJ.json.data.journal.reversedByJournalId, "j-pg-fee-5001-rev");

      const lineageRes = await api(
        "/v1/finance/b87/lineage?legalEntityId=ltm-cn-main&orderId=order-pg-5001",
        { token: TOKENS.auditorEve },
      );
      assert.equal(lineageRes.status, 200);
      assert.equal(lineageRes.json.data.lineage.decoupledFromMutableOrderFields, true);
      assert.equal(lineageRes.json.data.lineage.callbacks.length, 2);
      assert.equal(lineageRes.json.data.lineage.journalCount, 9);
    });

    // ---- 5. Negative Case 3: Period locking, late event after hard-close, and two-person reopen ----------
    await t.test("Negative Case 3: Hard-closed period blocks late event unless routed to open adjustmentPeriod", async () => {
      // Self-approval in two-person hard close fails closed
      const selfClose = await api("/v1/finance/b87/periods", {
        method: "POST",
        idem: "b87-self-close-001",
        body: {
          legalEntityId: "ltm-cn-main",
          period: "2026-07",
          state: "hard_closed",
          approvals: ["b87-fin-alice", "controller-2"],
          checklistDigest: b87Sha256("july-checklist"),
          reason: "Attempt self-approved hard close",
        },
      });
      assert.equal(selfClose.status, 403);

      const closeRes = await api("/v1/finance/b87/periods", {
        method: "POST",
        idem: "b87-close-2026-07",
        body: {
          legalEntityId: "ltm-cn-main",
          period: "2026-07",
          state: "hard_closed",
          approvals: ["controller-1", "cfo-2"],
          checklistDigest: b87Sha256("july-checklist"),
          reason: "July 2026 statutory close",
          ticketId: "CLOSE-2026-07",
        },
      });
      assert.equal(closeRes.status, 200);
      assert.equal(closeRes.json.data.period.state, "hard_closed");

      // Late July event without adjustmentPeriod fails closed
      const lateBlocked = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-late-july-blocked-01",
        body: {
          journalId: "j-late-july-1",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          eventKind: "vendor_cost",
          ruleVersion: "v2026.1",
          amountDecimal: "19.80",
          sourceReference: "late-july-vendor-1",
          occurredAt: "2026-07-31T23:50:00Z",
        },
      });
      assert.equal(lateBlocked.status, 409);
      assert.equal(lateBlocked.json.error.code, "PROCESSING_RESTRICTED");

      // Routing to open 2026-08 adjustmentPeriod succeeds
      const lateAdjusted = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-late-july-adj-01",
        body: {
          journalId: "j-late-july-adj-1",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          eventKind: "vendor_cost",
          ruleVersion: "v2026.1",
          amountDecimal: "19.80",
          sourceReference: "late-july-vendor-1",
          occurredAt: "2026-07-31T23:50:00Z",
          adjustmentPeriod: "2026-08",
        },
      });
      assert.equal(lateAdjusted.status, 201);
      assert.equal(lateAdjusted.json.data.journal.period, "2026-08");
      assert.equal(lateAdjusted.json.data.journal.adjustmentOfPeriod, "2026-07");

      // Two-person reopen transitions 2026-07 to soft_closed, requiring 2 softCloseApprovals to post directly
      const reopenRes = await api("/v1/finance/b87/periods/reopen", {
        method: "POST",
        token: TOKENS.adminBob,
        idem: "b87-reopen-2026-07",
        body: {
          legalEntityId: "ltm-cn-main",
          period: "2026-07",
          approvals: ["cfo-1", "audit-chair-2"],
          reason: "Reopen July for statutory tax true-up",
          ticketId: "REOPEN-2026-07",
        },
      });
      assert.equal(reopenRes.status, 200);
      assert.equal(reopenRes.json.data.period.state, "soft_closed");

      const softBlocked = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-soft-no-approvals",
        body: {
          journalId: "j-soft-blocked",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          eventKind: "tax",
          ruleVersion: "v2026.1",
          amountDecimal: "2.00",
          sourceReference: "july-tax-trueup-1",
          occurredAt: "2026-07-30T10:00:00Z",
        },
      });
      assert.equal(softBlocked.status, 409);

      const softApproved = await api("/v1/finance/b87/journals/events", {
        method: "POST",
        idem: "b87-soft-with-approvals",
        body: {
          journalId: "j-soft-approved",
          legalEntityId: "ltm-cn-main",
          currency: "CNY",
          eventKind: "tax",
          ruleVersion: "v2026.1",
          amountDecimal: "2.00",
          sourceReference: "july-tax-trueup-1",
          occurredAt: "2026-07-30T10:00:00Z",
          softCloseApprovals: ["controller-1", "cfo-2"],
        },
      });
      assert.equal(softApproved.status, 201);
      assert.equal(softApproved.json.data.journal.period, "2026-07");
    });

    // ---- 6. Cross-tenant FORCE RLS isolation, 1,000-entry PG17 scale & pool restart durability -----------
    await t.test("Cross-tenant FORCE RLS isolation, 1,000-entry PG17 scale test & pool restart durability", async () => {
      const tenantBReadA = await api("/v1/finance/b87/charts/ltm-cn-main/CNY", {
        token: TOKENS.tenantBAdmin,
      });
      assert.equal(tenantBReadA.status, 404);

      const tenantBTb = await api("/v1/finance/b87/trial-balance?legalEntityId=ltm-cn-main&currency=CNY", {
        token: TOKENS.tenantBAdmin,
      });
      assert.equal(tenantBTb.status, 404);

      // 1,000 balanced postings into PostgreSQL 17 under FORCE RLS (batched 10 concurrent HTTP requests x 100 waves)
      const startedMs = performance.now();
      let expectedJpyTotal = 0;
      for (let wave = 0; wave < 100; wave += 1) {
        const requests = [];
        for (let offset = 1; offset <= 10; offset += 1) {
          const idx = wave * 10 + offset;
          const amount = 500 + (idx % 40);
          expectedJpyTotal += amount;
          requests.push(
            api("/v1/finance/b87/journals/events", {
              method: "POST",
              idem: `b87-pg-scale-idem-${idx.toString().padStart(4, "0")}`,
              body: {
                journalId: `j-pg-scale-${idx}`,
                legalEntityId: "ltm-jp-tokyo",
                currency: "JPY",
                eventKind: "credit",
                ruleVersion: "v2026.1",
                amountDecimal: String(amount),
                sourceReference: `jp-pg-src-${idx}`,
                occurredAt: "2026-08-15T00:00:00Z",
              },
            }),
          );
        }
        const responses = await Promise.all(requests);
        for (const r of responses) {
          assert.equal(r.status, 201);
        }
      }

      const jpyTb = await api("/v1/finance/b87/trial-balance?legalEntityId=ltm-jp-tokyo&currency=JPY", {
        token: TOKENS.auditorEve,
      });
      const elapsedMs = performance.now() - startedMs;
      assert.equal(jpyTb.status, 200);
      assert.equal(jpyTb.json.data.trialBalance.balanced, true);
      assert.equal(jpyTb.json.data.trialBalance.totalDebitMinor, expectedJpyTotal);
      assert.equal(jpyTb.json.data.trialBalance.totalCreditMinor, expectedJpyTotal);
      assert.ok(elapsedMs < 300_000, `1,000 PG17 HTTP ledger postings took ${elapsedMs.toFixed(1)}ms`);

      // Shut down server + PG17 pool, reconnect fresh pool, and verify state + hash-chained audit durability
      server.closeAllConnections?.();
      server.close();
      await once(server, "close");
      await runtime.close();

      runtime = await connectRuntime("ltm-b87-pg17-restarted");
      base = await startServer();

      const cnyTbAfterRestart = await api(
        "/v1/finance/b87/trial-balance?legalEntityId=ltm-cn-main&currency=CNY",
        { token: TOKENS.auditorEve },
      );
      assert.equal(cnyTbAfterRestart.status, 200);
      assert.equal(cnyTbAfterRestart.json.data.trialBalance.balanced, true);

      const cashBalAfterRestart = await api(
        "/v1/finance/b87/balances?legalEntityId=ltm-cn-main&currency=CNY&accountCode=1001",
        { token: TOKENS.auditorEve },
      );
      assert.equal(cashBalAfterRestart.status, 200);
      // Cash 1001 movements: +312.00 (payment) - 53.00 (refund) + 40.00 (credit) + 99.00 (gift) - 2.50 (fee) + 2.50 (fee reversal) - 45.00 (vendor) - 19.80 (late July vendor adj) = 333.20
      assert.equal(cashBalAfterRestart.json.data.balance.normalBalanceDecimal, "333.20");

      const auditVerify = await api("/v1/queries", {
        method: "POST",
        token: TOKENS.adminBob,
        body: { query: "audit.verify", input: {} },
      });
      assert.equal(auditVerify.status, 200);
      assert.equal(auditVerify.json.data.valid, true);
      assert.ok(auditVerify.json.data.entriesChecked >= 1_015);
    });
  },
);
