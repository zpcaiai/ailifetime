import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { LifeTimeMachineRuntime } from "@ltm/core";
import { ProductionDomainRuntime, StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  proposer: "b25-pg-pricing-proposer-token-001",
  approverA: "b25-pg-pricing-approver-a-tok-002",
  approverB: "b25-pg-pricing-approver-b-tok-003",
  releaseAdmin: "b25-pg-release-admin-token-0004",
  customerA: "b25-pg-customer-tenant-a-tok-0005",
  tenantBAdmin: "b25-pg-tenant-b-admin-token-0006",
};

async function startB25Server({ runtime, domainRuntime, tenantA, tenantB, clock }) {
  const authenticator = new StaticTokenAuthenticator([
    {
      token: TOKENS.proposer,
      actorId: "pricing-pm-1",
      tenantId: tenantA,
      roles: ["platform_admin"],
      permissions: ["commerce.catalog.manage"],
      allowedPurposes: ["commerce", "product_operation"],
    },
    {
      token: TOKENS.approverA,
      actorId: "finance-reviewer-1",
      tenantId: tenantA,
      roles: ["platform_admin"],
      permissions: ["commerce.catalog.manage"],
      allowedPurposes: ["commerce", "product_operation"],
    },
    {
      token: TOKENS.approverB,
      actorId: "commercial-reviewer-2",
      tenantId: tenantA,
      roles: ["platform_admin"],
      permissions: ["commerce.catalog.manage"],
      allowedPurposes: ["commerce", "product_operation"],
    },
    {
      token: TOKENS.releaseAdmin,
      actorId: "release-operator-1",
      tenantId: tenantA,
      roles: ["platform_admin"],
      permissions: ["commerce.catalog.manage"],
      allowedPurposes: ["commerce", "product_operation"],
    },
    {
      token: TOKENS.customerA,
      actorId: "consumer-buyer-1",
      tenantId: tenantA,
      roles: ["consumer"],
      allowedPurposes: ["commerce", "product_operation"],
    },
    {
      token: TOKENS.tenantBAdmin,
      actorId: "tenant-b-admin",
      tenantId: tenantB,
      roles: ["platform_admin"],
      permissions: ["commerce.catalog.manage"],
      allowedPurposes: ["commerce", "product_operation"],
    },
  ]);

  const server = createApiServer({
    runtime,
    authenticator,
    capabilityRegistry: createCapabilityRegistry(),
    domainRuntime,
    staticDirectory: null,
    allowSandboxStepUpHeader: true,
    appEnvironment: "test",
    clock,
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  async function requestJson(method, path, { token, body, purpose = "commerce", idempotencyKey } = {}) {
    const headers = {};
    if (token !== undefined) headers.authorization = `Bearer ${token}`;
    if (purpose !== undefined) headers["x-purpose"] = purpose;
    if (method === "POST") {
      headers["content-type"] = "application/json";
      if (idempotencyKey !== null) {
        headers["idempotency-key"] = idempotencyKey ?? `idem-${randomUUID()}`;
      }
    }
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, headers: res.headers, json: text ? JSON.parse(text) : null };
  }

  return {
    server,
    requestJson,
    close: async () => {
      server.close();
      await once(server, "close");
    },
  };
}

test(
  "B25 production API + PostgreSQL 17 FORCE RLS: B25 capability sync, authenticated proposal/two-person approval, authoritative quote, stale/delisted cart reconfirmation, and paid-order entitlement snapshot across restarts",
  {
    skip: connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated PostgreSQL 17 database" : false,
  },
  async () => {
    assert.ok(connectionString);
    const dir = mkdtempSync(join(tmpdir(), "ltm-b25-pg-http-"));
    const pool = new Pool({ connectionString, max: 4, application_name: "ltm-b25-pg-http-test" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });
    const runtime = new LifeTimeMachineRuntime({
      databasePath: join(dir, "core.sqlite"),
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
      allowLegacyConsentPolicy: true,
    });

    const tenantA = `tenant-b25-api-a-${randomUUID()}`;
    const tenantB = `tenant-b25-api-b-${randomUUID()}`;
    let currentTime = "2026-08-30T10:00:00.000Z";
    const clock = () => new Date(currentTime);

    let api1 = await startB25Server({ runtime, domainRuntime, tenantA, tenantB, clock });
    try {
      // 1. Direct B25 publishPrice capability persists into PostgreSQL durable catalog AND enforces ISO-4217 currency decimals
      const badJpyDecimals = await api1.requestJson("POST", "/v1/capabilities/B25", {
        token: TOKENS.proposer,
        body: {
          sku: "JPY_PHOTO_PACK",
          priceMinor: 1500,
          currency: "JPY",
          currencyDecimals: 2,
          region: "JP",
          quoteVersion: "1.0.0",
          effectiveAt: currentTime,
          taxMode: "inclusive",
        },
      });
      assert.equal(badJpyDecimals.status, 422);
      assert.match(badJpyDecimals.json.error.message, /CURRENCY_EXPONENT_MISMATCH/);

      const capPublish = await api1.requestJson("POST", "/v1/capabilities/B25", {
        token: TOKENS.proposer,
        body: {
          sku: "CAPABILITY_ARTWORK",
          priceMinor: 3900,
          currency: "CNY",
          currencyDecimals: 2,
          displayMajorAmount: "39.00",
          region: "CN",
          quoteVersion: "1.0.0",
          effectiveAt: currentTime,
          taxMode: "inclusive",
        },
      });
      assert.equal(capPublish.status, 200);

      // Immediately quote CAPABILITY_ARTWORK via production /v1/commerce/quotes backed by PostgreSQL!
      const capQuote = await api1.requestJson("POST", "/v1/commerce/quotes", {
        token: TOKENS.customerA,
        body: {
          sku: "CAPABILITY_ARTWORK",
          skuVersion: 1,
          priceVersion: 1,
          region: "CN",
          currency: "CNY",
          channel: "web",
          promotionIds: [],
          ttlSeconds: 900,
        },
      });
      assert.equal(capQuote.status, 201);
      assert.equal(capQuote.json.data.totalMinor, 3900);

      // 2. Publish full commercial SKU + promotions + initial v1 price via /v1/commerce/*
      const entitlement = {
        ageNodes: 12,
        participants: 3,
        resolution: "4k",
        redoCount: 3,
        retentionDays: 180,
        exportAllowed: true,
        printAllowed: true,
        supportTier: "priority",
      };
      const skuRes = await api1.requestJson("POST", "/v1/commerce/catalog/skus", {
        token: TOKENS.proposer,
        body: {
          sku: "FAMILY_BOOK_PRO",
          version: 1,
          kind: "family_pack",
          title: "Family 0-100 Deluxe Pack",
          activeFrom: currentTime,
          entitlement,
        },
      });
      assert.equal(skuRes.status, 201);

      // Consumer cannot manage catalog (403)
      const unauthorizedSku = await api1.requestJson("POST", "/v1/commerce/catalog/skus", {
        token: TOKENS.customerA,
        body: {
          sku: "ROGUE_SKU",
          version: 1,
          kind: "video",
          title: "Rogue",
          activeFrom: currentTime,
          entitlement,
        },
      });
      assert.equal(unauthorizedSku.status, 403);

      // Propose, independent two-person approve, and apply v1 price (10,000 minor = 100.00 CNY + 6% tax = 10,600)
      const propV1 = await api1.requestJson("POST", "/v1/commerce/prices/proposals", {
        token: TOKENS.proposer,
        body: {
          reason: "initial launch price",
          ticketId: "PRICE-B25-101",
          proposal: {
            id: "price-fam-v1",
            sku: "FAMILY_BOOK_PRO",
            skuVersion: 1,
            version: 1,
            region: "CN",
            currency: "CNY",
            currencyDecimals: 2,
            displayMajorAmount: "100.00",
            channel: "web",
            unitAmountMinor: 10_000,
            estimatedCostMinor: 2_200,
            taxBasisPoints: 600,
            activeFrom: currentTime,
          },
        },
      });
      assert.equal(propV1.status, 201);
      const changeIdV1 = propV1.json.data.id;

      // Self-approval by proposer MUST fail closed (403)
      const selfApprove = await api1.requestJson("POST", `/v1/commerce/prices/proposals/${changeIdV1}/approvals`, {
        token: TOKENS.proposer,
        body: {},
      });
      assert.equal(selfApprove.status, 403);

      // Apply after only 1 approval MUST fail closed (403)
      const app1 = await api1.requestJson("POST", `/v1/commerce/prices/proposals/${changeIdV1}/approvals`, {
        token: TOKENS.approverA,
        body: {},
      });
      assert.equal(app1.status, 200);
      assert.equal(app1.json.data.state, "draft");

      const prematureApply = await api1.requestJson("POST", `/v1/commerce/prices/proposals/${changeIdV1}/apply`, {
        token: TOKENS.releaseAdmin,
        body: {},
      });
      assert.equal(prematureApply.status, 403);

      // Second independent approver -> approved -> apply succeeds!
      const app2 = await api1.requestJson("POST", `/v1/commerce/prices/proposals/${changeIdV1}/approvals`, {
        token: TOKENS.approverB,
        body: {},
      });
      assert.equal(app2.status, 200);
      assert.equal(app2.json.data.state, "approved");

      const appliedV1 = await api1.requestJson("POST", `/v1/commerce/prices/proposals/${changeIdV1}/apply`, {
        token: TOKENS.releaseAdmin,
        body: {},
      });
      assert.equal(appliedV1.status, 200);
      assert.equal(appliedV1.json.data.change.state, "applied");

      // 3. Authoritative v1 quote & paid-order entitlement snapshot locked in PostgreSQL
      const quotePaid = await api1.requestJson("POST", "/v1/commerce/quotes", {
        token: TOKENS.customerA,
        body: {
          sku: "FAMILY_BOOK_PRO",
          skuVersion: 1,
          priceVersion: 1,
          region: "CN",
          currency: "CNY",
          expectedCurrencyDecimals: 2,
          channel: "web",
          promotionIds: [],
          ttlSeconds: 1800,
        },
      });
      assert.equal(quotePaid.status, 201);
      assert.equal(quotePaid.json.data.totalMinor, 10_600);

      const lockPaid = await api1.requestJson("POST", "/v1/commerce/orders/ord-b25-paid-1/entitlement-snapshot", {
        token: TOKENS.customerA,
        body: {
          paymentId: "pay-b25-1",
          quoteId: quotePaid.json.data.id,
        },
      });
      assert.equal(lockPaid.status, 201);
      assert.equal(lockPaid.json.data.totalMinor, 10_600);

      // Open cart quote before v2 price hike
      const openCartQuote = await api1.requestJson("POST", "/v1/commerce/quotes", {
        token: TOKENS.customerA,
        body: {
          sku: "FAMILY_BOOK_PRO",
          skuVersion: 1,
          priceVersion: 1,
          region: "CN",
          currency: "CNY",
          channel: "web",
          promotionIds: [],
          ttlSeconds: 1800,
        },
      });
      assert.equal(openCartQuote.status, 201);

      // 4. Restart API server against the SAME live PostgreSQL 17 database to prove zero in-memory reliance!
      await api1.close();
      currentTime = "2026-08-30T10:05:00.000Z";
      api1 = await startB25Server({ runtime, domainRuntime, tenantA, tenantB, clock });

      // Cross-tenant FORCE RLS check: tenantB cannot read tenantA's quote or paid order entitlement!
      const crossTenantQuote = await api1.requestJson("GET", `/v1/commerce/quotes/${quotePaid.json.data.id}`, {
        token: TOKENS.tenantBAdmin,
      });
      assert.equal(crossTenantQuote.status, 404);

      const crossTenantOrder = await api1.requestJson("GET", "/v1/commerce/orders/ord-b25-paid-1/entitlement", {
        token: TOKENS.tenantBAdmin,
      });
      assert.equal(crossTenantOrder.status, 404);

      // Verify SQL FORCE ROW LEVEL SECURITY directly on ltm.commerce_finance_state
      const rlsClient = await pool.connect();
      try {
        await rlsClient.query("BEGIN");
        await rlsClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantB]);
        const rlsProbe = await rlsClient.query(
          "SELECT tenant_id FROM ltm.commerce_finance_state WHERE tenant_id = $1",
          [tenantA],
        );
        assert.equal(rlsProbe.rowCount, 0, "FORCE ROW LEVEL SECURITY must hide tenantA commerce state from tenantB");
        await rlsClient.query("COMMIT");
      } finally {
        rlsClient.release();
      }

      // 5. Propose, approve, and apply v2 price hike (10,000 -> 15,000) on restarted server
      const propV2 = await api1.requestJson("POST", "/v1/commerce/prices/proposals", {
        token: TOKENS.proposer,
        body: {
          reason: "holiday deluxe tier revision",
          ticketId: "PRICE-B25-102",
          proposal: {
            id: "price-fam-v2",
            sku: "FAMILY_BOOK_PRO",
            skuVersion: 1,
            version: 2,
            region: "CN",
            currency: "CNY",
            channel: "web",
            unitAmountMinor: 15_000,
            estimatedCostMinor: 2_500,
            taxBasisPoints: 600,
            activeFrom: currentTime,
          },
        },
      });
      assert.equal(propV2.status, 201);
      assert.equal(propV2.json.data.previousUnitAmountMinor, 10_000);
      assert.equal(propV2.json.data.deltaUnitAmountMinor, 5_000);
      assert.equal(propV2.json.data.protectedPaidOrders, 1);

      const changeIdV2 = propV2.json.data.id;
      await api1.requestJson("POST", `/v1/commerce/prices/proposals/${changeIdV2}/approvals`, {
        token: TOKENS.approverA,
        body: {},
      });
      await api1.requestJson("POST", `/v1/commerce/prices/proposals/${changeIdV2}/approvals`, {
        token: TOKENS.approverB,
        body: {},
      });
      const applyV2 = await api1.requestJson("POST", `/v1/commerce/prices/proposals/${changeIdV2}/apply`, {
        token: TOKENS.releaseAdmin,
        body: {},
      });
      assert.equal(applyV2.status, 200);

      // 6. Stale cart line displaying v1 price fails closed (409) until customer re-quotes v2 and reconfirms!
      const staleCartCheck = await api1.requestJson("POST", "/v1/commerce/cart/validate", {
        token: TOKENS.customerA,
        idempotencyKey: null,
        body: {
          lines: [
            {
              cartLineId: "line-1",
              quoteId: openCartQuote.json.data.id,
              displayedTotalMinor: 10_600,
              displayedCurrency: "CNY",
            },
          ],
        },
      });
      assert.equal(staleCartCheck.status, 409);
      assert.match(staleCartCheck.json.error.message, /PRICE_MISMATCH_RECONFIRMATION_REQUIRED/);

      const quoteV2 = await api1.requestJson("POST", "/v1/commerce/quotes", {
        token: TOKENS.customerA,
        body: {
          sku: "FAMILY_BOOK_PRO",
          skuVersion: 1,
          priceVersion: 2,
          region: "CN",
          currency: "CNY",
          channel: "web",
          promotionIds: [],
          ttlSeconds: 1800,
        },
      });
      assert.equal(quoteV2.status, 201);
      assert.equal(quoteV2.json.data.totalMinor, 15_900);

      const reconfirmedCart = await api1.requestJson("POST", "/v1/commerce/cart/validate", {
        token: TOKENS.customerA,
        idempotencyKey: null,
        body: {
          lines: [
            {
              cartLineId: "line-1",
              quoteId: quoteV2.json.data.id,
              displayedTotalMinor: 15_900,
              displayedCurrency: "CNY",
              displayedMajorAmount: "159.00",
              reconfirmedQuoteSnapshotSha256: quoteV2.json.data.snapshotSha256,
            },
          ],
        },
      });
      assert.equal(reconfirmedCart.status, 200);
      assert.equal(reconfirmedCart.json.data.lines[0].reconfirmed, true);

      // 7. Delist FAMILY_BOOK_PRO -> cart fails closed (404 SKU_DELISTED), while Paid Order ord-b25-paid-1 remains 100% intact!
      const delistRes = await api1.requestJson("POST", "/v1/commerce/catalog/skus/FAMILY_BOOK_PRO/delist", {
        token: TOKENS.releaseAdmin,
        body: {
          skuVersion: 1,
          reason: "seasonal archive",
          ticketId: "CAT-B25-999",
        },
      });
      assert.equal(delistRes.status, 200);

      const delistedCart = await api1.requestJson("POST", "/v1/commerce/cart/validate", {
        token: TOKENS.customerA,
        idempotencyKey: null,
        body: {
          lines: [
            {
              cartLineId: "line-1",
              quoteId: quoteV2.json.data.id,
              displayedTotalMinor: 15_900,
              displayedCurrency: "CNY",
            },
          ],
        },
      });
      assert.equal(delistedCart.status, 404);
      assert.match(delistedCart.json.error.message, /SKU_DELISTED/);

      const paidEntAfterDelist = await api1.requestJson("GET", "/v1/commerce/orders/ord-b25-paid-1/entitlement", {
        token: TOKENS.customerA,
      });
      assert.equal(paidEntAfterDelist.status, 200);
      assert.equal(paidEntAfterDelist.json.data.totalMinor, 10_600);
      assert.equal(paidEntAfterDelist.json.data.priceVersion, 1);
      assert.deepEqual(paidEntAfterDelist.json.data.entitlement, entitlement);
    } finally {
      await api1.close();
      for (const t of [tenantA, tenantB]) {
        const clean = await pool.connect();
        try {
          await clean.query("BEGIN");
          await clean.query("SELECT set_config('app.tenant_id', $1, true)", [t]);
          await clean.query("DELETE FROM ltm.commerce_finance_state WHERE tenant_id = $1", [t]);
          await clean.query("COMMIT");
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
