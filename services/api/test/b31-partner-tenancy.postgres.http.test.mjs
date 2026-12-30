import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { sha256 } from "@ltm/partner-channel-platform";
import { LifeTimeMachineRuntime } from "@ltm/core";
import { ProductionDomainRuntime, StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  partnerAdminA: "b31-pg-partner-admin-a-token-001",
  partnerAdminB: "b31-pg-partner-admin-b-token-002",
  platformOps: "b31-pg-platform-ops-token-000003",
};

test(
  "B31 production HTTP + PostgreSQL 17 FORCE RLS: 7-level hierarchy, forged tenant header rejection, tenant_id cache key isolation, cross-partner store transfer ban, white-label statutory disclosure lock, k-anonymity analytics, <=1h two-person platform grants, and ordered offboarding across restarts",
  {
    skip: connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated PostgreSQL 17 database" : false,
  },
  async () => {
    assert.ok(connectionString);
    const dir = mkdtempSync(join(tmpdir(), "ltm-b31-pg-http-"));
    const pool = new Pool({ connectionString, max: 4, application_name: "ltm-b31-pg-http-test" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });
    const runtime = new LifeTimeMachineRuntime({
      databasePath: join(dir, "core.sqlite"),
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
      allowLegacyConsentPolicy: true,
    });

    const tenantA = `tenant-b31-partner-a-${randomUUID()}`;
    const tenantB = `tenant-b31-partner-b-${randomUUID()}`;
    const platformTenant = `tenant-b31-platform-${randomUUID()}`;
    const nowIso = "2026-08-30T15:00:00.000Z";
    const clock = () => new Date(nowIso);

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.partnerAdminA,
        actorId: "partner-admin-a",
        tenantId: tenantA,
        roles: ["partner_admin"],
        permissions: ["partner.tenant.manage"],
        allowedPurposes: ["partner_control", "product_operation"],
      },
      {
        token: TOKENS.partnerAdminB,
        actorId: "partner-admin-b",
        tenantId: tenantB,
        roles: ["partner_admin"],
        permissions: ["partner.tenant.manage"],
        allowedPurposes: ["partner_control", "product_operation"],
      },
      {
        token: TOKENS.platformOps,
        actorId: "platform-operator-1",
        tenantId: platformTenant,
        roles: ["platform_admin"],
        allowedPurposes: ["partner_control", "platform_architecture"],
        stepUp: true,
      },
    ]);

    const startServer = () => {
      const srv = createApiServer({
        runtime,
        authenticator,
        capabilityRegistry: createCapabilityRegistry(),
        domainRuntime,
        staticDirectory: null,
        allowSandboxStepUpHeader: true,
        appEnvironment: "test",
        clock,
      });
      return srv;
    };

    let server = startServer();
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    let baseUrl = `http://127.0.0.1:${server.address().port}`;

    async function callApi(method, path, { token, body, purpose = "partner_control", extraHeaders = {} } = {}) {
      const headers = {
        "x-purpose": purpose,
        ...extraHeaders,
      };
      if (token !== undefined) headers.authorization = `Bearer ${token}`;
      if (method === "POST") headers["idempotency-key"] = `idem-${randomUUID()}`;
      if (body !== undefined) headers["content-type"] = "application/json";
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const json = await res.json();
      return { status: res.status, json };
    }

    try {
      // 1. Negative Case: 伪造 tenant header (`x-tenant-id`, `x-partner-id`, `x-partner-tenant-id`) -> 403!
      for (const forgedHeader of ["x-tenant-id", "x-partner-id", "x-partner-tenant-id"]) {
        const forged = await callApi("GET", "/v1/partners/tenants/policies", {
          token: TOKENS.partnerAdminA,
          extraHeaders: { [forgedHeader]: tenantB },
        });
        assert.equal(forged.status, 403, `forged header ${forgedHeader} must fail closed`);
      }

      // 2. B31-R03 + Constraint #1: White-label cannot hide statutory AI / privacy / vendor disclosures
      const hiddenAiPolicy = await callApi("POST", "/v1/partners/tenants/policies", {
        token: TOKENS.partnerAdminA,
        body: {
          version: 1,
          regions: ["CN"],
          products: ["studio_portrait_4k"],
          retentionDays: 30,
          brands: ["AlphaPhoto"],
          models: ["seedream-v2"],
          budgetMinor: 300_000,
          sharingAllowed: true,
          exportAllowed: true,
          humanReviewRequired: true,
          participantConsentRequired: true,
          childSafetyRequired: true,
          aiLabelRequired: true,
          whiteLabel: { customBrandName: "Alpha WhiteLabel", hideAiDisclosure: true },
        },
      });
      assert.equal(hiddenAiPolicy.status, 403);
      assert.match(hiddenAiPolicy.json.error.message, /WHITE_LABEL_STATUTORY_DISCLOSURE_LOCKED/);

      // Publish valid policies for Partner A and Partner B (persisted to PostgreSQL ltm.partner_settlement_state)
      for (const [tok, brand] of [
        [TOKENS.partnerAdminA, "AlphaPhoto"],
        [TOKENS.partnerAdminB, "BetaGifts"],
      ]) {
        const pub = await callApi("POST", "/v1/partners/tenants/policies", {
          token: tok,
          body: {
            version: 1,
            regions: ["CN", "HK"],
            products: ["studio_portrait_4k", "memorial_book"],
            retentionDays: 30,
            brands: [brand],
            models: ["seedream-v2"],
            budgetMinor: 300_000,
            sharingAllowed: true,
            exportAllowed: true,
            humanReviewRequired: true,
            participantConsentRequired: true,
            childSafetyRequired: true,
            aiLabelRequired: true,
            whiteLabel: { customBrandName: `${brand} Custom`, hideAiDisclosure: false },
          },
        });
        assert.equal(pub.status, 201);
        assert.equal(pub.json.data.statutoryDisclosures.illustrativeAiLabelVisible, true);
        assert.equal(pub.json.data.statutoryDisclosures.privacyPolicyVisible, true);
        assert.equal(pub.json.data.statutoryDisclosures.vendorSubprocessorDisclosureVisible, true);
      }

      // 3. B31-R01: Create all 7 organization hierarchy levels for Partner A + root/brand for Partner B
      for (const node of [
        { id: "partner-a", kind: "partner", roles: ["partner_admin"], dataDomains: ["orders", "captures", "kiosk"] },
        { id: "brand-a1", kind: "brand", parentId: "partner-a", roles: ["brand_lead"], dataDomains: ["orders", "captures", "kiosk"] },
        { id: "store-a1", kind: "store", parentId: "brand-a1", roles: ["studio_operator"], dataDomains: ["orders", "captures", "kiosk"] },
        { id: "team-a1", kind: "team", parentId: "store-a1", roles: ["photo_team"], dataDomains: ["captures"] },
        { id: "emp-a1", kind: "employee", parentId: "team-a1", roles: ["partner_employee"], dataDomains: ["captures"] },
        { id: "svc-a1", kind: "service_account", parentId: "store-a1", roles: ["service_account"], dataDomains: ["orders"] },
        { id: "kiosk-a1", kind: "device", parentId: "store-a1", roles: ["kiosk_terminal"], dataDomains: ["kiosk"] },
      ]) {
        const res = await callApi("POST", "/v1/partners/tenants/nodes", {
          token: TOKENS.partnerAdminA,
          body: node,
        });
        assert.equal(res.status, 201, `failed creating ${node.kind}: ${JSON.stringify(res.json)}`);
      }

      for (const node of [
        { id: "partner-b", kind: "partner", roles: ["partner_admin"], dataDomains: ["orders", "captures"] },
        { id: "brand-b1", kind: "brand", parentId: "partner-b", roles: ["brand_lead"], dataDomains: ["orders", "captures"] },
      ]) {
        const res = await callApi("POST", "/v1/partners/tenants/nodes", {
          token: TOKENS.partnerAdminB,
          body: node,
        });
        assert.equal(res.status, 201);
      }

      // Negative Case: 门店被转移到另一伙伴 -> rejected 403 CROSS_PARTNER_STORE_TRANSFER_FORBIDDEN!
      const crossPartnerTransfer = await callApi("POST", "/v1/partners/tenants/nodes/store-a1/reparent", {
        token: TOKENS.partnerAdminA,
        body: { newParentId: "brand-b1", targetTenantId: tenantB },
      });
      assert.equal(crossPartnerTransfer.status, 403);
      assert.match(crossPartnerTransfer.json.error.message, /CROSS_PARTNER_STORE_TRANSFER_FORBIDDEN/);

      // 4. Restart API server to prove PostgreSQL 17 persistence (zero in-memory dependency)!
      server.close();
      await once(server, "close");
      server = startServer();
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      baseUrl = `http://127.0.0.1:${server.address().port}`;

      const authAfterRestart = await callApi("POST", "/v1/partners/tenants/nodes/kiosk-a1/authorize", {
        token: TOKENS.partnerAdminA,
        body: { role: "kiosk_terminal", dataDomain: "kiosk" },
      });
      assert.equal(authAfterRestart.status, 200);
      assert.equal(authAfterRestart.json.data.id, "kiosk-a1");

      // 5. B31-R02 + Negative Case: 缓存键遗漏 tenant_id
      const mintedKeys = await callApi("POST", "/v1/partners/tenants/isolation-keys/validate", {
        token: TOKENS.partnerAdminA,
        body: { resourceId: "album-2026-001" },
      });
      assert.equal(mintedKeys.status, 200);
      const validKeys = mintedKeys.json.data.keys;
      assert.equal(validKeys.cacheKey, `tenant:${tenantA}:album-2026-001`);

      const missingTenantCacheKey = await callApi("POST", "/v1/partners/tenants/isolation-keys/validate", {
        token: TOKENS.partnerAdminA,
        body: {
          candidateKeys: {
            ...validKeys,
            cacheKey: "album-2026-001",
          },
        },
      });
      assert.equal(missingTenantCacheKey.status, 403);
      assert.match(missingTenantCacheKey.json.error.message, /TENANT_KEY_ISOLATION_VIOLATION/);

      // 6. B31-R04 & Constraint #2/#3: Settlement isolation, cross-partner search ban, <=1h two-person grant, and k-anonymity
      const platformSettlementBlocked = await callApi("POST", "/v1/partners/tenants/settlement-access", {
        token: TOKENS.partnerAdminA,
        body: { scope: "platform_internal_ledger" },
      });
      assert.equal(platformSettlementBlocked.status, 403);
      assert.match(platformSettlementBlocked.json.error.message, /PARTNER_PLATFORM_SETTLEMENT_FORBIDDEN/);

      const otherPartnerSettlementBlocked = await callApi("POST", "/v1/partners/tenants/settlement-access", {
        token: TOKENS.partnerAdminA,
        body: { targetTenantId: tenantB, scope: "partner_settlement" },
      });
      assert.equal(otherPartnerSettlementBlocked.status, 403);
      assert.match(otherPartnerSettlementBlocked.json.error.message, /CROSS_TENANT_SETTLEMENT_FORBIDDEN/);

      const regAssetB = await callApi("POST", "/v1/partners/tenants/customer-assets", {
        token: TOKENS.partnerAdminB,
        body: { partnerId: "partner-b", assetId: "asset-b-secret-01", customerPseudonym: "cust_beta_vip" },
      });
      assert.equal(regAssetB.status, 201);

      const crossSearchBlocked = await callApi("POST", "/v1/partners/tenants/customer-assets/search", {
        token: TOKENS.partnerAdminA,
        body: { targetTenantId: tenantB, query: "cust_beta" },
      });
      assert.equal(crossSearchBlocked.status, 403);
      assert.match(crossSearchBlocked.json.error.message, /CROSS_PARTNER_SEARCH_FORBIDDEN/);

      // Platform operator issues <=1h two-person audited grant for tenantB
      const grantRes = await callApi("POST", "/v1/partners/tenants/cross-tenant-grants", {
        token: TOKENS.platformOps,
        body: {
          targetTenantId: tenantB,
          ticketId: "OPS-B31-701",
          reason: "investigate partner asset delivery SLA ticket",
          expiresAt: "2026-08-30T15:40:00.000Z",
          approvedBy: "security-reviewer-2",
        },
      });
      assert.equal(grantRes.status, 201);

      const grantedSearch = await callApi("POST", "/v1/partners/tenants/customer-assets/search", {
        token: TOKENS.platformOps,
        body: { targetTenantId: tenantB, query: "cust_beta", grantId: grantRes.json.data.id },
      });
      assert.equal(grantedSearch.status, 200);
      assert.equal(grantedSearch.json.data.results.length, 1);
      assert.equal(grantedSearch.json.data.auditCount, 2);

      // Small-sample k-anonymity analytics aggregation
      const analyticsRes = await callApi("POST", "/v1/partners/tenants/analytics/aggregate", {
        token: TOKENS.partnerAdminA,
        body: {
          minimumCohortSize: 10,
          cohorts: [
            { dimensionKey: "small-cohort-3", distinctParticipantIds: ["p1", "p2", "p3"], metricTotal: 9000 },
            {
              dimensionKey: "large-cohort-10",
              distinctParticipantIds: ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10"],
              metricTotal: 50_000,
            },
          ],
        },
      });
      assert.equal(analyticsRes.status, 200);
      assert.equal(analyticsRes.json.data.cohorts[0].suppressedForKAnonymity, true);
      assert.equal(analyticsRes.json.data.cohorts[0].metricTotal, null);
      assert.equal(analyticsRes.json.data.cohorts[1].suppressedForKAnonymity, false);
      assert.equal(analyticsRes.json.data.cohorts[1].metricTotal, 50_000);

      // 7. B31-R05: Ordered tenant offboarding (begin -> export -> revoke_keys -> drain_orders -> delete)
      for (const stepBody of [
        { action: "begin" },
        { action: "export", receiptSha256: sha256("b31-export-archive") },
        { action: "revoke_keys" },
      ]) {
        const stepRes = await callApi("POST", "/v1/partners/tenants/offboarding", {
          token: TOKENS.partnerAdminA,
          body: stepBody,
        });
        assert.equal(stepRes.status, 200);
      }

      // Immediately after revoke_keys, kiosk-a1 authorization fails closed (403)!
      const revokedAuth = await callApi("POST", "/v1/partners/tenants/nodes/kiosk-a1/authorize", {
        token: TOKENS.partnerAdminA,
        body: { role: "kiosk_terminal", dataDomain: "kiosk" },
      });
      assert.equal(revokedAuth.status, 403);
      assert.match(revokedAuth.json.error.message, /TENANT_OFFBOARDING_KEYS_REVOKED/);

      for (const stepBody of [
        { action: "drain_orders", inFlightDisposition: "fulfill-paid-refund-unstarted" },
        { action: "delete", receiptSha256: sha256("b31-contractual-deletion") },
      ]) {
        const stepRes = await callApi("POST", "/v1/partners/tenants/offboarding", {
          token: TOKENS.partnerAdminA,
          body: stepBody,
        });
        assert.equal(stepRes.status, 200);
      }

      // 8. Direct PostgreSQL 17 FORCE ROW LEVEL SECURITY verification on ltm.partner_settlement_state
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("SELECT set_config('app.partner_id', $1, true)", [tenantA]);
        const ownRow = await client.query(
          "SELECT partner_id, version, state->'tenancyControlPlane'->'offboarding'->>'state' AS exit_state FROM ltm.partner_settlement_state WHERE partner_id = $1",
          [tenantA],
        );
        assert.equal(ownRow.rowCount, 1);
        assert.equal(ownRow.rows[0].exit_state, "completed");
        await client.query("COMMIT");

        await client.query("BEGIN");
        await client.query("SELECT set_config('app.partner_id', $1, true)", [tenantB]);
        const crossRow = await client.query(
          "SELECT count(*)::int AS c FROM ltm.partner_settlement_state WHERE partner_id = $1",
          [tenantA],
        );
        assert.equal(crossRow.rows[0].c, 0, "FORCE RLS on ltm.partner_settlement_state must hide tenantA from tenantB");
        await client.query("COMMIT");
      } finally {
        client.release();
      }
    } finally {
      server.close();
      await once(server, "close");
      for (const p of [tenantA, tenantB, platformTenant]) {
        const clean = await pool.connect();
        try {
          await clean.query("BEGIN");
          await clean.query("SELECT set_config('app.partner_id', $1, true)", [p]);
          await clean.query("DELETE FROM ltm.partner_settlement_state WHERE partner_id = $1", [p]);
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
