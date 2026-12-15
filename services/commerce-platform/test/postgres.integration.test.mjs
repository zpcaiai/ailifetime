import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { Pool } from "pg";
import { CatalogPricingService, PostgresCommerceFinanceRepository } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const databaseRequired = connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated disposable database" : false;
const now = () => new Date("2026-08-29T09:00:00.000Z");

function addCatalogAudit(catalog, tenantId, sku, ticketId) {
  catalog.publishSku({
    sku, version: 1, tenantId, kind: "print", title: sku, activeFrom: now().toISOString(),
    entitlement: {
      ageNodes: 1, participants: 1, resolution: "hd", redoCount: 0,
      retentionDays: 30, exportAllowed: true, printAllowed: true, supportTier: "standard",
    },
  });
  catalog.delistSku({ tenantId, sku, skuVersion: 1, actorId: "catalog-admin", reason: "season ended", ticketId });
}

test("B25 PostgreSQL stores audit events under their own tenant and restores tenants independently", { skip: databaseRequired }, async (t) => {
  const pool = new Pool({ connectionString });
  t.after(() => pool.end());
  const repository = new PostgresCommerceFinanceRepository(pool);
  const tenantA = `catalog-a-${randomUUID()}`;
  const tenantB = `catalog-b-${randomUUID()}`;
  const catalog = new CatalogPricingService(now);
  addCatalogAudit(catalog, tenantA, "BOOK_A", "TICKET-A");
  addCatalogAudit(catalog, tenantB, "BOOK_B", "TICKET-B");
  await catalog.persistToRepository(repository, tenantA);
  await catalog.persistToRepository(repository, tenantB);

  const unscoped = await pool.query(
    "SELECT COUNT(*)::int AS count FROM ltm.commerce_finance_state WHERE tenant_id IN ($1, $2)",
    [tenantA, tenantB],
  );
  assert.equal(unscoped.rows[0].count, 0);
  for (const [tenantId, ticketId] of [[tenantA, "TICKET-A"], [tenantB, "TICKET-B"]]) {
    const tickets = await repository.read(tenantId, (state) => state.catalogState.audit.map((entry) => entry.ticketId));
    assert.deepEqual(tickets, [ticketId]);
  }

  const restarted = new CatalogPricingService(now);
  await restarted.hydrateFromRepository(repository, tenantA);
  await restarted.hydrateFromRepository(repository, tenantB);
  assert.deepEqual(restarted.audit().map((entry) => entry.ticketId), ["TICKET-A", "TICKET-B"]);
});

test("B25 PostgreSQL rejects a stale catalog snapshot and retains the committed write", { skip: databaseRequired }, async (t) => {
  const pool = new Pool({ connectionString });
  t.after(() => pool.end());
  const repository = new PostgresCommerceFinanceRepository(pool);
  const tenantId = `catalog-cas-${randomUUID()}`;
  const seed = new CatalogPricingService(now);
  addCatalogAudit(seed, tenantId, "BOOK_ORIGINAL", "ORIGINAL");
  await seed.persistToRepository(repository, tenantId);

  const winner = new CatalogPricingService(now);
  const stale = new CatalogPricingService(now);
  await Promise.all([winner.hydrateFromRepository(repository, tenantId), stale.hydrateFromRepository(repository, tenantId)]);
  addCatalogAudit(winner, tenantId, "BOOK_WINNER", "WINNER");
  addCatalogAudit(stale, tenantId, "BOOK_STALE", "STALE");
  await winner.persistToRepository(repository, tenantId);
  await assert.rejects(() => stale.persistToRepository(repository, tenantId), { code: "CONFLICT" });
  await winner.persistToRepository(repository, tenantId);
  await stale.hydrateFromRepository(repository, tenantId);
  assert.deepEqual(stale.exportTenantState(tenantId).skus.map(({ sku }) => sku), ["BOOK_ORIGINAL", "BOOK_WINNER"]);
  addCatalogAudit(stale, tenantId, "BOOK_RETRY", "RETRY");
  await stale.persistToRepository(repository, tenantId);

  const restarted = new CatalogPricingService(now);
  await restarted.hydrateFromRepository(repository, tenantId);
  assert.deepEqual(restarted.audit().map((entry) => entry.ticketId), ["ORIGINAL", "WINNER", "RETRY"]);
});
