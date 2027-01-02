import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B88DomainError, computeB88Sha256 } from "../dist/b88-reconciliation-engine.js";
import { B88ReconciliationService } from "../dist/b88-reconciliation-service.js";

const { Pool } = pg;

test("B88 PG17 FORCE RLS: idempotent import, cross-tenant isolation, matching & silent write-off block", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B88ReconciliationService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname IN ('b88_statements', 'b88_reconciliation_cases') ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 2);
  for (const r of rlsMeta.rows) {
    assert.equal(r.relrowsecurity, true);
    assert.equal(r.relforcerowsecurity, true);
  }
  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b88_statements, b88_reconciliation_cases TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B88ReconciliationService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b88_reconciliation_cases, b88_statements CASCADE;");
    await adminPool.end();
  });

  const payload = "tx-pg-1,5000,USD\ntx-pg-2,3000,USD";
  const hash = computeB88Sha256(payload);
  await svc.importStatement({
    statementId: "st-pg-1",
    tenantId: "tenant-a",
    source: "stripe",
    rawPayload: payload,
    declaredSha256: hash,
    rows: [
      { rowId: "r1", txId: "tx-pg-1", orderId: "o1", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
      { rowId: "r2", txId: "tx-pg-2", orderId: "o2", currency: "USD", amountMinor: 3000, feeMinor: 90, refundMinor: 0, timestampMs: 1000 },
    ],
  });

  // Cross-tenant RLS isolation
  assert.equal(await svc.getStatement("tenant-b", "st-pg-1"), null);
  assert.ok(await svc.getStatement("tenant-a", "st-pg-1"));

  // Duplicate file hash rejected
  await assert.rejects(
    () =>
      svc.importStatement({
        statementId: "st-pg-dup",
        tenantId: "tenant-a",
        source: "stripe",
        rawPayload: payload,
        declaredSha256: hash,
        rows: [
          { rowId: "r1", txId: "tx-pg-1", orderId: "o1", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
        ],
      }),
    (err) => err instanceof B88DomainError && err.code === "B88_DUPLICATE_FILE_HASH",
  );

  // Reconcile produces 1 exact match and 1 fuzzy unknown case
  const rec = await svc.reconcileStatement("tenant-a", "st-pg-1", [
    { ledgerId: "l1", txId: "tx-pg-1", orderId: "o1", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
    { ledgerId: "l2", txId: "tx-pg-2-alt", orderId: "o2", currency: "USD", amountMinor: 3000, feeMinor: 90, refundMinor: 0, timestampMs: 1000 },
  ]);
  assert.equal(rec.matched.length, 1);
  assert.equal(rec.cases.length, 1);
  assert.equal(rec.cases[0].varianceType, "unknown");

  // Silent write-off rejected
  await assert.rejects(
    () => svc.resolveCase("tenant-a", rec.cases[0].caseId, ""),
    (err) => err instanceof B88DomainError && err.code === "B88_SILENT_WRITE_OFF_FORBIDDEN",
  );

  // Explicit resolution succeeds
  const resolved = await svc.resolveCase("tenant-a", rec.cases[0].caseId, "Matched with alt processor ref tx-pg-2-alt");
  assert.equal(resolved.resolved, true);
});
