import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B90DomainError } from "../dist/b90-revenue-recognition-engine.js";
import { B90RevenueRecognitionService } from "../dist/b90-revenue-recognition-service.js";

const { Pool } = pg;

test("B90 PG17 FORCE RLS: cross-tenant schedule isolation, append-only refund reversal & gift double-spend block", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B90RevenueRecognitionService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname IN ('b90_revrec_schedules', 'b90_gift_redemptions') ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 2);
  for (const r of rlsMeta.rows) {
    assert.equal(r.relrowsecurity, true);
    assert.equal(r.relforcerowsecurity, true);
  }

  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b90_revrec_schedules, b90_gift_redemptions TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B90RevenueRecognitionService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b90_gift_redemptions, b90_revrec_schedules CASCADE;");
    await adminPool.end();
  });

  await svc.createDeferredContract("tenant-a", "ctr-pg-1", 12_000);
  assert.equal(await svc.getSchedule("tenant-b", "ctr-pg-1"), null);

  await svc.recognizeMilestone("tenant-a", "ctr-pg-1", 5_000);
  const afterRefund = await svc.recordRefundReversal("tenant-a", "ctr-pg-1", 5_000, 5_000);
  assert.equal(afterRefund.length, 3);

  await svc.consumeGiftCodeOnce("tenant-a", "GIFT-2027-001", "u1", 3_000);
  await assert.rejects(
    () => svc.consumeGiftCodeOnce("tenant-a", "GIFT-2027-001", "u1", 3_000),
    (err) => err instanceof B90DomainError && err.code === "B90_DUPLICATE_GIFT_CONSUMPTION",
  );
});
