import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B92DomainError } from "../dist/b92-partner-payout-engine.js";
import { B92PartnerPayoutService } from "../dist/b92-partner-payout-service.js";

const { Pool } = pg;

test("B92 PG17 FORCE RLS: cross-tenant statement isolation, tampered account block & duplicate payout prevention", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B92PartnerPayoutService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname IN ('b92_payout_statements', 'b92_payout_executions') ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 2);
  for (const r of rlsMeta.rows) {
    assert.equal(r.relrowsecurity, true);
    assert.equal(r.relforcerowsecurity, true);
  }

  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b92_payout_statements, b92_payout_executions TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B92PartnerPayoutService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b92_payout_executions, b92_payout_statements CASCADE;");
    await adminPool.end();
  });

  await svc.createApprovedStatement({
    tenantId: "tenant-a",
    statementId: "stmt-pg-1",
    partnerId: "partner-1",
    netPayableMinor: 50_000,
    accountDigestSha256: "acct-sha-verified",
  });

  assert.equal(await svc.getStatement("tenant-b", "stmt-pg-1"), null);

  // Tampered account digest rejected
  await assert.rejects(
    () =>
      svc.executePayout({
        tenantId: "tenant-a",
        statementId: "stmt-pg-1",
        idempotencyKey: "idem-pay-1",
        proposerActorId: "fin-1",
        secondApproverActorId: "fin-2",
        suppliedAccountDigestSha256: "acct-sha-attacker",
        accountVerified: true,
        changedAtMs: 0,
        coolingOffDurationMs: 1000,
        nowMs: 10_000,
      }),
    (err) => err instanceof B92DomainError && err.code === "B92_PAYOUT_ACCOUNT_TAMPERED_OR_UNVERIFIED",
  );

  // Valid payout succeeds
  const paid = await svc.executePayout({
    tenantId: "tenant-a",
    statementId: "stmt-pg-1",
    idempotencyKey: "idem-pay-1",
    proposerActorId: "fin-1",
    secondApproverActorId: "fin-2",
    suppliedAccountDigestSha256: "acct-sha-verified",
    accountVerified: true,
    changedAtMs: 0,
    coolingOffDurationMs: 1000,
    nowMs: 10_000,
  });
  assert.equal(paid.replayed, false);

  // Second payout with different idempotencyKey blocked
  await assert.rejects(
    () =>
      svc.executePayout({
        tenantId: "tenant-a",
        statementId: "stmt-pg-1",
        idempotencyKey: "idem-pay-2",
        proposerActorId: "fin-1",
        secondApproverActorId: "fin-2",
        suppliedAccountDigestSha256: "acct-sha-verified",
        accountVerified: true,
        changedAtMs: 0,
        coolingOffDurationMs: 1000,
        nowMs: 11_000,
      }),
    (err) => err instanceof B92DomainError && err.code === "B92_DUPLICATE_PAYOUT_FORBIDDEN",
  );
});
