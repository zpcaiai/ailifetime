import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B39DomainError } from "../dist/b39-referral-affiliate-ugc-engine.js";
import { B39ReferralAffiliateUgcService } from "../dist/b39-referral-affiliate-ugc-service.js";

const { Pool } = pg;

test("B39 PG17 FORCE RLS: referral isolation, identity hiding, reward issuance & refund clawback", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B39ReferralAffiliateUgcService(adminPool, "b39-pg17-secret");
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname IN ('b39_referrals', 'b39_reward_ledger') ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 2);
  for (const r of rlsMeta.rows) {
    assert.equal(r.relrowsecurity, true);
    assert.equal(r.relforcerowsecurity, true);
  }
  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b39_referrals, b39_reward_ledger TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B39ReferralAffiliateUgcService(rlsPool, "b39-pg17-secret");
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b39_reward_ledger, b39_referrals CASCADE;");
    await adminPool.end();
  });

  const nowMs = Date.parse("2026-12-31T12:00:00.000Z");
  const expiresAtMs = nowMs + 86_400_000;
  const ref = await svc.createReferral({
    tenantId: "tenant-a",
    referralId: "ref-pg-1",
    referrerActorId: "usr-ref-1",
    expiresAtMs,
    workAuthorized: false,
  });

  // Cross-tenant RLS isolation
  await assert.rejects(
    () =>
      svc.resolveLanding({
        tenantId: "tenant-b",
        referralId: "ref-pg-1",
        tokenHex: ref.tokenHex,
        includeReferrerWork: false,
        nowMs,
      }),
    (err) => err instanceof B39DomainError && err.code === "B39_REFERRAL_NOT_FOUND",
  );

  // Identity hidden & unauthorized work hidden
  const view = await svc.resolveLanding({
    tenantId: "tenant-a",
    referralId: "ref-pg-1",
    tokenHex: ref.tokenHex,
    includeReferrerWork: true,
    nowMs,
  });
  assert.deepEqual(view, { allowed: true, exposeReferrerWork: false, exposeReferrerIdentity: false });

  // Issue reward -> refund clawback
  const issued = await svc.postRewardDecision("tenant-a", "ent-1", {
    rewardId: "rw-pg-1",
    orderId: "ord-pg-1",
    orderTotalCents: 20000,
    rewardBps: 1000,
    attributedAtMs: nowMs,
    orderCreatedAtMs: nowMs + 1000,
    attributionWindowMs: 86_400_000,
    orderRefunded: false,
    rewardAlreadyIssued: false,
  });
  assert.equal(issued.action, "issue");
  assert.equal(issued.deltaCents, 2000);

  const clawback = await svc.postRewardDecision("tenant-a", "ent-2", {
    rewardId: "rw-pg-1",
    orderId: "ord-pg-1",
    orderTotalCents: 20000,
    rewardBps: 1000,
    attributedAtMs: nowMs,
    orderCreatedAtMs: nowMs + 1000,
    attributionWindowMs: 86_400_000,
    orderRefunded: true,
    rewardAlreadyIssued: true,
  });
  assert.equal(clawback.action, "clawback");
  assert.equal(clawback.deltaCents, -2000);
});
