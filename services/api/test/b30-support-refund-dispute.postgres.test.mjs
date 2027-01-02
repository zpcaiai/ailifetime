import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B30DomainError } from "../dist/b30-support-refund-dispute-engine.js";
import { B30SupportRefundDisputeService } from "../dist/b30-support-refund-dispute-service.js";

const { Pool } = pg;

test("B30 PG17 FORCE RLS: cross-tenant case isolation, audited media unlock & 2-person high-value refund", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B30SupportRefundDisputeService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname IN ('b30_support_cases', 'b30_support_audits') ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 2);
  for (const r of rlsMeta.rows) {
    assert.equal(r.relrowsecurity, true);
    assert.equal(r.relforcerowsecurity, true);
  }
  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b30_support_cases, b30_support_audits TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B30SupportRefundDisputeService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b30_support_audits, b30_support_cases CASCADE;");
    await adminPool.end();
  });

  await svc.openCase({
    tenantId: "tenant-a",
    caseId: "case-pg-1",
    customerActorId: "cust-1",
    assignedAgentId: "agent-1",
    issueType: "billing_dispute",
  });

  assert.equal(await svc.getCase("tenant-b", "case-pg-1"), null);
  assert.ok(await svc.getCase("tenant-a", "case-pg-1"));

  await assert.rejects(
    () =>
      svc.unlockMediaWithAudit({
        tenantId: "tenant-a",
        caseId: "case-pg-1",
        auditId: "aud-1",
        requestingAgentId: "agent-snooper",
        reason: "curious",
        customerRequestedSupport: true,
        isVipOrCelebrityAccount: true,
        nowMs: 1_000_000,
      }),
    (err) => err instanceof B30DomainError && err.code === "B30_UNAUTHORIZED_SNOOPING_FORBIDDEN",
  );

  const grant = await svc.unlockMediaWithAudit({
    tenantId: "tenant-a",
    caseId: "case-pg-1",
    auditId: "aud-2",
    requestingAgentId: "agent-1",
    reason: "Customer requested print defect inspection",
    customerRequestedSupport: true,
    isVipOrCelebrityAccount: false,
    nowMs: 1_000_000,
  });
  assert.equal(grant.unlocked, true);

  const remedy = await svc.applyRemedy({
    tenantId: "tenant-a",
    caseId: "case-pg-1",
    auditId: "aud-3",
    requestedActions: ["refund"],
    amountMinor: 20_000,
    proposerActorId: "agent-1",
    secondApproverActorId: "lead-2",
    b04ConsentActive: true,
    b17SafetyPassed: true,
  });
  assert.equal(remedy.twoPersonVerified, true);
});
