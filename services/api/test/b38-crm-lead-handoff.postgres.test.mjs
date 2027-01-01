import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B38DomainError } from "../dist/b38-crm-lead-handoff-engine.js";
import { B38CrmLeadHandoffService } from "../dist/b38-crm-lead-handoff-service.js";

const { Pool } = pg;

test("B38 PG17 FORCE RLS: idempotent CRM handoff, cross-tenant isolation, channel guard & withdrawal suppression", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B38CrmLeadHandoffService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname = 'b38_crm_leads'
  `);
  assert.equal(rlsMeta.rows.length, 1);
  assert.equal(rlsMeta.rows[0].relrowsecurity, true);
  assert.equal(rlsMeta.rows[0].relforcerowsecurity, true);

  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b38_crm_leads TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B38CrmLeadHandoffService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b38_crm_leads CASCADE;");
    await adminPool.end();
  });

  const base = {
    tenantId: "tenant-a",
    leadId: "lead-pg-1",
    partnerId: "partner-ins-1",
    idempotencyKey: "idem-crm-1",
    name: "Sato",
    contact: "sato@example.com",
    selectedTopic: "pension_education",
    sourceSessionId: "sess-1",
    ctaWasStandaloneAndUnprechecked: true,
    serviceConsentBundledWithMarketing: false,
    hasCrisisOrVulnerabilitySignal: false,
    disclosedPurpose: "followup_email",
    consentedChannels: ["email"],
    expiresAtMs: 2_000_000,
    nowMs: 1_000_000,
  };
  const first = await svc.submitLeadHandoff(base);
  assert.equal(first.replayed, false);

  const dup = await svc.submitLeadHandoff({ ...base, leadId: "lead-pg-dup" });
  assert.equal(dup.replayed, true);
  assert.equal(dup.leadId, "lead-pg-1");

  // Cross-tenant RLS isolation
  await assert.rejects(
    () => svc.checkContactAttempt("tenant-b", "lead-pg-1", "email", 1_100_000),
    (err) => err instanceof B38DomainError && err.code === "B38_LEAD_NOT_FOUND",
  );

  // Email allowed, phone blocked
  assert.equal((await svc.checkContactAttempt("tenant-a", "lead-pg-1", "email", 1_100_000)).allowed, true);
  await assert.rejects(
    () => svc.checkContactAttempt("tenant-a", "lead-pg-1", "phone", 1_100_000),
    (err) => err instanceof B38DomainError && err.code === "B38_CHANNEL_NOT_CONSENTED",
  );

  // Withdrawal blocks future contact even if partner fails to sync unsubscribe
  await svc.withdrawLead("tenant-a", "lead-pg-1");
  await assert.rejects(
    () => svc.checkContactAttempt("tenant-a", "lead-pg-1", "email", 1_200_000),
    (err) => err instanceof B38DomainError && err.code === "B38_SUPPRESSED_CONTACT_BLOCKED",
  );
});
