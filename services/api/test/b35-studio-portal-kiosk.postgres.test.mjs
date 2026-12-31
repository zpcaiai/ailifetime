import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B35DomainError } from "../dist/b35-studio-portal-kiosk-engine.js";
import { B35StudioPortalKioskService } from "../dist/b35-studio-portal-kiosk-service.js";

const { Pool } = pg;

test("B35 PG17 FORCE RLS: session intake, cross-tenant isolation, staff confirmation block & config guard", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B35StudioPortalKioskService(adminPool, "b35-pg17-secret");
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname IN ('b35_studio_sessions', 'b35_studio_configs') ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 2);
  for (const r of rlsMeta.rows) {
    assert.equal(r.relrowsecurity, true);
    assert.equal(r.relforcerowsecurity, true);
  }
  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b35_studio_sessions, b35_studio_configs TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B35StudioPortalKioskService(rlsPool, "b35-pg17-secret");
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b35_studio_configs, b35_studio_sessions CASCADE;");
    await adminPool.end();
  });

  const nowMs = Date.parse("2026-12-31T12:00:00.000Z");
  const expiresAtMs = nowMs + 3600_000;
  const created = await svc.createSession({
    sessionId: "sess-pg-1",
    tenantId: "tenant-a",
    studioId: "studio-a",
    customerActorId: "cust-1",
    photographerActorId: "photo-1",
    uploadedCustomerId: "cust-1",
    participants: [{ participantId: "p1", isAdult: true, consented: true, purpose: "studio_session" }],
    staffRequestsRawDownloadToPersonalDevice: false,
    templateIds: ["tpl-1"],
    expiresAtMs,
  });
  assert.equal(created.sessionId, "sess-pg-1");

  // Cross-tenant RLS isolation
  assert.equal(await svc.getSession("tenant-b", "sess-pg-1"), null);
  assert.ok(await svc.getSession("tenant-a", "sess-pg-1"));

  // Photographer blocked from confirming on behalf of adult customer
  await assert.rejects(
    () =>
      svc.submitCustomerApproval({
        tenantId: "tenant-a",
        sessionId: "sess-pg-1",
        actingActorId: "photo-1",
        actingRole: "photographer",
        action: "approve",
        approvalTokenHex: created.approvalTokenHex,
        expectedExpiresAtMs: expiresAtMs,
        nowMs,
      }),
    (err) => err instanceof B35DomainError && err.code === "B35_STAFF_CONFIRMATION_FORBIDDEN",
  );

  // Customer succeeds
  const approved = await svc.submitCustomerApproval({
    tenantId: "tenant-a",
    sessionId: "sess-pg-1",
    actingActorId: "cust-1",
    actingRole: "customer",
    action: "approve",
    approvalTokenHex: created.approvalTokenHex,
    expectedExpiresAtMs: expiresAtMs,
    nowMs,
  });
  assert.equal(approved.accepted, true);
  assert.equal(approved.status, "action:approve");
});
