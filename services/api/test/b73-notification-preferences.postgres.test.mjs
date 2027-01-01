import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B73DomainError } from "../dist/b73-notification-preferences-engine.js";
import { B73NotificationPreferenceService } from "../dist/b73-notification-preferences-service.js";

const { Pool } = pg;

test("B73 PG17 FORCE RLS: realtime eligibility, cross-tenant isolation & account-merge unsubscribe preservation", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B73NotificationPreferenceService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname = 'b73_notification_preferences'
  `);
  assert.equal(rlsMeta.rows.length, 1);
  assert.equal(rlsMeta.rows[0].relrowsecurity, true);
  assert.equal(rlsMeta.rows[0].relforcerowsecurity, true);

  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b73_notification_preferences TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B73NotificationPreferenceService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b73_notification_preferences CASCADE;");
    await adminPool.end();
  });

  const basePref = {
    globalUnsubscribed: false,
    unsubscribedPurposes: [],
    unsubscribedChannels: [],
    marketingOptInExplicit: true,
    isMinor: false,
    quietHoursStart: 22,
    quietHoursEnd: 8,
    dailyCap: 5,
    sentLast24h: 0,
    contactIsolatedOrDeleted: false,
  };
  await svc.savePreferences("tenant-a", "u-primary", basePref);
  await svc.savePreferences("tenant-a", "u-secondary", {
    ...basePref,
    unsubscribedPurposes: ["marketing"],
    marketingOptInExplicit: false,
  });

  // Cross-tenant RLS isolation
  await assert.rejects(
    () =>
      svc.checkSendEligibility({
        tenantId: "tenant-b",
        actorId: "u-primary",
        purpose: "marketing",
        channel: "email",
        utcTimestampMs: Date.parse("2027-01-01T04:00:00.000Z"),
        recipientUtcOffsetMinutes: 540,
      }),
    (err) => err instanceof B73DomainError && err.code === "B73_PREFERENCES_NOT_FOUND",
  );

  // Merge preserves marketing unsubscribe on primary and isolates secondary contact point
  await svc.mergeAccounts("tenant-a", "u-primary", "u-secondary");
  await assert.rejects(
    () =>
      svc.checkSendEligibility({
        tenantId: "tenant-a",
        actorId: "u-primary",
        purpose: "marketing",
        channel: "email",
        utcTimestampMs: Date.parse("2027-01-01T04:00:00.000Z"),
        recipientUtcOffsetMinutes: 540,
      }),
    (err) => err instanceof B73DomainError && err.code === "B73_MARKETING_CONSENT_REQUIRED",
  );
  await assert.rejects(
    () =>
      svc.checkSendEligibility({
        tenantId: "tenant-a",
        actorId: "u-secondary",
        purpose: "transactional",
        channel: "email",
        utcTimestampMs: Date.parse("2027-01-01T04:00:00.000Z"),
        recipientUtcOffsetMinutes: 540,
      }),
    (err) => err instanceof B73DomainError && err.code === "B73_CONTACT_ISOLATED",
  );
});
