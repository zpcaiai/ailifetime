import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B36GiftMemorialService } from "../dist/b36-gift-memorial-retail-service.js";

const { Pool } = pg;

test("B36 PG17 FORCE RLS: unbound gift creation, cross-tenant isolation & recipient decline state", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B36GiftMemorialService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname = 'b36_gift_orders'
  `);
  assert.equal(rlsMeta.rows.length, 1);
  assert.equal(rlsMeta.rows[0].relrowsecurity, true);
  assert.equal(rlsMeta.rows[0].relforcerowsecurity, true);

  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b36_gift_orders TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B36GiftMemorialService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b36_gift_orders CASCADE;");
    await adminPool.end();
  });

  await svc.createUnboundGift({
    tenantId: "tenant-a",
    giftOrderId: "gift-pg-1",
    giverActorId: "giver-1",
    occasion: "retirement",
    anonymousPackaging: true,
    giverUploadsThirdPartyOrExPartnerPhoto: false,
    recipientEmailOptInMarketingByDefault: false,
  });

  assert.equal(await svc.getGiftOrder("tenant-b", "gift-pg-1"), null);
  assert.ok(await svc.getGiftOrder("tenant-a", "gift-pg-1"));

  const declined = await svc.claimOrDeclineGift({
    tenantId: "tenant-a",
    giftOrderId: "gift-pg-1",
    decision: "decline",
    participantConsented: false,
  });
  assert.equal(declined.nextState, "declined_refundable_to_giver");
});
