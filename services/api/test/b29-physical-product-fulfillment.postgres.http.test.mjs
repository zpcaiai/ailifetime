import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import test from "node:test";
import pg from "pg";

import { handleB29PhysicalProductFulfillmentRequest } from "../dist/b29-physical-product-fulfillment-api.js";
import {
  sha256Hex,
  signB29VendorWebhook,
} from "../dist/b29-physical-product-fulfillment-engine.js";
import { B29PhysicalProductFulfillmentService } from "../dist/b29-physical-product-fulfillment-service.js";

const { Pool } = pg;

const WEBHOOK_SECRET = "b29-pg-test-webhook-secret";
const ADDR_SECRET = "b29-pg-test-address-only-secret";
const MEDIA_SECRET = "b29-pg-test-media-only-secret";
const RECEIPT_SECRET = "b29-pg-test-vendor-receipt-secret";

test("B29 PG17 FORCE RLS + Live HTTP E2E: full lifecycle, tenant isolation, and abuse cases", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl, "LTM_TEST_POSTGRES_ADMIN_URL is required (run via run-pg-tap.py)");
  assert.ok(runtimeUrl, "LTM_TEST_POSTGRES_URL is required (run via run-pg-tap.py)");

  const pool = new Pool({ connectionString: adminUrl });
  const service = new B29PhysicalProductFulfillmentService(pool, {
    webhookSecret: WEBHOOK_SECRET,
    addressSigningSecret: ADDR_SECRET,
    mediaSigningSecret: MEDIA_SECRET,
    vendorReceiptSecret: RECEIPT_SECRET,
  });

  await service.ensureSchema();

  // Verify FORCE ROW LEVEL SECURITY flags in pg_class and grant DML to non-superuser runtime role
  const rlsMeta = await pool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class
    WHERE relname IN (
      'b29_fulfillment_orders',
      'b29_vendor_webhook_events',
      'b29_vendor_deletion_receipts',
      'b29_quality_resolutions'
    )
    ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 4);
  for (const row of rlsMeta.rows) {
    assert.equal(row.relrowsecurity, true, `${row.relname} must enable RLS`);
    assert.equal(row.relforcerowsecurity, true, `${row.relname} must enable FORCE RLS`);
  }

  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await pool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await pool.query(`
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      b29_fulfillment_orders,
      b29_vendor_webhook_events,
      b29_vendor_deletion_receipts,
      b29_quality_resolutions
    TO "${runtimeRole}";
  `);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const rlsService = new B29PhysicalProductFulfillmentService(rlsPool, {
    webhookSecret: WEBHOOK_SECRET,
    addressSigningSecret: ADDR_SECRET,
    mediaSigningSecret: MEDIA_SECRET,
    vendorReceiptSecret: RECEIPT_SECRET,
  });

  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString("utf8");
    const path = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
    const tenantId = String(req.headers["x-tenant-id"] ?? "");
    const actorId = String(req.headers["x-actor-id"] ?? "");
    const result = await handleB29PhysicalProductFulfillmentRequest({
      method: req.method ?? "GET",
      path,
      tenantId,
      actorId,
      service: rlsService,
      readBody: async () => (raw ? JSON.parse(raw) : {}),
    });
    const out = result ?? { status: 404, data: { code: "NOT_FOUND" }, headers: {} };
    res.writeHead(out.status, { "content-type": "application/json", ...out.headers });
    res.end(JSON.stringify(out.data));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  t.after(async () => {
    server.close();
    await rlsPool.end();
    await pool.query(
      "DROP TABLE IF EXISTS b29_quality_resolutions, b29_vendor_deletion_receipts, b29_vendor_webhook_events, b29_fulfillment_orders CASCADE;",
    );
    await pool.end();
  });

  const reqJson = async (method, path, tenantId, actorId, body) => {
    const resp = await fetch(`${baseUrl}${path}`, {
      method,
      headers: {
        "content-type": "application/json",
        "x-tenant-id": tenantId,
        "x-actor-id": actorId,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: resp.status, data: await resp.json(), headers: resp.headers };
  };

  const assetSha = sha256Hex("b29-live-asset-1");
  const addrSha = sha256Hex("b29-live-addr-1");
  const evSha = sha256Hex("b29-live-damage-evidence-1");

  // 1. Specs endpoint
  const specs = await reqJson("GET", "/v1/commerce/b29/specs", "tenant-a", "user-1");
  assert.equal(specs.status, 200);
  assert.equal(specs.data.specs.length, 5);
  assert.equal(specs.headers.get("cache-control"), "private, no-store, must-revalidate");

  // 2. Low-resolution preflight rejected with 422
  const badPre = await reqJson("POST", "/v1/commerce/b29/orders/preflight", "tenant-a", "user-1", {
    orderId: "ord-live-1",
    productKind: "photo-book",
    assetSha256: assetSha,
    addressDigestSha256: addrSha,
    quantity: 1,
    widthPx: 900,
    heightPx: 1200,
    bleedMm: 3,
    colorProfile: "CMYK-FOGRA39",
    fontsEmbedded: true,
    aiDisclosureIncluded: true,
  });
  assert.equal(badPre.status, 422);
  assert.ok(badPre.data.preflight.issues.includes("LOW_RESOLUTION"));

  // 3. Valid preflight passes (201)
  const goodPre = await reqJson("POST", "/v1/commerce/b29/orders/preflight", "tenant-a", "user-1", {
    orderId: "ord-live-1",
    productKind: "photo-book",
    assetSha256: assetSha,
    addressDigestSha256: addrSha,
    quantity: 1,
    widthPx: 2600,
    heightPx: 3500,
    bleedMm: 3,
    colorProfile: "CMYK-FOGRA39",
    fontsEmbedded: true,
    aiDisclosureIncluded: true,
    qrTargetUrl: "https://example.test/ephemeral/share?k=123",
    qrIsPermanentPublicFaceUrl: false,
    qrTtlSeconds: 3600 * 24,
  });
  assert.equal(goodPre.status, 201);
  assert.equal(goodPre.data.order.state, "preflight-passed");

  // 4. Cross-tenant RLS isolation: tenant-b cannot see tenant-a's order
  const crossGet = await reqJson("GET", "/v1/commerce/b29/orders/ord-live-1", "tenant-b", "user-2");
  assert.equal(crossGet.status, 404);

  // 5. Soft proof lock issues separate address & media envelopes
  const lockRes = await reqJson("POST", "/v1/commerce/b29/orders/ord-live-1/soft-proof", "tenant-a", "user-1", {
    vendorId: "vendor-print-1",
    slaHours: 48,
    irreversibleNoticeAcknowledged: true,
  });
  assert.equal(lockRes.status, 200);
  assert.equal(lockRes.data.order.state, "production-locked");
  assert.equal(lockRes.data.order.addressEnvelope.envelopeType, "shipping-address-only");
  assert.equal(lockRes.data.order.mediaEnvelope.envelopeType, "print-media-only");

  // 6. Vendor webhooks: in-production + idempotent replay + duplicate production rejected
  const prodEventBase = {
    eventId: "evt-live-1",
    vendorId: "vendor-print-1",
    orderId: "ord-live-1",
    tenantId: "tenant-a",
    nextState: "in-production",
    vendorProductionKey: "pkey-live-1",
    trackingNumber: null,
    occurredAtIso: "2026-12-31T12:10:00.000Z",
  };
  const prodSig = signB29VendorWebhook(prodEventBase, WEBHOOK_SECRET);
  const w1 = await reqJson("POST", "/v1/commerce/b29/webhooks/vendor", "tenant-a", "vendor-hook", {
    ...prodEventBase,
    signatureHex: prodSig,
  });
  assert.equal(w1.status, 200);
  assert.equal(w1.data.order.state, "in-production");
  assert.equal(w1.data.idempotentReplay, false);

  const wReplay = await reqJson("POST", "/v1/commerce/b29/webhooks/vendor", "tenant-a", "vendor-hook", {
    ...prodEventBase,
    signatureHex: prodSig,
  });
  assert.equal(wReplay.status, 200);
  assert.equal(wReplay.data.idempotentReplay, true);

  const dupProdBase = { ...prodEventBase, eventId: "evt-live-dup" };
  const dupSig = signB29VendorWebhook(dupProdBase, WEBHOOK_SECRET);
  const wDup = await reqJson("POST", "/v1/commerce/b29/webhooks/vendor", "tenant-a", "vendor-hook", {
    ...dupProdBase,
    signatureHex: dupSig,
  });
  assert.equal(wDup.status, 409);
  assert.equal(wDup.data.code, "B29_DUPLICATE_VENDOR_PRODUCTION");

  // 7. Mark damaged -> resolve with expired original asset requiring customer reupload
  const dmgBase = {
    ...prodEventBase,
    eventId: "evt-live-dmg",
    nextState: "damaged",
    vendorProductionKey: "pkey-live-dmg",
  };
  const dmgSig = signB29VendorWebhook(dmgBase, WEBHOOK_SECRET);
  const wDmg = await reqJson("POST", "/v1/commerce/b29/webhooks/vendor", "tenant-a", "vendor-hook", {
    ...dmgBase,
    signatureHex: dmgSig,
  });
  assert.equal(wDmg.status, 200);
  assert.equal(wDmg.data.order.state, "damaged");

  const qRes = await reqJson(
    "POST",
    "/v1/commerce/b29/orders/ord-live-1/quality-resolution",
    "tenant-a",
    "support-1",
    {
      evidenceSha256s: [evSha],
      originalAssetExpired: true,
      consentStillActive: true,
      requestedDecision: "reprint",
      faultParty: "vendor",
      orderUnitCostCents: 12000,
      shippingCostCents: 1500,
      partnerCommissionBps: 800,
    },
  );
  assert.equal(qRes.status, 200);
  assert.equal(qRes.data.resolution.requiresCustomerReupload, true);
  assert.equal(qRes.data.resolution.vendorPenaltyCents, 12000);
  assert.equal(qRes.data.order.state, "reprint-requested");

  // 8. Vendor deletion receipt HMAC verification
  const delPayload = [
    "rcpt-live-1",
    "ord-live-1",
    "tenant-a",
    "vendor-print-1",
    assetSha,
    addrSha,
    "2027-01-04T00:00:00.000Z",
  ].join("|");
  const delSig = createHmac("sha256", RECEIPT_SECRET).update(delPayload, "utf8").digest("hex");
  const dRes = await reqJson("POST", "/v1/commerce/b29/vendors/deletion-receipts", "tenant-a", "vendor-hook", {
    receiptId: "rcpt-live-1",
    orderId: "ord-live-1",
    vendorId: "vendor-print-1",
    assetSha256: assetSha,
    addressDigestSha256: addrSha,
    deletedAtIso: "2027-01-04T00:00:00.000Z",
    signatureHex: delSig,
  });
  assert.equal(dRes.status, 201);
  assert.equal(dRes.data.verified, true);
});
