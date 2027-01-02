import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B89InvoicingService } from "../dist/b89-invoicing-service.js";

const { Pool } = pg;

test("B89 PG17 FORCE RLS: isolated entity sequences, idempotent issuance, cross-tenant RLS & immutable credit note", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B89InvoicingService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname IN ('b89_tax_profiles', 'b89_invoice_sequences', 'b89_invoice_documents') ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 3);
  for (const r of rlsMeta.rows) {
    assert.equal(r.relrowsecurity, true);
    assert.equal(r.relforcerowsecurity, true);
  }
  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(
    `GRANT SELECT, INSERT, UPDATE, DELETE ON b89_tax_profiles, b89_invoice_sequences, b89_invoice_documents TO "${runtimeRole}";`,
  );

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B89InvoicingService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b89_invoice_documents, b89_invoice_sequences, b89_tax_profiles CASCADE;");
    await adminPool.end();
  });

  await svc.upsertTaxProfile({
    tenantId: "tenant-a",
    legalEntityId: "jp-kk",
    sellerName: "Ailifetime KK",
    sellerTaxId: "T1234567890123",
    sellerAddress: "Tokyo",
    sellerBankAccount: "MUFG-001",
    taxRateBps: 1000,
    productTaxClass: "digital_service",
    currency: "JPY",
    locale: "ja-JP",
    sequencePrefix: "INV",
    effectiveFromIso: "2027-01-01",
  });

  const issued = await svc.issueDocument({
    tenantId: "tenant-a",
    docId: "doc-pg-1",
    legalEntityId: "jp-kk",
    idempotencyKey: "idem-inv-1",
    documentType: "enterprise_invoice",
    currency: "JPY",
    amountMinor: 10000,
    taxMinor: 1000,
  });
  assert.equal(issued.replayed, false);
  assert.equal(issued.invoiceNumber, "INV-JP-KK-00000001");

  // Retry with same idempotencyKey returns original document without duplicate issuance
  const replayed = await svc.issueDocument({
    tenantId: "tenant-a",
    docId: "doc-pg-1-dup",
    legalEntityId: "jp-kk",
    idempotencyKey: "idem-inv-1",
    documentType: "enterprise_invoice",
    currency: "JPY",
    amountMinor: 10000,
    taxMinor: 1000,
  });
  assert.equal(replayed.replayed, true);
  assert.equal(replayed.invoiceNumber, "INV-JP-KK-00000001");

  // Cross-tenant RLS isolation
  assert.equal(await svc.getDocument("tenant-b", "doc-pg-1"), null);
  assert.ok(await svc.getDocument("tenant-a", "doc-pg-1"));

  // Refund generates immutable credit note and marks original red_reversed
  const cn = await svc.issueCreditNote({
    tenantId: "tenant-a",
    creditNoteDocId: "cn-pg-1",
    originalDocId: "doc-pg-1",
    idempotencyKey: "idem-cn-1",
    refundMinor: 4000,
    reason: "partial_refund",
  });
  assert.equal(cn.adjustmentAmountMinor, -4000);
  const origAfter = await svc.getDocument("tenant-a", "doc-pg-1");
  assert.equal(origAfter.status, "red_reversed");
  assert.equal(Number(origAfter.amount_minor), 10000);
});
