import assert from "node:assert/strict";
import test from "node:test";

import {
  B89DomainError,
  allocateB89InvoiceNumber,
  assertB89RefundHasCreditNote,
  buildB89CreditNoteAdjustment,
  issueB89DownloadGrant,
  signB89Payload,
  validateB89TaxProfile,
  verifyB89Signature,
} from "../dist/b89-invoicing-engine.js";

test("B89 tax profile blocks unnecessary personal IDs and enforces legal entity fields", () => {
  assert.throws(
    () =>
      validateB89TaxProfile({
        tenantId: "t1",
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
        personalIdDocument: "my-number-123",
      }),
    (err) => err instanceof B89DomainError && err.code === "B89_PERSONAL_ID_FORBIDDEN",
  );

  const ok = validateB89TaxProfile({
    tenantId: "t1",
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
  assert.equal(ok.sequenceNamespace, "t1:jp-kk:INV");
});

test("B89 blocks shared invoice sequence across legal entities and requires credit note on refund", () => {
  assert.throws(
    () =>
      allocateB89InvoiceNumber({
        legalEntityId: "us-inc",
        expectedLegalEntityId: "jp-kk",
        sequencePrefix: "INV",
        lastSeq: 10,
      }),
    (err) => err instanceof B89DomainError && err.code === "B89_SHARED_SEQUENCE_FORBIDDEN",
  );
  const seq = allocateB89InvoiceNumber({
    legalEntityId: "jp-kk",
    expectedLegalEntityId: "jp-kk",
    sequencePrefix: "INV",
    lastSeq: 10,
  });
  assert.equal(seq.invoiceNumber, "INV-JP-KK-00000011");

  assert.throws(
    () => assertB89RefundHasCreditNote({ hasRefund: true, creditNoteDocId: null }),
    (err) => err instanceof B89DomainError && err.code === "B89_REFUND_CREDIT_NOTE_REQUIRED",
  );
  const cn = buildB89CreditNoteAdjustment({
    originalDocId: "doc-1",
    originalAmountMinor: 10000,
    originalTaxMinor: 1000,
    refundMinor: 5000,
    reason: "partial_refund",
  });
  assert.equal(cn.adjustmentAmountMinor, -5000);
  assert.equal(cn.adjustmentTaxMinor, -500);
});

test("B89 webhook HMAC signature and short-lived download grant", () => {
  const secret = "b89-test-secret";
  const body = JSON.stringify({ docId: "doc-1", status: "issued" });
  const sig = signB89Payload(body, secret);
  assert.equal(verifyB89Signature(body, sig, secret), true);
  assert.equal(verifyB89Signature(body, sig, "wrong-secret"), false);

  const grant = issueB89DownloadGrant({
    docId: "doc-1",
    tenantId: "t1",
    actorId: "u1",
    ttlSeconds: 3600,
    nowMs: 1_000_000,
    secret,
  });
  assert.equal(grant.expiresAtMs, 1_000_000 + 900_000);
  assert.equal(grant.watermark, "t1:doc-1:u1");
});
