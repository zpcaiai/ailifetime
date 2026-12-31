import assert from "node:assert/strict";
import test from "node:test";

import {
  B88DomainError,
  buildB88PeriodCloseSummary,
  computeB88Sha256,
  matchB88Transactions,
  reconcileB88PartnerSettlement,
  validateB88StatementImport,
} from "../dist/b88-reconciliation-engine.js";

test("B88 statement import rejects duplicate file hash and checksum mismatch", () => {
  const payload = "tx1,1000,JPY";
  const hash = computeB88Sha256(payload);
  const row = {
    rowId: "r1",
    txId: "tx1",
    orderId: "ord1",
    currency: "JPY",
    amountMinor: 1000,
    feeMinor: 30,
    refundMinor: 0,
    timestampMs: 1_000_000,
  };
  assert.equal(
    validateB88StatementImport({
      statementId: "st-1",
      tenantId: "t1",
      source: "stripe",
      rawPayload: payload,
      declaredSha256: hash,
      rows: [row],
    }).rowCount,
    1,
  );
  assert.throws(
    () =>
      validateB88StatementImport({
        statementId: "st-2",
        tenantId: "t1",
        source: "stripe",
        rawPayload: payload,
        declaredSha256: hash,
        rows: [row],
        existingFileHashes: [hash],
      }),
    (err) => err instanceof B88DomainError && err.code === "B88_DUPLICATE_FILE_HASH",
  );
  assert.throws(
    () =>
      validateB88StatementImport({
        statementId: "st-3",
        tenantId: "t1",
        source: "stripe",
        rawPayload: payload,
        declaredSha256: "deadbeef",
        rows: [row],
      }),
    (err) => err instanceof B88DomainError && err.code === "B88_CHECKSUM_MISMATCH",
  );
});

test("B88 matching blocks cross-currency match, partial refund mismatch, and duplicates", () => {
  const { matched, cases } = matchB88Transactions(
    [
      { rowId: "r-exact", txId: "tx-exact", orderId: "o1", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
      { rowId: "r-ccy", txId: "tx-ccy", orderId: "o2", currency: "EUR", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
      { rowId: "r-ref", txId: "tx-ref", orderId: "o3", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 1000, timestampMs: 1000 },
      { rowId: "r-dup", txId: "tx-exact", orderId: "o1", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
    ],
    [
      { ledgerId: "l-exact", txId: "tx-exact", orderId: "o1", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
      { ledgerId: "l-ccy", txId: "tx-ccy", orderId: "o2", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
      { ledgerId: "l-ref", txId: "tx-ref", orderId: "o3", currency: "USD", amountMinor: 5000, feeMinor: 150, refundMinor: 0, timestampMs: 1000 },
    ],
  );
  assert.equal(matched.length, 1);
  assert.equal(matched[0].txId, "tx-exact");
  assert.equal(cases.find((c) => c.statementRowId === "r-ccy")?.varianceType, "fx_mismatch");
  assert.equal(cases.find((c) => c.statementRowId === "r-ref")?.varianceType, "partial_refund_mismatch");
  assert.equal(cases.find((c) => c.statementRowId === "r-dup")?.varianceType, "duplicate");
});

test("B88 partner settlement and silent write-off guards", () => {
  const rec = reconcileB88PartnerSettlement({
    currency: "USD",
    partnerReportedMinor: 900,
    platformLedgerMinor: 1000,
    actualCashMinor: 900,
  });
  assert.equal(rec.balanced, false);
  assert.equal(rec.soleSourceViolation, true);

  assert.throws(
    () =>
      buildB88PeriodCloseSummary(
        [
          {
            caseId: "c-unknown",
            varianceType: "unknown",
            statementRowId: "r9",
            ledgerId: null,
            currency: "USD",
            deltaMinor: 2500,
            requiresManualReview: true,
            resolved: true,
            resolutionNote: "",
          },
        ],
        1000,
      ),
    (err) => err instanceof B88DomainError && err.code === "B88_SILENT_WRITE_OFF_FORBIDDEN",
  );
});
