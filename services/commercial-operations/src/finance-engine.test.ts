import assert from "node:assert/strict";
import test from "node:test";
import { CommercialOperationsError, sha256, type JsonObject } from "./common.js";
import {
  currencyMinorExponent,
  formatMinorToExactDecimal,
  parseExactDecimalToMinor,
  type FinanceOperationsEngine,
} from "./finance-engine.js";
import { commercialTestFixture, TEST_DIGEST, TEST_DIGEST_B } from "./test-fixtures.js";

function expectCode(action: () => unknown, code: CommercialOperationsError["code"]): void {
  assert.throws(action, (error: unknown) => error instanceof CommercialOperationsError && error.code === code);
}

function configureLedger(finance: FinanceOperationsEngine, actor: ReturnType<typeof commercialTestFixture>["reviewer"], key = "ledger-config"): void {
  finance.configureLedger(actor, {
    legalEntityId: "entity-cn", currency: "CNY", chartVersion: "chart-v1",
    accounts: [
      { code: "1001", name: "Cash", class: "asset", normalSide: "debit" },
      { code: "6001", name: "Revenue", class: "revenue", normalSide: "credit" },
      { code: "2201", name: "Deferred", class: "liability", normalSide: "credit" },
      { code: "5001", name: "Expense", class: "expense", normalSide: "debit" },
    ],
    postingRules: [
      { eventKind: "payment", version: "rule-v1", debitAccount: "1001", creditAccount: "2201", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
      { eventKind: "vendor_cost", version: "rule-v1", debitAccount: "5001", creditAccount: "1001", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
    ], idempotencyKey: key,
  });
}

test("B87 dedicated ledger engine satisfies five mandatory semantics", async (t) => {
  const f = commercialTestFixture();
  await t.test("B87-R01 authoritative tenant/entity/currency chart and periods", () => {
    const config = f.finance.configureLedger(f.reviewer, {
      legalEntityId: "entity-cn", currency: "CNY", chartVersion: "chart-v1",
      accounts: [{ code: "1001", name: "Cash", class: "asset", normalSide: "debit" }, { code: "2201", name: "Deferred", class: "liability", normalSide: "credit" }],
      postingRules: [{ eventKind: "payment", version: "rule-v1", debitAccount: "1001", creditAccount: "2201", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null }],
      idempotencyKey: "b87-r01",
    });
    assert.equal(config.aggregateId, "entity-cn:CNY");
    assert.equal(config.state.chartVersion, "chart-v1");
  });
  let entry: JsonObject;
  await t.test("B87-R02 posting rules create exact balanced entries", () => {
    entry = f.finance.postJournal(f.actor, { entryId: "entry-1", legalEntityId: "entity-cn", currency: "CNY", eventKind: "payment", amountMinor: 10_001, sourceReference: "provider-tx-1", occurredAt: "2026-08-01T00:00:00Z", ruleVersion: "rule-v1", idempotencyKey: "b87-r02" });
    const lines = entry.lines as readonly JsonObject[];
    assert.equal(lines.reduce((sum, line) => sum + Number(line.debitMinor), 0), 10_001);
    assert.equal(lines.reduce((sum, line) => sum + Number(line.creditMinor), 0), 10_001);
  });
  await t.test("B87-R03 posted entries are reversed, never overwritten", () => {
    const reversal = f.finance.reverseJournal(f.reviewer, { entryId: "entry-1-reversal", originalEntryId: "entry-1", reason: "provider reversal", occurredAt: "2026-08-02T00:00:00Z", idempotencyKey: "b87-r03" });
    assert.equal(reversal.reversalOf, "entry-1");
    assert.equal(f.repository.get("tenant-a", "finance.journal", "entry-1")?.state.status, "reversed");
  });
  await t.test("B87-R04 external source and idempotency references cannot double-post", () => {
    expectCode(() => f.finance.postJournal(f.actor, { entryId: "entry-duplicate", legalEntityId: "entity-cn", currency: "CNY", eventKind: "payment", amountMinor: 10_001, sourceReference: "provider-tx-1", occurredAt: "2026-08-03T00:00:00Z", ruleVersion: "rule-v1", idempotencyKey: "b87-r04" }), "CONFLICT");
    const replay = f.finance.configureLedger(f.reviewer, {
      legalEntityId: "entity-cn", currency: "CNY", chartVersion: "chart-v1",
      accounts: [{ code: "1001", name: "Cash", class: "asset", normalSide: "debit" }, { code: "2201", name: "Deferred", class: "liability", normalSide: "credit" }],
      postingRules: [{ eventKind: "payment", version: "rule-v1", debitAccount: "1001", creditAccount: "2201", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null }],
      idempotencyKey: "b87-r01",
    });
    assert.equal(replay.version, 1);
  });
  await t.test("B87-R05 trial balance and hard period lock fail closed", () => {
    const balance = f.finance.trialBalance("tenant-a", "entity-cn", "CNY");
    assert.equal(balance.balanced, true);
    f.finance.setPeriodState(f.reviewer, { legalEntityId: "entity-cn", period: "2026-08", state: "hard_closed", approvals: ["a1", "a2"], checklistDigest: TEST_DIGEST, idempotencyKey: "b87-r05-close" });
    expectCode(() => f.finance.postJournal(f.actor, { entryId: "locked-entry", legalEntityId: "entity-cn", currency: "CNY", eventKind: "payment", amountMinor: 1, sourceReference: "locked-source", occurredAt: "2026-08-03T00:00:00Z", ruleVersion: "rule-v1", idempotencyKey: "b87-r05-post" }), "PERIOD_LOCKED");
  });
  f.repository.close();
});

test("B87 industrial subledger: decimal minor-unit precision, compound splits, negative guards, lineage, and 1200-entry scale", async (t) => {
  const f = commercialTestFixture();
  const fullAccounts = [
    { code: "1001", name: "Cash & Clearing", class: "asset" as const, normalSide: "debit" as const },
    { code: "2201", name: "Deferred Revenue", class: "liability" as const, normalSide: "credit" as const },
    { code: "2202", name: "Credit Liability", class: "liability" as const, normalSide: "credit" as const },
    { code: "2203", name: "Gift Liability", class: "liability" as const, normalSide: "credit" as const },
    { code: "2204", name: "Output Tax Payable", class: "liability" as const, normalSide: "credit" as const },
    { code: "2205", name: "Partner Share Payable", class: "liability" as const, normalSide: "credit" as const },
    { code: "5001", name: "Payment Channel Fee", class: "expense" as const, normalSide: "debit" as const },
    { code: "5002", name: "Vendor Fulfillment Cost", class: "expense" as const, normalSide: "debit" as const },
    { code: "5003", name: "Partner Commission Expense", class: "expense" as const, normalSide: "debit" as const },
    { code: "6001", name: "Recognized Revenue", class: "revenue" as const, normalSide: "credit" as const },
    { code: "6002", name: "Sales Refund Contra", class: "revenue" as const, normalSide: "debit" as const },
  ];

  await t.test("ISO-4217 currency minor-unit precision (0/2/3 decimals) and exact decimal conversion", () => {
    assert.equal(currencyMinorExponent("JPY"), 0);
    assert.equal(currencyMinorExponent("CNY"), 2);
    assert.equal(currencyMinorExponent("KWD"), 3);
    assert.equal(parseExactDecimalToMinor("2500", "JPY"), 2500);
    assert.equal(parseExactDecimalToMinor("199.99", "CNY"), 19_999);
    assert.equal(parseExactDecimalToMinor("12.345", "KWD"), 12_345);
    assert.equal(formatMinorToExactDecimal(19_999, "CNY"), "199.99");
    assert.equal(formatMinorToExactDecimal(12_345, "KWD"), "12.345");
    assert.equal(formatMinorToExactDecimal(2500, "JPY"), "2500");

    // Fractional minor units must fail closed
    expectCode(() => parseExactDecimalToMinor("100.5", "JPY"), "VALIDATION_FAILED");
    expectCode(() => parseExactDecimalToMinor("19.999", "CNY"), "VALIDATION_FAILED");
    expectCode(() => parseExactDecimalToMinor("1.2345", "KWD"), "VALIDATION_FAILED");
    expectCode(() => currencyMinorExponent("ZZZ"), "VALIDATION_FAILED");
  });

  await t.test("All 8 business event kinds via versioned compound and component rules", () => {
    f.finance.configureLedger(f.reviewer, {
      legalEntityId: "entity-cn",
      currency: "CNY",
      chartVersion: "chart-v2",
      accounts: fullAccounts,
      postingRules: [
        {
          eventKind: "payment",
          version: "rule-v2",
          splitLegs: [
            { accountCode: "1001", direction: "debit", componentKey: "cashNet" },
            { accountCode: "5001", direction: "debit", componentKey: "channelFee" },
            { accountCode: "2201", direction: "credit", componentKey: "netDeferredRevenue" },
            { accountCode: "2204", direction: "credit", componentKey: "taxAmount" },
          ],
          effectiveFrom: "2026-01-01T00:00:00Z",
          effectiveUntil: null,
        },
        { eventKind: "refund", version: "rule-v2", debitAccount: "6002", creditAccount: "1001", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
        { eventKind: "credit", version: "rule-v2", debitAccount: "1001", creditAccount: "2202", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
        { eventKind: "gift", version: "rule-v2", debitAccount: "1001", creditAccount: "2203", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
        { eventKind: "tax", version: "rule-v2", debitAccount: "2201", creditAccount: "2204", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
        { eventKind: "fee", version: "rule-v2", debitAccount: "5001", creditAccount: "1001", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
        { eventKind: "partner_share", version: "rule-v2", debitAccount: "5003", creditAccount: "2205", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
        { eventKind: "vendor_cost", version: "rule-v2", debitAccount: "5002", creditAccount: "1001", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
      ],
      idempotencyKey: "b87-v2-cfg",
    });

    // Negative Case 2: Refund arriving before settled payment callback MUST fail closed
    expectCode(
      () =>
        f.finance.recordPaymentCallback(f.actor, {
          callbackId: "cb-orphan-refund",
          legalEntityId: "entity-cn",
          provider: "wechatpay",
          providerTransactionId: "wx-refund-orphan",
          orderId: "ord-1001",
          callbackType: "refund_settled",
          parentPaymentReference: "wx-pay-1001",
          currency: "CNY",
          amountDecimal: "30.00",
          occurredAt: "2026-08-05T10:00:00Z",
          rawPayloadSha256: TEST_DIGEST,
          idempotencyKey: "cb-orphan-refund-idem",
        }),
      "STATE_TRANSITION_INVALID",
    );
    expectCode(
      () =>
        f.finance.postJournal(f.actor, {
          entryId: "jrnl-orphan-refund",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "refund",
          amountDecimal: "30.00",
          sourceReference: "wx-refund-orphan",
          orderId: "ord-1001",
          paymentReference: "wx-pay-1001",
          occurredAt: "2026-08-05T10:00:00Z",
          ruleVersion: "rule-v2",
          idempotencyKey: "jrnl-orphan-refund-idem",
        }),
      "STATE_TRANSITION_INVALID",
    );

    // Record immutable payment callback and verify finance admin CANNOT tamper with it (Constraint 2)
    const callback = f.finance.recordPaymentCallback(f.actor, {
      callbackId: "cb-pay-1001",
      legalEntityId: "entity-cn",
      provider: "wechatpay",
      providerTransactionId: "wx-pay-1001",
      orderId: "ord-1001",
      callbackType: "payment_succeeded",
      currency: "CNY",
      amountDecimal: "106.00",
      occurredAt: "2026-08-05T10:01:00Z",
      rawPayloadSha256: TEST_DIGEST,
      idempotencyKey: "cb-pay-1001-idem",
    });
    assert.equal(callback.amountMinor, 10_600);
    expectCode(
      () =>
        f.finance.mutatePaymentCallback(f.reviewer, {
          legalEntityId: "entity-cn",
          callbackId: "cb-pay-1001",
          patchedAmountMinor: 1_000,
        }),
      "POLICY_BLOCKED",
    );
    expectCode(
      () =>
        f.finance.recordPaymentCallback(f.reviewer, {
          callbackId: "cb-pay-1001",
          legalEntityId: "entity-cn",
          provider: "wechatpay",
          providerTransactionId: "wx-pay-1001",
          orderId: "ord-1001",
          callbackType: "payment_succeeded",
          currency: "CNY",
          amountDecimal: "999.00",
          occurredAt: "2026-08-05T10:01:00Z",
          rawPayloadSha256: TEST_DIGEST_B,
          idempotencyKey: "cb-pay-1001-tamper",
        }),
      "POLICY_BLOCKED",
    );

    // Negative Case 1: Unbalanced compound component split MUST fail closed
    expectCode(
      () =>
        f.finance.postJournal(f.actor, {
          entryId: "jrnl-unbalanced",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "payment",
          componentAmountsDecimal: {
            cashNet: "103.00",
            channelFee: "2.00",
            netDeferredRevenue: "100.00",
            taxAmount: "6.00",
          },
          sourceReference: "wx-pay-unbalanced",
          orderId: "ord-1001",
          occurredAt: "2026-08-05T10:02:00Z",
          ruleVersion: "rule-v2",
          idempotencyKey: "jrnl-unbalanced-idem",
        }),
      "VALIDATION_FAILED",
    );

    // Constraint 3: Cross-currency explicit lines MUST fail closed via postManualBalancedJournal
    expectCode(
      () =>
        f.finance.postManualBalancedJournal(f.reviewer, {
          entryId: "jrnl-cross-ccy",
          legalEntityId: "entity-cn",
          currency: "CNY",
          lines: [
            { accountCode: "5001", debitDecimal: "10.00", currency: "CNY" },
            { accountCode: "1001", creditDecimal: "10.00", currency: "USD" },
          ],
          sourceReference: "fx-illegal-1",
          occurredAt: "2026-08-05T10:02:00Z",
          idempotencyKey: "jrnl-cross-ccy-idem",
        }),
      "VALIDATION_FAILED",
    );

    // Unknown component keys or conflicting top-level amounts MUST fail closed (B87-F08)
    expectCode(
      () =>
        f.finance.postJournal(f.actor, {
          entryId: "jrnl-bad-comp-key",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "payment",
          componentAmountsDecimal: {
            cashNet: "104.00",
            channelFee: "2.00",
            netDeferredRevenue: "100.00",
            taxAmount: "6.00",
            typoExtraKey: "5.00",
          },
          sourceReference: "wx-pay-bad-comp",
          occurredAt: "2026-08-05T10:02:30Z",
          ruleVersion: "rule-v2",
          idempotencyKey: "jrnl-bad-comp-idem",
        }),
      "VALIDATION_FAILED",
    );

    // Raw callback alone (before payment journal is posted) CANNOT back a posted refund journal (B87-F03)
    expectCode(
      () =>
        f.finance.postJournal(f.actor, {
          entryId: "jrnl-ref-before-posted-pay",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "refund",
          amountDecimal: "10.00",
          sourceReference: "wx-ref-before-posted-pay",
          orderId: "ord-1001",
          paymentReference: "wx-pay-1001",
          occurredAt: "2026-08-05T10:02:45Z",
          ruleVersion: "rule-v2",
          idempotencyKey: "jrnl-ref-before-posted-pay-idem",
        }),
      "STATE_TRANSITION_INVALID",
    );

    // Post compound payment split + all remaining 7 business event kinds
    const payEntry = f.finance.postJournal(f.actor, {
      entryId: "jrnl-pay-1001",
      legalEntityId: "entity-cn",
      currency: "CNY",
      eventKind: "payment",
      componentAmountsDecimal: {
        cashNet: "104.00",
        channelFee: "2.00",
        netDeferredRevenue: "100.00",
        taxAmount: "6.00",
      },
      sourceReference: "wx-pay-1001",
      orderId: "ord-1001",
      paymentReference: "wx-pay-1001",
      occurredAt: "2026-08-05T10:03:00Z",
      ruleVersion: "rule-v2",
      idempotencyKey: "jrnl-pay-1001-idem",
    });
    assert.equal(payEntry.lines.length, 4);
    expectCode(() => f.finance.mutatePostedJournal(f.reviewer, "jrnl-pay-1001"), "POLICY_BLOCKED");

    // Now refund against settled payment succeeds; over-refund fails closed
    f.finance.recordPaymentCallback(f.actor, {
      callbackId: "cb-ref-1001",
      legalEntityId: "entity-cn",
      provider: "wechatpay",
      providerTransactionId: "wx-ref-1001",
      orderId: "ord-1001",
      callbackType: "refund_settled",
      parentPaymentReference: "wx-pay-1001",
      currency: "CNY",
      amountDecimal: "26.50",
      occurredAt: "2026-08-05T11:00:00Z",
      rawPayloadSha256: TEST_DIGEST_B,
      idempotencyKey: "cb-ref-1001-idem",
    });
    f.finance.postJournal(f.actor, {
      entryId: "jrnl-ref-1001",
      legalEntityId: "entity-cn",
      currency: "CNY",
      eventKind: "refund",
      amountDecimal: "26.50",
      sourceReference: "wx-ref-1001",
      orderId: "ord-1001",
      paymentReference: "wx-pay-1001",
      occurredAt: "2026-08-05T11:01:00Z",
      ruleVersion: "rule-v2",
      idempotencyKey: "jrnl-ref-1001-idem",
    });
    expectCode(
      () =>
        f.finance.postJournal(f.actor, {
          entryId: "jrnl-over-ref",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "refund",
          amountDecimal: "90.00",
          sourceReference: "wx-ref-over",
          orderId: "ord-1001",
          paymentReference: "wx-pay-1001",
          occurredAt: "2026-08-05T11:05:00Z",
          ruleVersion: "rule-v2",
          idempotencyKey: "jrnl-over-ref-idem",
        }),
      "CONFLICT",
    );

    // Remaining 6 event kinds
    for (const [kind, amt, ref] of [
      ["credit", "50.00", "cred-1001"],
      ["gift", "88.00", "gift-1001"],
      ["tax", "4.50", "tax-adj-1001"],
      ["fee", "1.20", "fee-extra-1001"],
      ["partner_share", "15.00", "partner-1001"],
      ["vendor_cost", "22.00", "vendor-1001"],
    ] as const) {
      f.finance.postJournal(f.actor, {
        entryId: `jrnl-${ref}`,
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: kind,
        amountDecimal: amt,
        sourceReference: ref,
        orderId: "ord-1001",
        occurredAt: "2026-08-06T09:00:00Z",
        ruleVersion: "rule-v2",
        idempotencyKey: `idem-${ref}`,
      });
    }

    // Constraint 1: Order lineage trace is 100% reconstructible independently of mutable order tables
    const lineage = f.finance.traceTransactionLineage("tenant-a", "entity-cn", { orderId: "ord-1001" });
    assert.equal(lineage.decoupledFromMutableOrderStatus, true);
    assert.equal((lineage.callbacks as readonly JsonObject[]).length, 2);
    assert.equal(lineage.entryCount, 8);

    const cashBalance = f.finance.accountBalance("tenant-a", "entity-cn", "CNY", "1001");
    assert.equal(cashBalance.normalSide, "debit");
    assert.equal(cashBalance.normalBalanceMinor, 10_400 - 2_650 + 5_000 + 8_800 - 120 - 2_200);
    assert.equal(cashBalance.normalBalanceDecimal, "192.30");
  });

  await t.test("Negative Case 3: Late event after period hard-close & two-person reopen control", () => {
    f.finance.setPeriodState(f.reviewer, {
      legalEntityId: "entity-cn",
      period: "2026-07",
      state: "hard_closed",
      approvals: ["fin-approver-1", "fin-approver-2"],
      checklistDigest: TEST_DIGEST,
      idempotencyKey: "close-2026-07",
    });

    // Late July event without adjustmentPeriod MUST fail closed
    expectCode(
      () =>
        f.finance.postJournal(f.actor, {
          entryId: "jrnl-late-july-blocked",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "vendor_cost",
          amountDecimal: "12.00",
          sourceReference: "vendor-late-july-1",
          orderId: "ord-july-1",
          occurredAt: "2026-07-31T23:59:00Z",
          ruleVersion: "rule-v2",
          idempotencyKey: "late-july-blocked-idem",
        }),
      "PERIOD_LOCKED",
    );

    // Routing late July event into open 2026-08 adjustmentPeriod posts a formal adjustment
    const adjusted = f.finance.postJournal(f.actor, {
      entryId: "jrnl-late-july-adj",
      legalEntityId: "entity-cn",
      currency: "CNY",
      eventKind: "vendor_cost",
      amountDecimal: "12.00",
      sourceReference: "vendor-late-july-1",
      orderId: "ord-july-1",
      occurredAt: "2026-07-31T23:59:00Z",
      adjustmentPeriod: "2026-08",
      ruleVersion: "rule-v2",
      idempotencyKey: "late-july-adj-idem",
    });
    assert.equal(adjusted.period, "2026-08");
    assert.equal(adjusted.adjustmentOfPeriod, "2026-07");
    assert.equal(adjusted.eventKind, "adjustment");
    assert.equal(adjusted.businessEventKind, "vendor_cost");

    // Two-person reopen transitions hard_closed -> soft_closed
    const reopened = f.finance.reopenHardClosedPeriod(f.reviewer, {
      legalEntityId: "entity-cn",
      period: "2026-07",
      approvals: ["cfo-1", "controller-2"],
      reason: "late statutory carrier settlement batch",
      ticketId: "FIN-CLOSE-2026-07",
      idempotencyKey: "reopen-2026-07",
    });
    assert.equal(reopened.state, "soft_closed");
    assert.ok(reopened.reopenedAt !== null);
  });

  await t.test("Adversarial regressions: reversed-payment refund block, multi-callback overflow, sibling fee paymentReference, non-destructive chart upgrade & soft-close reversal", () => {
    // 1. Sibling fee/partner_share entries sharing paymentReference MUST NOT inflate cumulativeRefundedMinor
    f.finance.postJournal(f.actor, {
      entryId: "jrnl-fee-linked-1001",
      legalEntityId: "entity-cn",
      currency: "CNY",
      eventKind: "partner_share",
      amountDecimal: "60.00",
      sourceReference: "partner-linked-1001",
      orderId: "ord-1001",
      paymentReference: "wx-pay-1001",
      occurredAt: "2026-08-07T09:00:00Z",
      ruleVersion: "rule-v2",
      idempotencyKey: "idem-partner-linked-1001",
    });
    // Remaining refundable on wx-pay-1001 (106.00 - 26.50 = 79.50) still permits a 50.00 refund
    f.finance.recordPaymentCallback(f.actor, {
      callbackId: "cb-ref-1001-b",
      legalEntityId: "entity-cn",
      provider: "wechatpay",
      providerTransactionId: "wx-ref-1001-b",
      orderId: "ord-1001",
      callbackType: "refund_settled",
      parentPaymentReference: "wx-pay-1001",
      currency: "CNY",
      amountDecimal: "50.00",
      occurredAt: "2026-08-07T09:05:00Z",
      rawPayloadSha256: TEST_DIGEST,
      idempotencyKey: "cb-ref-1001-b-idem",
    });
    // Multi-callback overflow (26.50 + 50.00 + 35.00 = 111.50 > 106.00) MUST fail closed
    expectCode(
      () =>
        f.finance.recordPaymentCallback(f.actor, {
          callbackId: "cb-ref-1001-overflow",
          legalEntityId: "entity-cn",
          provider: "wechatpay",
          providerTransactionId: "wx-ref-1001-overflow",
          orderId: "ord-1001",
          callbackType: "refund_settled",
          parentPaymentReference: "wx-pay-1001",
          currency: "CNY",
          amountDecimal: "35.00",
          occurredAt: "2026-08-07T09:06:00Z",
          rawPayloadSha256: TEST_DIGEST,
          idempotencyKey: "cb-ref-1001-overflow-idem",
        }),
      "CONFLICT",
    );
    f.finance.postJournal(f.actor, {
      entryId: "jrnl-ref-1001-b",
      legalEntityId: "entity-cn",
      currency: "CNY",
      eventKind: "refund",
      amountDecimal: "50.00",
      sourceReference: "wx-ref-1001-b",
      orderId: "ord-1001",
      paymentReference: "wx-pay-1001",
      occurredAt: "2026-08-07T09:07:00Z",
      ruleVersion: "rule-v2",
      idempotencyKey: "jrnl-ref-1001-b-idem",
    });

    // 2. Reversed payment CANNOT be refunded (B87-F03), AND out-of-order payment->refund->reverse(payment) MUST fail closed (B87-P2-01)
    expectCode(
      () =>
        f.finance.reverseJournal(f.reviewer, {
          entryId: "jrnl-pay-1001-illegal-rev",
          originalEntryId: "jrnl-pay-1001",
          reason: "attempt out-of-order payment reversal while refunds are active",
          occurredAt: "2026-08-08T09:50:00Z",
          idempotencyKey: "jrnl-pay-1001-illegal-rev-idem",
        }),
      "STATE_TRANSITION_INVALID",
    );

    // Backdated reversal (occurredAt < original.occurredAt) and invalid trialBalance throughPeriod MUST fail closed (B87-P2-04)
    expectCode(
      () =>
        f.finance.reverseJournal(f.reviewer, {
          entryId: "jrnl-vendor-backdated-rev",
          originalEntryId: "jrnl-vendor-1001",
          reason: "attempt backdated reversal before original journal",
          occurredAt: "2026-08-05T00:00:00Z",
          idempotencyKey: "jrnl-vendor-backdated-rev-idem",
        }),
      "VALIDATION_FAILED",
    );
    expectCode(
      () => f.finance.trialBalance("tenant-a", "entity-cn", "CNY", "2026-13"),
      "VALIDATION_FAILED",
    );
    f.finance.recordPaymentCallback(f.actor, {
      callbackId: "cb-pay-rev-test",
      legalEntityId: "entity-cn",
      provider: "wechatpay",
      providerTransactionId: "wx-pay-rev-test",
      orderId: "ord-rev-test",
      callbackType: "payment_succeeded",
      currency: "CNY",
      amountDecimal: "80.00",
      occurredAt: "2026-08-08T10:00:00Z",
      rawPayloadSha256: TEST_DIGEST,
      idempotencyKey: "cb-pay-rev-test-idem",
    });
    f.finance.postJournal(f.actor, {
      entryId: "jrnl-pay-rev-test",
      legalEntityId: "entity-cn",
      currency: "CNY",
      eventKind: "payment",
      componentAmountsDecimal: {
        cashNet: "78.00",
        channelFee: "2.00",
        netDeferredRevenue: "75.00",
        taxAmount: "5.00",
      },
      sourceReference: "wx-pay-rev-test",
      orderId: "ord-rev-test",
      paymentReference: "wx-pay-rev-test",
      occurredAt: "2026-08-08T10:01:00Z",
      ruleVersion: "rule-v2",
      idempotencyKey: "jrnl-pay-rev-test-idem",
    });
    const revEntry = f.finance.reverseJournal(f.reviewer, {
      entryId: "jrnl-pay-rev-test-contra",
      originalEntryId: "jrnl-pay-rev-test",
      reason: "gateway voided payment settlement",
      occurredAt: "2026-08-08T10:05:00Z",
      idempotencyKey: "jrnl-pay-rev-test-contra-idem",
    });
    // Cannot reverse a reversal entry (B87-F06)
    expectCode(
      () =>
        f.finance.reverseJournal(f.reviewer, {
          entryId: "jrnl-rev-of-rev",
          originalEntryId: revEntry.entryId,
          reason: "illegal reversal of reversal",
          occurredAt: "2026-08-08T10:06:00Z",
          idempotencyKey: "jrnl-rev-of-rev-idem",
        }),
      "STATE_TRANSITION_INVALID",
    );
    // Refund callback and refund journal against reversed payment MUST fail closed
    expectCode(
      () =>
        f.finance.recordPaymentCallback(f.actor, {
          callbackId: "cb-ref-after-rev",
          legalEntityId: "entity-cn",
          provider: "wechatpay",
          providerTransactionId: "wx-ref-after-rev",
          orderId: "ord-rev-test",
          callbackType: "refund_settled",
          parentPaymentReference: "wx-pay-rev-test",
          currency: "CNY",
          amountDecimal: "20.00",
          occurredAt: "2026-08-08T10:10:00Z",
          rawPayloadSha256: TEST_DIGEST_B,
          idempotencyKey: "cb-ref-after-rev-idem",
        }),
      "STATE_TRANSITION_INVALID",
    );
    expectCode(
      () =>
        f.finance.postJournal(f.actor, {
          entryId: "jrnl-ref-after-rev",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "refund",
          amountDecimal: "20.00",
          sourceReference: "wx-ref-after-rev",
          orderId: "ord-rev-test",
          paymentReference: "wx-pay-rev-test",
          occurredAt: "2026-08-08T10:10:00Z",
          ruleVersion: "rule-v2",
          idempotencyKey: "jrnl-ref-after-rev-idem",
        }),
      "STATE_TRANSITION_INVALID",
    );

    // 3. Reversal into soft_closed period 2026-07 requires two-person softCloseApprovals (B87-F06)
    f.finance.postJournal(f.actor, {
      entryId: "jrnl-july-soft-1",
      legalEntityId: "entity-cn",
      currency: "CNY",
      eventKind: "fee",
      amountDecimal: "3.00",
      sourceReference: "july-soft-fee-1",
      occurredAt: "2026-07-15T10:00:00Z",
      softCloseApprovals: ["cfo-1", "controller-2"],
      ruleVersion: "rule-v2",
      idempotencyKey: "jrnl-july-soft-1-idem",
    });
    expectCode(
      () =>
        f.finance.reverseJournal(f.reviewer, {
          entryId: "jrnl-july-soft-1-rev-noapp",
          originalEntryId: "jrnl-july-soft-1",
          reason: "missing soft-close approvals",
          occurredAt: "2026-07-16T10:00:00Z",
          idempotencyKey: "jrnl-july-soft-1-rev-noapp-idem",
        }),
      "VALIDATION_FAILED",
    );
    const softRev = f.finance.reverseJournal(f.reviewer, {
      entryId: "jrnl-july-soft-1-rev-ok",
      originalEntryId: "jrnl-july-soft-1",
      reason: "approved soft-close reversal",
      occurredAt: "2026-07-16T10:00:00Z",
      softCloseApprovals: ["cfo-1", "controller-2"],
      idempotencyKey: "jrnl-july-soft-1-rev-ok-idem",
    });
    assert.equal(softRev.period, "2026-07");

    // 4. Destructive chart upgrade deleting existing accounts or mutating normalSide MUST fail closed (B87-F06)
    expectCode(
      () =>
        f.finance.configureLedger(f.reviewer, {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "chart-v3-destructive",
          accounts: fullAccounts.slice(0, 3),
          postingRules: [
            { eventKind: "credit", version: "rule-v3", debitAccount: "1001", creditAccount: "2202", effectiveFrom: "2026-01-01T00:00:00Z", effectiveUntil: null },
          ],
          idempotencyKey: "b87-v3-destructive",
        }),
      "POLICY_BLOCKED",
    );
    // Unauthorized purpose MUST fail closed
    expectCode(
      () =>
        f.finance.mutatePostedJournal(
          { ...f.reviewer, purpose: "marketing" },
          "jrnl-pay-1001",
        ),
      "AUTHORIZATION_REQUIRED",
    );
  });

  await t.test("B87-R05 large-scale ledger benchmark: 1,200 balanced postings + trial balance under bounded latency", () => {
    const startedMs = performance.now();
    let addedMinor = 0;
    for (let i = 1; i <= 1_200; i += 1) {
      const amountMinor = 100 + (i % 97);
      addedMinor += amountMinor;
      f.finance.postJournal(f.actor, {
        entryId: `perf-entry-${i}`,
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: i % 2 === 0 ? "credit" : "gift",
        amountMinor,
        sourceReference: `perf-src-${i}`,
        orderId: `perf-ord-${Math.ceil(i / 4)}`,
        occurredAt: "2026-08-20T12:00:00Z",
        ruleVersion: "rule-v2",
        idempotencyKey: `perf-idem-${i}`,
      });
    }
    const tb = f.finance.trialBalance("tenant-a", "entity-cn", "CNY");
    const elapsedMs = performance.now() - startedMs;
    assert.equal(tb.balanced, true);
    assert.equal(tb.debitMinor, tb.creditMinor);
    assert.ok(Number(tb.debitMinor) > addedMinor);
    assert.ok(elapsedMs < 30_000, `1,200 postings + trialBalance took ${elapsedMs.toFixed(1)}ms (> 30000ms)`);
  });

  f.repository.close();
});

test("B88 dedicated settlement reconciliation satisfies five mandatory semantics", async (t) => {
  const f = commercialTestFixture();
  configureLedger(f.finance, f.reviewer);
  f.finance.postJournal(f.actor, { entryId: "settled-entry", legalEntityId: "entity-cn", currency: "CNY", eventKind: "payment", amountMinor: 9_500, sourceReference: "stripe-tx-1", occurredAt: "2026-08-01T00:00:00Z", ruleVersion: "rule-v1", idempotencyKey: "settled-entry" });
  const exactStatementFact = f.fact("payment:stripe", "payment.statement", "statement-1", { statementId: "statement-1", legalEntityId: "entity-cn", currency: "CNY", fileSha256: TEST_DIGEST, sourceManifestSha256: TEST_DIGEST_B, lines: [{ providerTransactionId: "stripe-tx-1", orderId: "order-1", grossMinor: 10_000, feeMinor: 500, refundMinor: 0, netMinor: 9_500, occurredAt: "2026-08-01T00:00:00Z" }] });
  await t.test("B88-R01 signed statement source, manifest, and duplicate controls", () => {
    const statement = f.finance.ingestSettlementStatement(f.actor, exactStatementFact, "b88-r01");
    assert.equal(statement.provider, "payment:stripe");
    assert.equal(statement.sourceManifestSha256, TEST_DIGEST_B);
  });
  await t.test("B88-R02 deterministic transaction/order/amount/currency matching", () => {
    const result = f.finance.reconcileStatement(f.actor, { statementId: "statement-1", toleranceSeconds: 300, idempotencyKey: "b88-r02" });
    assert.equal((result.matched as readonly JsonObject[]).length, 1);
    assert.equal(result.status, "reconciled");
  });
  await t.test("B88-R03 unexplained differences become assignable manual cases", () => {
    const fact = f.fact("payment:stripe", "payment.statement", "statement-2", { statementId: "statement-2", legalEntityId: "entity-cn", currency: "CNY", fileSha256: TEST_DIGEST_B, sourceManifestSha256: TEST_DIGEST, lines: [{ providerTransactionId: "unknown-tx", orderId: "order-x", grossMinor: 1_000, feeMinor: 0, refundMinor: 0, netMinor: 1_000, occurredAt: "2026-08-01T00:00:00Z" }] }, 2);
    f.finance.ingestSettlementStatement(f.actor, fact, "b88-r03-ingest");
    const result = f.finance.reconcileStatement(f.actor, { statementId: "statement-2", toleranceSeconds: 0, idempotencyKey: "b88-r03" });
    assert.equal((result.cases as readonly JsonObject[])[0]?.state, "manual_confirmation_required");
  });
  let closed: JsonObject;
  await t.test("B88-R04 close binds independent payment, bank, partner, and ledger evidence", () => {
    const bank = f.fact("bank:main", "bank.statement", "window-1", { windowId: "window-1", statementId: "statement-1", legalEntityId: "entity-cn", currency: "CNY", fileSha256: TEST_DIGEST, controlTotalMinor: 9_500 });
    closed = f.finance.closeReconciliationWindow(f.reviewer, { windowId: "window-1", statementId: "statement-1", bankStatementFact: bank, partnerSourceDigest: TEST_DIGEST_B, materialityMinor: 100, idempotencyKey: "b88-r04" });
    assert.equal(closed.status, "closed");
    assert.match(String(closed.evidenceDigest), /^[a-f0-9]{64}$/);
  });
  await t.test("B88-R05 close evidence and materiality remain exportable and durable", () => {
    const stored = f.repository.get("tenant-a", "finance.reconciliationWindow", "window-1")?.state;
    assert.equal(stored?.materialityMinor, 100);
    assert.equal(stored?.evidenceDigest, closed.evidenceDigest);
  });
  f.repository.close();
});

test("B89 dedicated tax-document engine satisfies five mandatory semantics", async (t) => {
  const f = commercialTestFixture();
  await t.test("B89-R01 approved seller/tax/category/numbering profile is authoritative", () => {
    const profile = f.finance.configureTaxProfile(f.reviewer, { profileId: "tax-cn", legalEntityId: "entity-cn", jurisdiction: "CN", sellerTaxId: "91310000000000000X", sellerAddress: "Shanghai", sellerBankReference: "bank-ref-1", taxRatesBasisPoints: { standard: 1300 }, goodsTaxCategories: { print: "standard" }, currencies: ["CNY"], languages: ["zh-CN"], numberingSeries: "CN2026", effectiveFrom: "2026-01-01", effectiveUntil: null, professionalReviewerId: "tax-professional", idempotencyKey: "b89-r01" });
    assert.equal(profile.numberingSeries, "CN2026");
  });
  await t.test("B89-R02 enterprise invoice validates title and immutable request state", () => {
    const request = f.finance.requestTaxDocument(f.actor, { requestId: "tax-request-1", profileId: "tax-cn", orderId: "order-tax-1", documentKind: "electronic_fapiao", buyerTitle: "Acme China", buyerTaxId: "91310000ACME", currency: "CNY", netMinor: 10_000, taxMinor: 1_300, idempotencyKey: "b89-r02" });
    assert.equal(request.status, "provider_pending");
    assert.equal(request.grossMinor, 11_300);
  });
  let document: JsonObject;
  await t.test("B89-R03 signed provider adapter issues exact request without fake success", () => {
    const fact = f.fact("tax:platform", "tax.document", "tax-request-1", { requestId: "tax-request-1", documentId: "tax-document-1", documentNumber: "CN2026-0001", documentSha256: TEST_DIGEST, status: "issued", taxMinor: 1_300, grossMinor: 11_300 });
    document = f.finance.applyTaxDocumentFact(f.actor, fact, "b89-r03");
    assert.equal(document.immutable, true);
    assert.equal(document.provider, "tax:platform");
  });
  await t.test("B89-R04 refunds/changes create linked credit documents, never overwrite originals", () => {
    const credit = f.finance.requestTaxDocument(f.actor, { requestId: "tax-credit-1", profileId: "tax-cn", orderId: "order-tax-1", documentKind: "credit_note", currency: "CNY", netMinor: 1_000, taxMinor: 130, originalDocumentId: "tax-document-1", idempotencyKey: "b89-r04" });
    assert.equal(credit.originalDocumentId, "tax-document-1");
    assert.equal(f.repository.get("tenant-a", "tax.document", "tax-document-1")?.state.documentSha256, TEST_DIGEST);
  });
  await t.test("B89-R05 document access is short-lived, watermarked, and audited", () => {
    const token = "tax-document-secret";
    const access = f.finance.createTaxDocumentAccess(f.reviewer, "tax-document-1", sha256(token), "2026-08-28T12:10:00Z", "b89-r05");
    assert.equal(access.watermark, "reviewer:CN2026-0001");
    assert.equal(f.finance.authorizeTaxDocumentAccess("tenant-a", String(access.grantId), token).documentSha256, TEST_DIGEST);
    expectCode(() => f.finance.createTaxDocumentAccess(f.reviewer, "tax-document-1", sha256(token), "2026-08-28T13:00:00Z", "b89-r05-long"), "VALIDATION_FAILED");
  });
  f.repository.close();
});

test("B90 dedicated revenue engine satisfies five mandatory semantics", async (t) => {
  const f = commercialTestFixture();
  await t.test("B90-R01 contract allocates exact price to trigger-bound obligations", () => {
    const contract = f.finance.createRevenueContract(f.reviewer, { contractId: "revenue-1", contractType: "gift", currency: "CNY", transactionPriceMinor: 12_000, obligations: [{ obligationId: "gift-consume", allocatedMinor: 7_000, trigger: "consumption" }, { obligationId: "gift-expiry", allocatedMinor: 5_000, trigger: "period" }], expiryPolicyReviewed: true, idempotencyKey: "b90-r01" });
    assert.equal(contract.transactionPriceMinor, 12_000);
    assert.equal((contract.obligations as readonly JsonObject[]).length, 2);
  });
  await t.test("B90-R02 credits/gifts/prepayments begin as liabilities with reviewed expiry", () => {
    const report = f.finance.revenueReport("tenant-a", "revenue-1");
    assert.equal(report.deferredMinor, 12_000);
    expectCode(() => f.finance.createRevenueContract(f.reviewer, { contractId: "gift-unreviewed", contractType: "gift", currency: "CNY", transactionPriceMinor: 1, obligations: [{ obligationId: "o", allocatedMinor: 1, trigger: "period" }], expiryPolicyReviewed: false, idempotencyKey: "b90-r02-fail" }), "POLICY_BLOCKED");
  });
  await t.test("B90-R03 cash cannot recognize revenue; signed milestone can", () => {
    expectCode(() => f.finance.recognizeRevenue(f.actor, { contractId: "revenue-1", obligationId: "gift-consume", amountMinor: 1_000, trigger: "cash", period: "2026-08", idempotencyKey: "b90-r03-cash" }), "POLICY_BLOCKED");
    const fact = f.fact("revenue:milestone", "revenue.milestone", "gift-consume", { contractId: "revenue-1", obligationId: "gift-consume", trigger: "consumption", achieved: true, amountMinor: 2_000, sourceReference: "credit-consumption-1" });
    const result = f.finance.recognizeRevenue(f.actor, { contractId: "revenue-1", obligationId: "gift-consume", amountMinor: 2_000, trigger: "consumption", milestoneFact: fact, period: "2026-08", idempotencyKey: "b90-r03" });
    assert.equal(result.recognizedMinor, 2_000);
  });
  await t.test("B90-R04 modifications version schedules and preserve history", () => {
    const modified = f.finance.modifyRevenueContract(f.reviewer, { contractId: "revenue-1", modificationId: "refund-1", type: "refund", adjustmentMinor: -1_000, reason: "partial refund", idempotencyKey: "b90-r04" });
    assert.equal(modified.scheduleVersion, 2);
    assert.equal((modified.modifications as readonly JsonObject[])[0]?.modificationId, "refund-1");
  });
  await t.test("B90-R05 reports separate recognized/deferred/remaining from cash", () => {
    const report = f.finance.revenueReport("tenant-a", "revenue-1");
    assert.equal(report.recognizedMinor, 2_000);
    assert.equal(report.cashIsNotProfit, true);
    assert.equal(report.remainingObligationMinor, report.deferredMinor);
  });
  f.repository.close();
});

test("B91 dedicated dispute engine satisfies five mandatory semantics", async (t) => {
  const f = commercialTestFixture();
  await t.test("B91-R01 signed dispute creates deadline/reason/amount/order state machine", () => {
    const fact = f.fact("payment:chargeback", "payment.dispute", "dispute-1", { disputeId: "dispute-1", orderId: "order-1", reasonCode: "fraud", amountMinor: 5_000, currency: "CNY", responseDueAt: "2026-09-01T00:00:00Z", refunded: false });
    const dispute = f.finance.openDispute(f.actor, fact, "b91-r01");
    assert.equal(dispute.state, "open");
    assert.equal(dispute.reserveMinor, 5_000);
  });
  await t.test("B91-R02 evidence is minimized and rejects face/child/private data", () => {
    expectCode(() => f.finance.attachDisputeEvidence(f.actor, { disputeId: "dispute-1", evidenceId: "bad-evidence", category: "delivery", artifactSha256: TEST_DIGEST, containsFaceMedia: true, containsChildData: false, containsPrivateConversation: false, expiresAt: "2026-09-01T00:00:00Z", idempotencyKey: "b91-r02-bad" }), "POLICY_BLOCKED");
    const dispute = f.finance.attachDisputeEvidence(f.actor, { disputeId: "dispute-1", evidenceId: "delivery-summary", category: "delivery", artifactSha256: TEST_DIGEST, containsFaceMedia: false, containsChildData: false, containsPrivateConversation: false, expiresAt: "2026-09-01T00:00:00Z", idempotencyKey: "b91-r02" });
    assert.equal((dispute.evidence as readonly JsonObject[])[0]?.minimized, true);
  });
  await t.test("B91-R03 risk output is explainable queue-only advice", () => {
    const review = f.finance.recommendDisputeReview(f.actor, { disputeId: "dispute-1", recommendation: "prioritize", explanationCodes: ["deadline_near"], usesSensitiveOrBiometricSignals: false, idempotencyKey: "b91-r03" });
    assert.equal((review.riskRecommendation as JsonObject).effect, "queue_only");
  });
  await t.test("B91-R04 human decision plus signed terminal channel fact releases reserve", () => {
    const fact = f.fact("payment:chargeback", "payment.dispute.decision", "dispute-1", { disputeId: "dispute-1", outcome: "lost", amountMinor: 5_000, feeMinor: 100, refunded: false }, 2);
    const result = f.finance.decideDispute(f.reviewer, { disputeId: "dispute-1", decision: "accept_loss", explanation: "channel adjudication verified", channelDecisionFact: fact, feeMinor: 100, idempotencyKey: "b91-r04" });
    assert.equal(result.lossMinor, 5_000);
    assert.equal(result.reserveMinor, 0);
  });
  await t.test("B91-R05 thresholds trigger review without silent safety relaxation", () => {
    const metrics = f.finance.evaluateDisputeThresholds(f.reviewer, { merchantId: "merchant-1", disputeCount: 10, transactionCount: 100, falsePositiveBasisPoints: 600, thresholdBasisPoints: 900, idempotencyKey: "b91-r05" });
    assert.equal(metrics.policyReviewRequired, true);
    assert.equal(metrics.automaticSafetyRelaxation, false);
  });
  f.repository.close();
});

test("B92 dedicated partner settlement engine satisfies five mandatory semantics", async (t) => {
  const f = commercialTestFixture();
  await t.test("B92-R01 versioned server contract determines commission and withholding", () => {
    const contract = f.finance.configurePartnerContract(f.reviewer, { partnerId: "partner-1", contractVersion: "contract-v1", effectiveFrom: "2026-01-01", effectiveUntil: "2026-12-31", commissionBasisPoints: 1_000, tierThresholdMinor: 10_000, tierCommissionBasisPoints: 1_500, withholdingBasisPoints: 100, holdbackBasisPoints: 200, refundWindowDays: 30, idempotencyKey: "b92-r01" });
    assert.equal(contract.status, "approved");
  });
  let payout: JsonObject;
  await t.test("B92-R02 period statement itemizes revenue/refunds/fees/tax/holdback/net", () => {
    payout = f.finance.createPayoutStatement(f.actor, { statementId: "payout-1", partnerId: "partner-1", contractVersion: "contract-v1", currency: "CNY", period: "2026-08", lines: [{ orderId: "order-1", revenueMinor: 20_000, refundMinor: 1_000, feeMinor: 500, attributed: true }], adjustmentsMinor: 0, idempotencyKey: "b92-r02" });
    const line = (payout.lines as readonly JsonObject[])[0];
    assert.equal(line?.rateBasisPoints, 1_500);
    assert.ok(Number(payout.netPayableMinor) > 0);
  });
  await t.test("B92-R03 payout approval uses two-person control and durable state", () => {
    const bank = f.fact("bank:payout", "partner.bank-account", "partner-1", { partnerId: "partner-1", accountToken: "vault:acct-1", verified: true, changedAt: "2026-08-26T00:00:00Z" });
    const approved = f.finance.approvePayout(f.reviewer, { statementId: "payout-1", approverIds: ["a1", "a2"], bankAccountFact: bank, coolingEndsAt: "2026-08-27T00:00:00Z", idempotencyKey: "b92-r03" });
    assert.equal(approved.state, "approved");
  });
  await t.test("B92-R04 signed payment binds verified vault account after cooling", () => {
    const fact = f.fact("bank:payout", "partner.payout", "payout-1", { statementId: "payout-1", amountMinor: payout.netPayableMinor, currency: "CNY", status: "paid", providerPaymentId: "bank-payment-1" }, 2);
    const paid = f.finance.applyPayoutFact(f.actor, fact, "b92-r04");
    assert.equal(paid.state, "paid");
    assert.equal(paid.providerPaymentId, "bank-payment-1");
  });
  await t.test("B92-R05 withholding document links paid settlement and bank reconciliation", () => {
    const result = f.finance.issueWithholdingDocument(f.reviewer, "payout-1", "withholding-1", TEST_DIGEST, "b92-r05");
    assert.equal(result.withholdingDocumentId, "withholding-1");
    assert.equal(result.reconciliationState, "bank_pending");
  });
  f.repository.close();
});

test("B93 dedicated FinOps engine satisfies five mandatory semantics", async (t) => {
  const f = commercialTestFixture();
  await t.test("B93-R01 signed provider costs are reconcilable facts", () => {
    const fact = f.fact("vendor:cost", "cost.vendor", "cost-1", { costEventId: "cost-1", category: "printing", amountMinor: 10_001, currency: "CNY", projectId: "project-1", orderId: "order-1", tenantId: "tenant-a", partnerId: "partner-1", channel: "web", region: "CN", model: "none", product: "book" });
    const cost = f.finance.recordCostEvent(f.actor, fact, "b93-r01");
    assert.equal(cost.provider, "vendor:cost");
    assert.equal(cost.allocated, false);
  });
  await t.test("B93-R02 versioned rules allocate exact cost across dimensions", () => {
    f.finance.configureAllocationRule(f.reviewer, { ruleId: "allocate-print", version: "v1", category: "printing", dimensions: ["order", "product"], allocations: [{ target: "order-1", basisPoints: 6_000 }, { target: "product-book", basisPoints: 4_000 }], effectiveFrom: "2026-01-01", idempotencyKey: "b93-r02-rule" });
    const allocated = f.finance.allocateCost(f.actor, "cost-1", "allocate-print", "v1", "b93-r02");
    assert.equal((allocated.allocations as readonly JsonObject[]).reduce((sum, item) => sum + Number(item.amountMinor), 0), 10_001);
  });
  await t.test("B93-R03 budgets never disable safety or cancel paid work", () => {
    expectCode(() => f.finance.evaluateBudget(f.actor, { budgetId: "budget-unsafe", period: "2026-08", limitMinor: 100, actualMinor: 200, projectedMinor: 300, action: "disable_safety", idempotencyKey: "b93-r03-bad" }), "POLICY_BLOCKED");
    const result = f.finance.evaluateBudget(f.actor, { budgetId: "budget-1", period: "2026-08", limitMinor: 100, actualMinor: 200, projectedMinor: 300, action: "manual_approval", idempotencyKey: "b93-r03" });
    assert.equal(result.safetyControlsPreserved, true);
  });
  await t.test("B93-R04 profit uses recognized revenue and complete cost stack, not cash", () => {
    const result = f.finance.profitability({ recognizedRevenueMinor: 10_000, refundsMinor: 500, partnerShareMinor: 1_000, acquisitionMinor: 500, serviceMinor: 1_000, fulfillmentMinor: 2_000, cashCollectedMinor: 50_000 });
    assert.equal(result.profitMinor, 5_000);
    assert.equal(result.cashCollectedExcludedFromProfit, true);
  });
  await t.test("B93-R05 forecast labels assumptions, confidence, sensitivity, and root cause", () => {
    const forecast = f.finance.forecastCost(f.actor, { forecastId: "forecast-1", budgetMinor: 10_000, forecastMinor: 12_000, assumptions: ["volume-flat"], confidenceBasisPoints: 8_000, sensitivityBasisPoints: 1_000, rootCauseCodes: ["print-rate-rise"], idempotencyKey: "b93-r05" });
    assert.equal(forecast.estimateClearlyLabeled, true);
    assert.equal(forecast.varianceMinor, 2_000);
  });
  f.repository.close();
});

test("B94 dedicated month-close engine satisfies five mandatory semantics", async (t) => {
  const f = commercialTestFixture();
  configureLedger(f.finance, f.reviewer);
  const domains = ["payment", "bank", "partner", "vendor", "deferred", "revenue", "tax", "dispute", "reserve", "fx", "exception"] as const;
  await t.test("B94-R01 close checklist binds owners, dependencies, thresholds, approvals", () => {
    const close = f.finance.createCloseChecklist(f.reviewer, { closeId: "close-2026-08", legalEntityId: "entity-cn", currency: "CNY", period: "2026-08", tasks: domains.map((domain, index) => ({ taskId: `task-${index}`, domain, ownerId: `owner-${index}`, dependencyTaskIds: index === 0 ? [] : [`task-${index - 1}`], status: "complete", evidenceSha256: TEST_DIGEST })), materialityMinor: 100, idempotencyKey: "b94-r01" });
    assert.equal(close.state, "ready");
  });
  await t.test("B94-R02 every required reconciliation/tax/revenue/reserve/FX domain gates close", () => {
    const closed = f.finance.hardClose(f.reviewer, { closeId: "close-2026-08", approverIds: ["a1", "a2"], idempotencyKey: "b94-r02" });
    assert.equal(closed.state, "hard_closed");
    assert.equal((closed.tasks as readonly JsonObject[]).length, 11);
  });
  let exported: JsonObject;
  await t.test("B94-R03 versioned encrypted accounting adapter exports controlled totals", () => {
    exported = f.finance.createAccountingExport(f.reviewer, { exportId: "export-1", closeId: "close-2026-08", adapterId: "erp-main", adapterVersion: "v1", encryptionKeyReference: "kms:finance-export", idempotencyKey: "b94-r03" });
    assert.equal((exported.control as JsonObject).debitMinor, (exported.control as JsonObject).creditMinor);
  });
  await t.test("B94-R04 signed ERP acknowledgement binds exact export digest", () => {
    const fact = f.fact("erp:main", "accounting.export-ack", "export-1", { exportId: "export-1", exportSha256: exported.exportSha256, status: "accepted", providerBatchId: "erp-batch-1" });
    const result = f.finance.acknowledgeAccountingExport(f.actor, fact, "b94-r04");
    assert.equal(result.state, "accepted");
  });
  await t.test("B94-R05 minimized audit package hashes policy/source/reconciliation/access evidence", () => {
    const result = f.finance.createAuditPackage(f.reviewer, { closeId: "close-2026-08", policyVersions: ["accounting-v1", "retention-v1"], accessLogSha256: TEST_DIGEST, changeLogSha256: TEST_DIGEST_B, expiresAt: "2026-09-30T00:00:00Z", idempotencyKey: "b94-r05" });
    assert.match(String(result.auditPackageSha256), /^[a-f0-9]{64}$/);
    assert.equal(result.sensitiveFieldsMinimized, true);
  });
  f.repository.close();
});
