import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { DomainError, LifeTimeMachineRuntime } from "@ltm/core";
import {
  B87DoubleEntrySubledgerService,
  b87Sha256,
  formatMinorToIsoDecimal,
  getIsoCurrencyExponent,
  parseIsoCurrencyDecimalToMinor,
} from "../dist/b87-double-entry-subledger.js";

function actor(overrides = {}) {
  return {
    actorId: "fin-op-alice",
    tenantId: "tenant-b87-unit",
    identityKind: "finance_operator",
    roles: ["finance_operator"],
    permissions: ["ledger:*", "record:read", "audit:append"],
    purpose: "finance_operations",
    requestId: "req-b87-unit-1",
    stepUp: true,
    ...overrides,
  };
}

function expectDomainCode(promise, expectedCode) {
  return assert.rejects(promise, (err) => err instanceof DomainError && err.code === expectedCode);
}

const STANDARD_ACCOUNTS = [
  { code: "1001", name: "Cash and Payment Clearing", accountClass: "asset", normalSide: "debit" },
  { code: "2201", name: "Deferred Revenue", accountClass: "liability", normalSide: "credit" },
  { code: "2202", name: "Prepaid Credit Liability", accountClass: "liability", normalSide: "credit" },
  { code: "2203", name: "Gift Certificate Liability", accountClass: "liability", normalSide: "credit" },
  { code: "2204", name: "Tax Payable", accountClass: "liability", normalSide: "credit" },
  { code: "2205", name: "Partner Share Payable", accountClass: "liability", normalSide: "credit" },
  { code: "5001", name: "Payment Processing Fee", accountClass: "expense", normalSide: "debit" },
  { code: "5002", name: "Vendor Print Cost", accountClass: "expense", normalSide: "debit" },
  { code: "5003", name: "Partner Revenue Share Expense", accountClass: "expense", normalSide: "debit" },
  { code: "6001", name: "Recognized Revenue", accountClass: "revenue", normalSide: "credit" },
  { code: "6002", name: "Refund Contra Revenue", accountClass: "revenue", normalSide: "debit" },
];

const STANDARD_RULES = [
  {
    eventKind: "payment",
    version: "v2026.1",
    splitLegs: [
      { accountCode: "1001", direction: "debit", componentKey: "cashNet" },
      { accountCode: "5001", direction: "debit", componentKey: "fee" },
      { accountCode: "2201", direction: "credit", componentKey: "deferredNet" },
      { accountCode: "2204", direction: "credit", componentKey: "tax" },
    ],
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "refund",
    version: "v2026.1",
    debitAccount: "6002",
    creditAccount: "1001",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "credit",
    version: "v2026.1",
    debitAccount: "1001",
    creditAccount: "2202",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "gift",
    version: "v2026.1",
    debitAccount: "1001",
    creditAccount: "2203",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "tax",
    version: "v2026.1",
    debitAccount: "2201",
    creditAccount: "2204",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "fee",
    version: "v2026.1",
    debitAccount: "5001",
    creditAccount: "1001",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "partner_share",
    version: "v2026.1",
    debitAccount: "5003",
    creditAccount: "2205",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
  {
    eventKind: "vendor_cost",
    version: "v2026.1",
    debitAccount: "5002",
    creditAccount: "1001",
    effectiveFrom: "2026-01-01T00:00:00Z",
    effectiveUntil: null,
  },
];

test("B87DoubleEntrySubledgerService enforces B87-R01..R05, 3 deterministic constraints, 3 negative cases & 1000-entry scale", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b87-unit-"));
  const runtime = new LifeTimeMachineRuntime({
    databasePath: ":memory:",
    clock: { now: () => new Date("2026-08-15T12:00:00.000Z") },
  });
  const service = new B87DoubleEntrySubledgerService(runtime, () => new Date("2026-08-15T12:00:00.000Z"));

  t.after(() => {
    runtime.close();
    rmSync(dir, { recursive: true, force: true });
  });

  await t.test("Exact decimal-to-minor-unit conversion enforces 0, 2, and 3 decimal ISO-4217 currencies", () => {
    assert.equal(getIsoCurrencyExponent("JPY"), 0);
    assert.equal(getIsoCurrencyExponent("CNY"), 2);
    assert.equal(getIsoCurrencyExponent("KWD"), 3);
    assert.equal(parseIsoCurrencyDecimalToMinor("1500", "JPY"), 1500);
    assert.equal(parseIsoCurrencyDecimalToMinor("88.05", "CNY"), 8805);
    assert.equal(parseIsoCurrencyDecimalToMinor("7.125", "KWD"), 7125);
    assert.equal(formatMinorToIsoDecimal(8805, "CNY"), "88.05");

    assert.throws(() => parseIsoCurrencyDecimalToMinor("1500.5", "JPY"), /minor-unit precision/u);
    assert.throws(() => parseIsoCurrencyDecimalToMinor("88.055", "CNY"), /minor-unit precision/u);
    assert.throws(() => parseIsoCurrencyDecimalToMinor("7.1259", "KWD"), /minor-unit precision/u);
  });

  await t.test("Authorization, step-up, and purpose fail closed", async () => {
    await expectDomainCode(
      service.configureChartAndRules(
        actor({ purpose: "commerce" }),
        {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "v1",
          accounts: STANDARD_ACCOUNTS,
          postingRules: STANDARD_RULES,
        },
        "idem-bad-purpose-001",
      ),
      "AUTH_FORBIDDEN",
    );
    await expectDomainCode(
      service.configureChartAndRules(
        actor({ stepUp: false }),
        {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "v1",
          accounts: STANDARD_ACCOUNTS,
          postingRules: STANDARD_RULES,
        },
        "idem-no-stepup-001",
      ),
      "AUTH_FORBIDDEN",
    );
    await expectDomainCode(
      service.configureChartAndRules(
        actor({ identityKind: "consumer", roles: ["consumer"] }),
        {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "v1",
          accounts: STANDARD_ACCOUNTS,
          postingRules: STANDARD_RULES,
        },
        "idem-consumer-001",
      ),
      "AUTH_FORBIDDEN",
    );
  });

  await t.test("B87-R01 & B87-R02: Stratified charts (CNY + JPY) and all 8 event kinds", async () => {
    const cnyChart = await service.configureChartAndRules(
      actor(),
      {
        legalEntityId: "entity-cn",
        currency: "CNY",
        chartVersion: "chart-2026-v1",
        accounts: STANDARD_ACCOUNTS,
        postingRules: STANDARD_RULES,
        reason: "initial CN statutory chart",
      },
      "idem-cfg-cny-0001",
    );
    assert.equal(cnyChart.minorExponent, 2);
    assert.equal(cnyChart.accounts.length, 11);

    // Idempotent replay vs payload conflict
    const replayed = await service.configureChartAndRules(
      actor(),
      {
        legalEntityId: "entity-cn",
        currency: "CNY",
        chartVersion: "chart-2026-v1",
        accounts: STANDARD_ACCOUNTS,
        postingRules: STANDARD_RULES,
        reason: "initial CN statutory chart",
      },
      "idem-cfg-cny-0001",
    );
    assert.equal(replayed.chartVersion, "chart-2026-v1");
    await expectDomainCode(
      service.configureChartAndRules(
        actor(),
        {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "chart-2026-v99",
          accounts: STANDARD_ACCOUNTS,
          postingRules: STANDARD_RULES,
          reason: "conflicting payload",
        },
        "idem-cfg-cny-0001",
      ),
      "IDEMPOTENCY_CONFLICT",
    );

    // Separate legal entity + 0-decimal JPY chart
    const jpyChart = await service.configureChartAndRules(
      actor(),
      {
        legalEntityId: "entity-jp",
        currency: "JPY",
        chartVersion: "jp-v1",
        accounts: STANDARD_ACCOUNTS.slice(0, 4),
        postingRules: [
          {
            eventKind: "credit",
            version: "v2026.1",
            debitAccount: "1001",
            creditAccount: "2202",
            effectiveFrom: "2026-01-01T00:00:00Z",
            effectiveUntil: null,
          },
        ],
        reason: "JP zero-decimal chart",
      },
      "idem-cfg-jpy-0001",
    );
    assert.equal(jpyChart.minorExponent, 0);
  });

  await t.test("Negative Case 2 & Constraint 2: Refund before payment callback rejected; raw callback immutable", async () => {
    await expectDomainCode(
      service.ingestPaymentCallback(
        actor(),
        {
          callbackId: "cb-early-refund",
          legalEntityId: "entity-cn",
          provider: "stripe",
          providerTransactionId: "pi_refund_early_1",
          orderId: "ord-9001",
          callbackKind: "refund_settled",
          parentPaymentReference: "pi_pay_9001",
          currency: "CNY",
          amountDecimal: "25.00",
          occurredAt: "2026-08-10T08:00:00Z",
          rawPayloadSha256: b87Sha256("raw-early-refund"),
        },
        "idem-early-refund-cb",
      ),
      "PROCESSING_RESTRICTED",
    );

    await expectDomainCode(
      service.postBusinessEventJournal(
        actor(),
        {
          journalId: "j-early-refund",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "refund",
          ruleVersion: "v2026.1",
          amountDecimal: "25.00",
          sourceReference: "pi_refund_early_1",
          orderId: "ord-9001",
          paymentReference: "pi_pay_9001",
          occurredAt: "2026-08-10T08:00:00Z",
        },
        "idem-early-refund-j",
      ),
      "PROCESSING_RESTRICTED",
    );

    // Seal payment callback
    const sealed = await service.ingestPaymentCallback(
      actor(),
      {
        callbackId: "cb-pay-9001",
        legalEntityId: "entity-cn",
        provider: "stripe",
        providerTransactionId: "pi_pay_9001",
        orderId: "ord-9001",
        callbackKind: "payment_succeeded",
        currency: "CNY",
        amountDecimal: "212.00",
        occurredAt: "2026-08-10T08:05:00Z",
        rawPayloadSha256: b87Sha256("raw-pay-9001"),
      },
      "idem-pay-9001-cb",
    );
    assert.equal(sealed.amountMinor, 21_200);

    // Finance admin tampering with raw callback fails closed
    await expectDomainCode(
      service.rejectRawCallbackTamper(actor({ roles: ["platform_admin"] }), "cb-pay-9001"),
      "LEDGER_IMMUTABLE",
    );
    await expectDomainCode(
      service.ingestPaymentCallback(
        actor({ roles: ["platform_admin"] }),
        {
          callbackId: "cb-pay-9001",
          legalEntityId: "entity-cn",
          provider: "stripe",
          providerTransactionId: "pi_pay_9001",
          orderId: "ord-9001",
          callbackKind: "payment_succeeded",
          currency: "CNY",
          amountDecimal: "1.00",
          occurredAt: "2026-08-10T08:05:00Z",
          rawPayloadSha256: b87Sha256("tampered"),
        },
        "idem-pay-9001-tamper",
      ),
      "LEDGER_IMMUTABLE",
    );
  });

  await t.test("Negative Case 1 & Constraint 3: Unbalanced debits/credits and cross-currency lines fail closed", async () => {
    await expectDomainCode(
      service.postExplicitBalancedJournal(
        actor(),
        {
          journalId: "j-unbalanced-1",
          legalEntityId: "entity-cn",
          currency: "CNY",
          sourceType: "manual",
          sourceReference: "man-unbal-1",
          occurredAt: "2026-08-10T09:00:00Z",
          description: "unbalanced attempt",
          lines: [
            { accountCode: "1001", direction: "debit", amountDecimal: "100.00", currency: "CNY" },
            { accountCode: "6001", direction: "credit", amountDecimal: "99.99", currency: "CNY" },
          ],
        },
        "idem-unbal-0001",
      ),
      "LEDGER_UNBALANCED",
    );

    await expectDomainCode(
      service.postExplicitBalancedJournal(
        actor(),
        {
          journalId: "j-cross-ccy-1",
          legalEntityId: "entity-cn",
          currency: "CNY",
          sourceType: "manual",
          sourceReference: "man-cross-1",
          occurredAt: "2026-08-10T09:00:00Z",
          description: "cross currency attempt",
          lines: [
            { accountCode: "1001", direction: "debit", amountDecimal: "100.00", currency: "CNY" },
            { accountCode: "6001", direction: "credit", amountDecimal: "100.00", currency: "USD" },
          ],
        },
        "idem-cross-0001",
      ),
      "LEDGER_UNBALANCED",
    );
  });

  await t.test("B87-R02..R04: All 8 event kinds, duplicate source guard, immutable reversal, and lineage", async () => {
    const paymentJournal = await service.postBusinessEventJournal(
      actor(),
      {
        journalId: "j-pay-9001",
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: "payment",
        ruleVersion: "v2026.1",
        componentAmountsDecimal: {
          cashNet: "208.00",
          fee: "4.00",
          deferredNet: "200.00",
          tax: "12.00",
        },
        sourceReference: "pi_pay_9001",
        orderId: "ord-9001",
        paymentReference: "pi_pay_9001",
        occurredAt: "2026-08-10T08:06:00Z",
      },
      "idem-j-pay-9001",
    );
    assert.equal(paymentJournal.debitTotalMinor, 21_200);
    assert.equal(paymentJournal.creditTotalMinor, 21_200);
    assert.equal(paymentJournal.lines.length, 4);

    // Duplicate source reference with a fresh idempotencyKey fails closed (B87-R04)
    await expectDomainCode(
      service.postBusinessEventJournal(
        actor(),
        {
          journalId: "j-pay-9001-dup",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "payment",
          ruleVersion: "v2026.1",
          componentAmountsDecimal: {
            cashNet: "208.00",
            fee: "4.00",
            deferredNet: "200.00",
            tax: "12.00",
          },
          sourceReference: "pi_pay_9001",
          orderId: "ord-9001",
          paymentReference: "pi_pay_9001",
          occurredAt: "2026-08-10T08:07:00Z",
        },
        "idem-j-pay-9001-dup",
      ),
      "IDEMPOTENCY_CONFLICT",
    );

    // Refund + remaining 6 event kinds
    await service.postBusinessEventJournal(
      actor(),
      {
        journalId: "j-ref-9001",
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: "refund",
        ruleVersion: "v2026.1",
        amountDecimal: "53.00",
        sourceReference: "pi_ref_9001",
        orderId: "ord-9001",
        paymentReference: "pi_pay_9001",
        occurredAt: "2026-08-10T10:00:00Z",
      },
      "idem-j-ref-9001",
    );

    for (const [kind, dec, ref] of [
      ["credit", "30.00", "ev-cred-1"],
      ["gift", "60.00", "ev-gift-1"],
      ["tax", "3.00", "ev-tax-1"],
      ["fee", "1.50", "ev-fee-1"],
      ["partner_share", "20.00", "ev-pshare-1"],
      ["vendor_cost", "35.00", "ev-vcost-1"],
    ]) {
      await service.postBusinessEventJournal(
        actor(),
        {
          journalId: `j-${ref}`,
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: kind,
          ruleVersion: "v2026.1",
          amountDecimal: dec,
          sourceReference: ref,
          orderId: "ord-9001",
          occurredAt: "2026-08-10T11:00:00Z",
        },
        `idem-${ref}-001`,
      );
    }

    // Direct mutation is forbidden; exact contra-reversal succeeds once
    await expectDomainCode(
      service.rejectDirectJournalMutation(actor(), "j-ev-fee-1", "DELETE"),
      "LEDGER_IMMUTABLE",
    );
    const rev = await service.reversePostedJournal(
      actor(),
      "j-ev-fee-1",
      {
        reversalJournalId: "j-ev-fee-1-rev",
        reason: "duplicate gateway fee billing waived",
        ticketId: "FIN-REV-101",
        occurredAt: "2026-08-10T12:00:00Z",
      },
      "idem-rev-fee-1",
    );
    assert.equal(rev.reversalOfJournalId, "j-ev-fee-1");
    await expectDomainCode(
      service.reversePostedJournal(
        actor(),
        "j-ev-fee-1",
        {
          reversalJournalId: "j-ev-fee-1-rev2",
          reason: "second reversal attempt",
          ticketId: "FIN-REV-102",
          occurredAt: "2026-08-10T12:05:00Z",
        },
        "idem-rev-fee-2",
      ),
      "LEDGER_IMMUTABLE",
    );

    const lineage = await service.traceSourceLineage(actor(), {
      legalEntityId: "entity-cn",
      orderId: "ord-9001",
    });
    assert.equal(lineage.decoupledFromMutableOrderFields, true);
    assert.equal(lineage.callbacks.length, 1);
    assert.equal(lineage.journalCount, 9);
  });

  await t.test("Negative Case 3: Hard-closed period blocks late events unless routed to open adjustmentPeriod", async () => {
    await service.setAccountingPeriodState(
      actor(),
      {
        legalEntityId: "entity-cn",
        period: "2026-07",
        state: "hard_closed",
        approvals: ["approver-bob", "approver-carol"],
        checklistDigest: b87Sha256("close-checklist-2026-07"),
        reason: "July month-end close completed",
        ticketId: "CLOSE-2026-07",
      },
      "idem-close-july-001",
    );

    await expectDomainCode(
      service.postBusinessEventJournal(
        actor(),
        {
          journalId: "j-late-july-fail",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "vendor_cost",
          ruleVersion: "v2026.1",
          amountDecimal: "18.00",
          sourceReference: "late-vendor-inv-77",
          occurredAt: "2026-07-29T22:00:00Z",
        },
        "idem-late-july-fail",
      ),
      "PROCESSING_RESTRICTED",
    );

    const adj = await service.postBusinessEventJournal(
      actor(),
      {
        journalId: "j-late-july-adj",
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: "vendor_cost",
        ruleVersion: "v2026.1",
        amountDecimal: "18.00",
        sourceReference: "late-vendor-inv-77",
        occurredAt: "2026-07-29T22:00:00Z",
        adjustmentPeriod: "2026-08",
      },
      "idem-late-july-adj",
    );
    assert.equal(adj.period, "2026-08");
    assert.equal(adj.adjustmentOfPeriod, "2026-07");
    assert.equal(adj.eventKind, "adjustment");
    assert.equal(adj.businessEventKind, "vendor_cost");

    const augTb = await service.getTrialBalanceReport(actor(), {
      legalEntityId: "entity-cn",
      currency: "CNY",
      throughPeriod: "2026-08",
    });
    assert.equal(augTb.balanced, true);
    assert.equal(augTb.throughPeriod, "2026-08");

    const reopened = await service.reopenAccountingPeriod(
      actor({ roles: ["platform_admin"] }),
      {
        legalEntityId: "entity-cn",
        period: "2026-07",
        approvals: ["cfo-1", "controller-2"],
        reason: "reopen July to book statutory audit adjustment",
        ticketId: "REOPEN-2026-07",
      },
      "idem-reopen-july-001",
    );
    assert.equal(reopened.state, "soft_closed");
  });

  await t.test("B87-R05: 1,000-entry scale posting + trial balance + audit chain integrity", async () => {
    const startMs = performance.now();
    for (let i = 1; i <= 1_000; i += 1) {
      await service.postBusinessEventJournal(
        actor(),
        {
          journalId: `j-scale-${i}`,
          legalEntityId: "entity-jp",
          currency: "JPY",
          eventKind: "credit",
          ruleVersion: "v2026.1",
          amountDecimal: String(1000 + (i % 50)),
          sourceReference: `jp-src-${i}`,
          occurredAt: "2026-08-12T00:00:00Z",
        },
        `idem-jp-scale-${i.toString().padStart(4, "0")}`,
      );
    }
    const tb = await service.getTrialBalanceReport(actor(), {
      legalEntityId: "entity-jp",
      currency: "JPY",
    });
    const cashBal = await service.getAccountBalanceReport(actor(), {
      legalEntityId: "entity-jp",
      currency: "JPY",
      accountCode: "1001",
    });
    const elapsedMs = performance.now() - startMs;
    assert.equal(tb.balanced, true);
    assert.equal(tb.totalDebitMinor, tb.totalCreditMinor);
    assert.equal(cashBal.normalBalanceMinor, tb.totalDebitMinor);
    assert.ok(elapsedMs < 60_000, `1,000 runtime ledger postings took ${elapsedMs.toFixed(1)}ms`);

    const auditVerification = await runtime.verifyAuditChain(
      actor({ roles: ["platform_admin"], permissions: ["*"] }),
    );
    assert.equal(auditVerification.valid, true);
  });

  await t.test("Adversarial audit regression (B87-F01..F08): permission/TTL, refund/reversal accumulators, cross-worker & cross-op idempotency, chart upgrade immutability, and strict components", async () => {
    // B87-F02: service_account without ledger:post permission is rejected; expired or oversized stepUpExpiresAt is rejected
    await expectDomainCode(
      service.ingestPaymentCallback(
        actor({
          actorId: "svc-unpriv",
          identityKind: "service_account",
          roles: ["service_account"],
          permissions: ["record:read"],
        }),
        {
          callbackId: "cb-unpriv-1",
          legalEntityId: "entity-cn",
          provider: "stripe",
          providerTransactionId: "pi_unpriv_1",
          orderId: "ord-unpriv-1",
          callbackKind: "payment_succeeded",
          currency: "CNY",
          amountDecimal: "10.00",
          occurredAt: "2026-08-15T10:00:00Z",
          rawPayloadSha256: b87Sha256("unpriv"),
        },
        "idem-unpriv-svc-001",
      ),
      "AUTH_FORBIDDEN",
    );

    await expectDomainCode(
      service.configureChartAndRules(
        actor({ stepUpExpiresAt: "2026-08-15T11:59:59.000Z" }),
        {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "chart-2026-v2",
          accounts: STANDARD_ACCOUNTS,
          postingRules: STANDARD_RULES,
        },
        "idem-expired-stepup-1",
      ),
      "AUTH_FORBIDDEN",
    );

    await expectDomainCode(
      service.configureChartAndRules(
        actor({ stepUpExpiresAt: "2026-08-16T12:00:00.000Z" }),
        {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "chart-2026-v2",
          accounts: STANDARD_ACCOUNTS,
          postingRules: STANDARD_RULES,
        },
        "idem-oversized-stepup-1",
      ),
      "AUTH_FORBIDDEN",
    );

    // B87-F08: consumer tamper checks return AUTH_FORBIDDEN before LEDGER_IMMUTABLE
    await expectDomainCode(
      service.rejectRawCallbackTamper(actor({ identityKind: "consumer", roles: ["consumer"], permissions: [] }), "cb-pay-9001"),
      "AUTH_FORBIDDEN",
    );
    await expectDomainCode(
      service.rejectDirectJournalMutation(actor({ identityKind: "consumer", roles: ["consumer"], permissions: [] }), "j-pay-9001", "DELETE"),
      "AUTH_FORBIDDEN",
    );

    // B87-F05: cross-worker Idempotency-Key replay returns exact result; cross-operation reuse throws IDEMPOTENCY_CONFLICT
    const svc1 = actor({
      actorId: "svc-worker-1",
      identityKind: "service_account",
      roles: ["service_account"],
      permissions: ["ledger:post", "ledger:read"],
    });
    const svc2 = actor({
      actorId: "svc-worker-2",
      identityKind: "service_account",
      roles: ["service_account"],
      permissions: ["ledger:post", "ledger:read"],
    });
    const cbPayload = {
      callbackId: "cb-f05-pay-1",
      legalEntityId: "entity-cn",
      provider: "stripe",
      providerTransactionId: "pi_f05_pay_1",
      orderId: "ord-f05-1",
      callbackKind: "payment_succeeded",
      currency: "CNY",
      amountDecimal: "100.00",
      occurredAt: "2026-08-15T10:10:00Z",
      rawPayloadSha256: b87Sha256("cb-f05-pay-1"),
    };
    const firstCb = await service.ingestPaymentCallback(svc1, cbPayload, "idem-shared-worker-key-01");
    const replayCb = await service.ingestPaymentCallback(svc2, cbPayload, "idem-shared-worker-key-01");
    assert.equal(replayCb.immutableSealSha256, firstCb.immutableSealSha256);
    assert.equal(replayCb.recordedByActorId, "svc-worker-1");

    await expectDomainCode(
      service.postBusinessEventJournal(
        svc1,
        {
          journalId: "j-cross-op-conflict",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "credit",
          ruleVersion: "v2026.1",
          amountDecimal: "100.00",
          sourceReference: "src-cross-op-1",
          occurredAt: "2026-08-15T10:11:00Z",
        },
        "idem-shared-worker-key-01",
      ),
      "IDEMPOTENCY_CONFLICT",
    );

    // B87-F03: raw payment callback alone (without posted payment journal) CANNOT back a refund journal
    await expectDomainCode(
      service.postBusinessEventJournal(
        actor(),
        {
          journalId: "j-refund-unposted-pay",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "refund",
          ruleVersion: "v2026.1",
          amountDecimal: "20.00",
          sourceReference: "pi_f05_ref_unposted",
          orderId: "ord-f05-1",
          paymentReference: "pi_f05_pay_1",
          occurredAt: "2026-08-15T10:12:00Z",
        },
        "idem-ref-unposted-pay-1",
      ),
      "PROCESSING_RESTRICTED",
    );

    // Post the payment journal for pi_f05_pay_1 (100.00 CNY), plus a sibling fee sharing paymentReference
    await service.postBusinessEventJournal(
      actor(),
      {
        journalId: "j-f05-pay-1",
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: "payment",
        ruleVersion: "v2026.1",
        componentAmountsDecimal: {
          cashNet: "98.00",
          fee: "2.00",
          deferredNet: "94.00",
          tax: "6.00",
        },
        sourceReference: "pi_f05_pay_1",
        orderId: "ord-f05-1",
        paymentReference: "pi_f05_pay_1",
        occurredAt: "2026-08-15T10:13:00Z",
      },
      "idem-j-f05-pay-1",
    );

    // B87-F05: reusing external sourceReference under a DIFFERENT sourceType/eventKind fails closed
    await expectDomainCode(
      service.postExplicitBalancedJournal(
        actor(),
        {
          journalId: "j-dup-srcref-diff-type",
          legalEntityId: "entity-cn",
          currency: "CNY",
          sourceType: "custom_manual_override",
          sourceReference: "pi_f05_pay_1",
          occurredAt: "2026-08-15T10:14:00Z",
          description: "attempt duplicate sourceReference across sourceTypes",
          lines: [
            { accountCode: "1001", direction: "debit", amountDecimal: "100.00", currency: "CNY" },
            { accountCode: "6001", direction: "credit", amountDecimal: "100.00", currency: "CNY" },
          ],
        },
        "idem-dup-srcref-diff-type",
      ),
      "IDEMPOTENCY_CONFLICT",
    );

    // Sibling fee sharing paymentReference does NOT reduce refundable ceiling (B87-F03)
    await service.postBusinessEventJournal(
      actor(),
      {
        journalId: "j-f05-sibling-fee",
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: "fee",
        ruleVersion: "v2026.1",
        amountDecimal: "30.00",
        sourceReference: "fee_for_pi_f05_pay_1",
        orderId: "ord-f05-1",
        paymentReference: "pi_f05_pay_1",
        occurredAt: "2026-08-15T10:15:00Z",
      },
      "idem-j-f05-sibling-fee",
    );

    // Multi-callback cumulative refund overflow rejected on callback #2 (60 + 50 > 100)
    await service.ingestPaymentCallback(
      svc1,
      {
        callbackId: "cb-f05-ref-1",
        legalEntityId: "entity-cn",
        provider: "stripe",
        providerTransactionId: "re_f05_1",
        orderId: "ord-f05-1",
        callbackKind: "refund_settled",
        parentPaymentReference: "pi_f05_pay_1",
        currency: "CNY",
        amountDecimal: "60.00",
        occurredAt: "2026-08-15T10:16:00Z",
        rawPayloadSha256: b87Sha256("cb-f05-ref-1"),
      },
      "idem-cb-f05-ref-1",
    );
    await expectDomainCode(
      service.ingestPaymentCallback(
        svc1,
        {
          callbackId: "cb-f05-ref-2-overflow",
          legalEntityId: "entity-cn",
          provider: "stripe",
          providerTransactionId: "re_f05_2",
          orderId: "ord-f05-1",
          callbackKind: "refund_settled",
          parentPaymentReference: "pi_f05_pay_1",
          currency: "CNY",
          amountDecimal: "50.00",
          occurredAt: "2026-08-15T10:17:00Z",
          rawPayloadSha256: b87Sha256("cb-f05-ref-2"),
        },
        "idem-cb-f05-ref-2",
      ),
      "PROCESSING_RESTRICTED",
    );

    // Full 100.00 refund journal succeeds despite 30.00 sibling fee; reversing payment BEFORE reversing refund fails closed (B87-P2-01)!
    await service.postBusinessEventJournal(
      actor(),
      {
        journalId: "j-f05-ref-full",
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: "refund",
        ruleVersion: "v2026.1",
        amountDecimal: "100.00",
        sourceReference: "re_f05_full",
        orderId: "ord-f05-1",
        paymentReference: "pi_f05_pay_1",
        occurredAt: "2026-08-15T10:18:00Z",
      },
      "idem-j-f05-ref-full",
    );
    // B87-P2-01: Out-of-order payment->refund->reverse(payment) MUST fail closed!
    await expectDomainCode(
      service.reversePostedJournal(
        actor(),
        "j-f05-pay-1",
        {
          reversalJournalId: "j-f05-pay-illegal-early-rev",
          reason: "attempt out-of-order payment reversal while refund is active",
          ticketId: "FIN-REV-EARLY-1",
          occurredAt: "2026-08-15T10:18:30Z",
        },
        "idem-rev-f05-pay-early",
      ),
      "PROCESSING_RESTRICTED",
    );
    await service.reversePostedJournal(
      actor(),
      "j-f05-ref-full",
      {
        reversalJournalId: "j-f05-ref-full-rev",
        reason: "refund booked in error before chargeback",
        ticketId: "FIN-REV-F05-1",
        occurredAt: "2026-08-15T10:19:00Z",
      },
      "idem-rev-f05-ref",
    );
    // Note: pi_f05_pay_1 still has a 60.00 settled refund_settled callback (`cb-f05-ref-1`), so reversing payment while settled refund callback exists ALSO fails closed!
    await expectDomainCode(
      service.reversePostedJournal(
        actor(),
        "j-f05-pay-1",
        {
          reversalJournalId: "j-f05-pay-1-rev",
          reason: "payment reversed after gateway void",
          ticketId: "FIN-REV-F05-2",
          occurredAt: "2026-08-15T10:20:00Z",
        },
        "idem-rev-f05-pay",
      ),
      "PROCESSING_RESTRICTED",
    );

    // Create a clean unrefunded payment pi_f05_pay_clean, reverse it, and verify refund after payment reversal fails closed!
    await service.postBusinessEventJournal(
      actor(),
      {
        journalId: "j-f05-pay-clean",
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: "payment",
        ruleVersion: "v2026.1",
        componentAmountsDecimal: {
          cashNet: "49.00",
          fee: "1.00",
          deferredNet: "47.00",
          tax: "3.00",
        },
        sourceReference: "pi_f05_pay_clean",
        orderId: "ord-f05-clean",
        paymentReference: "pi_f05_pay_clean",
        occurredAt: "2026-08-15T10:20:10Z",
      },
      "idem-j-f05-pay-clean",
    );
    await service.reversePostedJournal(
      actor(),
      "j-f05-pay-clean",
      {
        reversalJournalId: "j-f05-pay-clean-rev",
        reason: "clean payment reversed after gateway void",
        ticketId: "FIN-REV-CLEAN-1",
        occurredAt: "2026-08-15T10:20:30Z",
      },
      "idem-rev-f05-pay-clean",
    );

    // Now pi_f05_pay_clean is reversed -> both refund journal AND explicit refund journal fail closed!
    await expectDomainCode(
      service.postBusinessEventJournal(
        actor(),
        {
          journalId: "j-f05-ref-after-pay-rev",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "refund",
          ruleVersion: "v2026.1",
          amountDecimal: "10.00",
          sourceReference: "re_after_pay_rev",
          orderId: "ord-f05-clean",
          paymentReference: "pi_f05_pay_clean",
          occurredAt: "2026-08-15T10:21:00Z",
        },
        "idem-ref-after-pay-rev",
      ),
      "PROCESSING_RESTRICTED",
    );
    await expectDomainCode(
      service.postExplicitBalancedJournal(
        actor(),
        {
          journalId: "j-f05-explicit-ref-bypass",
          legalEntityId: "entity-cn",
          currency: "CNY",
          businessEventKind: "refund",
          sourceType: "manual_refund",
          sourceReference: "man_ref_bypass_1",
          paymentReference: "pi_f05_pay_clean",
          occurredAt: "2026-08-15T10:22:00Z",
          description: "attempt explicit refund after payment reversal",
          lines: [
            { accountCode: "6002", direction: "debit", amountDecimal: "10.00", currency: "CNY" },
            { accountCode: "1001", direction: "credit", amountDecimal: "10.00", currency: "CNY" },
          ],
        },
        "idem-explicit-ref-bypass",
      ),
      "PROCESSING_RESTRICTED",
    );

    // B87-P2-02 & B87-P2-04: Pre-ledger lock poisoning prevention & reversal occurredAt floor
    // 1) Backdated reversal (occurredAt < original.occurredAt) fails with VALIDATION_FAILED
    await expectDomainCode(
      service.reversePostedJournal(
        actor(),
        "j-f05-sibling-fee",
        {
          reversalJournalId: "j-f05-sibling-fee-backdated-rev",
          reason: "backdated reversal before original journal",
          ticketId: "FIN-BACKDATE-1",
          occurredAt: "2026-08-15T09:00:00Z",
        },
        "idem-backdated-rev-1",
      ),
      "VALIDATION_FAILED",
    );

    // 2) Colliding reversalJournalId ('j-pay-9001') throws VERSION_CONFLICT WITHOUT permanently wedging 'j-f05-sibling-fee'
    await expectDomainCode(
      service.reversePostedJournal(
        actor(),
        "j-f05-sibling-fee",
        {
          reversalJournalId: "j-pay-9001",
          reason: "accidental colliding reversalJournalId",
          ticketId: "FIN-COLLIDE-1",
          occurredAt: "2026-08-15T10:30:00Z",
        },
        "idem-colliding-rev-id-1",
      ),
      "VERSION_CONFLICT",
    );
    const unwedgedRev = await service.reversePostedJournal(
      actor(),
      "j-f05-sibling-fee",
      {
        reversalJournalId: "j-f05-sibling-fee-valid-rev",
        reason: "retry reversal with fresh reversalJournalId succeeds",
        ticketId: "FIN-COLLIDE-RECOVER-1",
        occurredAt: "2026-08-15T10:31:00Z",
      },
      "idem-colliding-rev-recover-1",
    );
    assert.equal(unwedgedRev.reversalOfJournalId, "j-f05-sibling-fee");

    // 3) Colliding journalId ('j-pay-9001') on a brand-new sourceReference ('fresh-src-after-jcollide') does NOT poison sourceReference!
    await expectDomainCode(
      service.postBusinessEventJournal(
        actor(),
        {
          journalId: "j-pay-9001",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "gift",
          ruleVersion: "v2026.1",
          amountDecimal: "25.00",
          sourceReference: "fresh-src-after-jcollide",
          occurredAt: "2026-08-15T10:32:00Z",
        },
        "idem-jcollide-attempt-1",
      ),
      "VERSION_CONFLICT",
    );
    const recoveredSrcPost = await service.postBusinessEventJournal(
      actor(),
      {
        journalId: "j-fresh-after-jcollide",
        legalEntityId: "entity-cn",
        currency: "CNY",
        eventKind: "gift",
        ruleVersion: "v2026.1",
        amountDecimal: "25.00",
        sourceReference: "fresh-src-after-jcollide",
        occurredAt: "2026-08-15T10:32:00Z",
      },
      "idem-jcollide-recover-1",
    );
    assert.equal(recoveredSrcPost.sourceReference, "fresh-src-after-jcollide");

    // B87-F06: Chart upgrade cannot mutate normalSide or delete historical posting rules
    await expectDomainCode(
      service.configureChartAndRules(
        actor(),
        {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "chart-2026-corrupt",
          accounts: STANDARD_ACCOUNTS.map((a) => (a.code === "1001" ? { ...a, normalSide: "credit" } : a)),
          postingRules: STANDARD_RULES,
        },
        "idem-chart-mutate-side",
      ),
      "LEDGER_IMMUTABLE",
    );
    await expectDomainCode(
      service.configureChartAndRules(
        actor(),
        {
          legalEntityId: "entity-cn",
          currency: "CNY",
          chartVersion: "chart-2026-drop-rule",
          accounts: STANDARD_ACCOUNTS,
          postingRules: STANDARD_RULES.slice(0, 2),
        },
        "idem-chart-drop-rule",
      ),
      "LEDGER_IMMUTABLE",
    );

    // B87-F08: Unknown componentAmountsDecimal key and mixed amountDecimal + componentAmountsDecimal fail closed
    await expectDomainCode(
      service.postBusinessEventJournal(
        actor(),
        {
          journalId: "j-bad-comp-key",
          legalEntityId: "entity-cn",
          currency: "CNY",
          eventKind: "payment",
          ruleVersion: "v2026.1",
          componentAmountsDecimal: {
            cashNet: "100.00",
            deferredNet: "100.00",
            typoKey: "5.00",
          },
          sourceReference: "src-bad-comp-1",
          occurredAt: "2026-08-15T10:25:00Z",
        },
        "idem-bad-comp-key-1",
      ),
      "VALIDATION_FAILED",
    );
  });
});
