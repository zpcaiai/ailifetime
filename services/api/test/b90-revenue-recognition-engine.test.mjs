import assert from "node:assert/strict";
import test from "node:test";

import {
  B90DomainError,
  applyB90RefundOrModification,
  buildB90RevenueReport,
  recognizeB90BreakageOnExpiry,
  recognizeB90MilestoneRevenue,
} from "../dist/b90-revenue-recognition-engine.js";

test("B90 blocks cash-only recognition, premature breakage, history overwrite, and unreversed refunds", () => {
  assert.throws(
    () =>
      recognizeB90MilestoneRevenue({
        cashCollectedOnlyWithoutMilestone: true,
        verifiedMilestoneReached: false,
        deferredBalanceMinor: 10_000,
        recognizeAmountMinor: 10_000,
        currentVersion: 1,
      }),
    (err) => err instanceof B90DomainError && err.code === "B90_CASH_ONLY_RECOGNITION_FORBIDDEN",
  );

  assert.throws(
    () =>
      recognizeB90BreakageOnExpiry({
        expiresAtMs: 2_000_000,
        nowMs: 1_500_000,
        legalPolicyReviewed: true,
        remainingLiabilityMinor: 3_000,
        currentVersion: 1,
      }),
    (err) => err instanceof B90DomainError && err.code === "B90_PREMATURE_BREAKAGE_FORBIDDEN",
  );

  const initial = [
    { version: 1, eventKind: "initial_deferral", deferredDeltaMinor: 10_000, recognizedDeltaMinor: 0, note: "init" },
    recognizeB90MilestoneRevenue({
      cashCollectedOnlyWithoutMilestone: false,
      verifiedMilestoneReached: true,
      deferredBalanceMinor: 10_000,
      recognizeAmountMinor: 6_000,
      currentVersion: 1,
    }),
  ];

  assert.throws(
    () =>
      applyB90RefundOrModification({
        priorEntries: initial,
        action: "refund",
        amountMinor: 6_000,
        reverseRecognizedMinor: 0,
      }),
    (err) => err instanceof B90DomainError && err.code === "B90_REFUND_REVENUE_REVERSAL_REQUIRED",
  );

  assert.throws(
    () =>
      applyB90RefundOrModification({
        priorEntries: initial,
        action: "upgrade",
        amountMinor: 2_000,
        reverseRecognizedMinor: 0,
        overwriteHistoryRequested: true,
      }),
    (err) => err instanceof B90DomainError && err.code === "B90_HISTORY_OVERWRITE_FORBIDDEN",
  );

  const afterRefund = applyB90RefundOrModification({
    priorEntries: initial,
    action: "refund",
    amountMinor: 6_000,
    reverseRecognizedMinor: 6_000,
  });
  assert.equal(afterRefund.length, 3);
  const report = buildB90RevenueReport({ activeMonthlySubscriptionsMinor: 2_000, entries: afterRefund });
  assert.equal(report.statutory.recognizedRevenueMinor, 0);
  assert.equal(report.statutory.deferredLiabilityMinor, 4_000);
  assert.equal(report.management.arrMinor, 24_000);
});
