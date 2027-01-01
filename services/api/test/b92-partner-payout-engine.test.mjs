import assert from "node:assert/strict";
import test from "node:test";

import {
  B92DomainError,
  buildB92WithholdingDocument,
  computeB92PayoutStatement,
  transitionB92PayoutState,
  verifyB92PayoutBankAccount,
} from "../dist/b92-partner-payout-engine.js";

test("B92 prioritizes consumer refunds & post-window clawbacks and blocks client rate overrides", () => {
  assert.throws(
    () =>
      computeB92PayoutStatement({
        contractVersion: "v2",
        grossOrderRevenueMinor: 100_000,
        consumerRefundsInWindowMinor: 10_000,
        latePostWindowRefundsClawbackMinor: 20_000,
        authoritativeCommissionRateBps: 1500,
        clientSuppliedRateBps: 3000,
        platformFeeMinor: 500,
        withholdingTaxBps: 1000,
        reserveHoldbackBps: 500,
      }),
    (err) => err instanceof B92DomainError && err.code === "B92_CLIENT_RATE_OVERRIDE_FORBIDDEN",
  );

  const stmt = computeB92PayoutStatement({
    contractVersion: "v2",
    grossOrderRevenueMinor: 100_000,
    consumerRefundsInWindowMinor: 10_000,
    latePostWindowRefundsClawbackMinor: 20_000,
    authoritativeCommissionRateBps: 1000,
    platformFeeMinor: 200,
    withholdingTaxBps: 1000,
    reserveHoldbackBps: 500,
  });
  assert.equal(stmt.netCommissionableMinor, 70_000);
  assert.equal(stmt.grossCommissionMinor, 7_000);
  assert.equal(stmt.netPayableMinor, 7_000 - 200 - 700 - 350);
});

test("B92 blocks tampered/cooling-off bank accounts, partner edits to approved statements, and duplicate payouts", () => {
  assert.throws(
    () =>
      verifyB92PayoutBankAccount({
        accountVerified: true,
        expectedAccountDigestSha256: "abc",
        actualAccountDigestSha256: "tampered",
        changedAtMs: 0,
        coolingOffDurationMs: 1000,
        nowMs: 5000,
      }),
    (err) => err instanceof B92DomainError && err.code === "B92_PAYOUT_ACCOUNT_TAMPERED_OR_UNVERIFIED",
  );

  assert.throws(
    () =>
      transitionB92PayoutState({
        currentState: "approved",
        targetState: "draft",
        actorRole: "partner",
        proposerActorId: "partner-1",
      }),
    (err) => err instanceof B92DomainError && err.code === "B92_APPROVED_STATEMENT_IMMUTABLE",
  );

  assert.throws(
    () =>
      transitionB92PayoutState({
        currentState: "paid",
        targetState: "paid",
        actorRole: "finance_operator",
        proposerActorId: "fin-1",
        secondApproverActorId: "fin-2",
        alreadyPaidExecutionExists: true,
      }),
    (err) => err instanceof B92DomainError && err.code === "B92_DUPLICATE_PAYOUT_FORBIDDEN",
  );

  const doc = buildB92WithholdingDocument({
    statementId: "st-1",
    partnerId: "p-1",
    grossCommissionMinor: 7_000,
    withholdingTaxMinor: 700,
    netPaidMinor: 5_750,
    contractTerminated: true,
    releasedReserveMinor: 350,
  });
  assert.equal(doc.finalNetDisbursementMinor, 6_100);
});
