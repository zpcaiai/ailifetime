import assert from "node:assert/strict";
import test from "node:test";
import {
  InMemoryPartnerSettlementRepository,
  PartnerMeteringSettlement,
  sha256,
  type RateContract,
  type SettlementRequest,
  type UsageEvent,
} from "./index.js";

const NOW = "2026-10-05T00:00:00.000Z";
const now = () => new Date(NOW);
const PARTNER = "partner-b34";

type UsageInput = Omit<UsageEvent, "previousSha256" | "eventSha256">;

function contract(overrides: Partial<RateContract> = {}): RateContract {
  return {
    id: "contract-b34",
    partnerId: PARTNER,
    currency: "CNY",
    version: 1,
    effectiveFrom: "2026-08-01T00:00:00.000Z",
    saasMinor: 1_000,
    includedUnits: 0,
    perUnitMinor: 100,
    minimumCommitmentMinor: 0,
    tiers: [],
    channelCommissionBasisPoints: 0,
    physicalRevenueShareBasisPoints: 0,
    ...overrides,
  };
}

function usage(overrides: Partial<UsageInput> = {}): UsageInput {
  return {
    id: "usage-1",
    partnerId: PARTNER,
    storeId: "store-1",
    customerPseudonym: "anon_3f9a1c7d2b84e605",
    sku: "artwork",
    model: "model-1",
    unit: "generation",
    quantity: 4,
    costMinor: 50,
    revenueMinor: 400,
    orderId: "order-1",
    currency: "CNY",
    occurredAt: "2026-08-10T00:00:00.000Z",
    ...overrides,
  };
}

function request(overrides: Partial<SettlementRequest> = {}): SettlementRequest {
  return {
    statementId: "statement-b34",
    partnerId: PARTNER,
    currency: "CNY",
    period: "2026-08",
    contractId: "contract-b34",
    contractVersion: 1,
    paymentsMinor: 400,
    refundsMinor: 0,
    chargebacksMinor: 0,
    printMinor: 0,
    taxMinor: 0,
    ...overrides,
  };
}

function fresh() {
  const repository = new InMemoryPartnerSettlementRepository();
  return { repository, service: new PartnerMeteringSettlement(repository, now) };
}

test("B34-R01 usage events require a valid currency, complete identifiers and an anonymous customer reference", async () => {
  const { service } = fresh();
  const first = await service.ingest(usage());
  assert.match(first.eventSha256, /^[a-f0-9]{64}$/u);
  const second = await service.ingest(usage({ id: "usage-2", orderId: "order-2" }));
  assert.equal(second.previousSha256, first.eventSha256);
  await assert.rejects(() => service.ingest(usage({ id: "usage-bad-currency", currency: "cny" })), /currency/);
  await assert.rejects(() => service.ingest(usage({ id: "usage-no-currency", currency: "" })), /currency/);
  await assert.rejects(() => service.ingest(usage({ id: "usage-email", customerPseudonym: "buyer@example.com" })), /anonymous/);
  await assert.rejects(() => service.ingest(usage({ id: "usage-phone", customerPseudonym: "13800138000" })), /anonymous/);
  await assert.rejects(() => service.ingest(usage({ id: "usage-space", customerPseudonym: "Zhang San" })), /anonymous/);
  await assert.rejects(() => service.ingest(usage({ id: "usage-no-order", orderId: "  " })), /invalid/);
  await assert.rejects(() => service.ingest(usage()), /duplicated/);
});

test("B34-R02 rate versions switch only on UTC month boundaries, in strict order, and each period is governed by exactly one version", async () => {
  const { service } = fresh();
  await assert.rejects(() => service.publishContract(contract({ effectiveFrom: "2026-08-15T00:00:00.000Z" })), /month boundaries/);
  await assert.rejects(() => service.publishContract(contract({ currency: "rmb" })), /currency/);
  await service.publishContract(contract());
  await assert.rejects(() => service.publishContract(contract()), /immutable/);
  await assert.rejects(() => service.publishContract(contract({ version: 2, effectiveFrom: "2026-08-01T00:00:00.000Z" })), /RATE_VERSION_ORDER/);
  await assert.rejects(() => service.publishContract(contract({ version: 2, effectiveFrom: "2026-07-01T00:00:00.000Z" })), /RATE_VERSION_ORDER/);
  await service.publishContract(contract({ version: 2, effectiveFrom: "2026-09-01T00:00:00.000Z", saasMinor: 2_000, perUnitMinor: 50 }));
  await assert.rejects(() => service.publishContract(contract({ version: 2, effectiveFrom: "2026-10-01T00:00:00.000Z" })), /immutable/);
  await assert.rejects(() => service.publishContract(contract({ version: 1, effectiveFrom: "2026-11-01T00:00:00.000Z" })), /immutable/);

  await service.ingest(usage());
  await service.ingest(usage({ id: "usage-sep", orderId: "order-sep", occurredAt: "2026-09-10T00:00:00.000Z" }));

  const august = await service.settle(request());
  assert.equal(august.statement.amountMinor, 1_000 + 4 * 100);
  assert.equal(august.statement.breakdown.usageChargeMinor, 400);
  await assert.rejects(() => service.settle(request({ statementId: "aug-v2", contractVersion: 2 })), /RATE_VERSION_NOT_EFFECTIVE_FOR_PERIOD/);

  await assert.rejects(() => service.settle(request({ statementId: "sep-v1", period: "2026-09", contractVersion: 1 })), /RATE_VERSION_NOT_EFFECTIVE_FOR_PERIOD/);
  const september = await service.settle(request({ statementId: "sep-v2", period: "2026-09", contractVersion: 2 }));
  assert.equal(september.statement.amountMinor, 2_000 + 4 * 50);
  assert.equal(september.statement.breakdown.saasMinor, 2_000);

  await assert.rejects(() => service.settle(request({ statementId: "sep-eur", period: "2026-09", contractVersion: 2, currency: "EUR" })), /currency/);
  await assert.rejects(() => service.settle(request({ statementId: "before-contract", period: "2026-07" })), /effective partner-bound rate contract/);
});

test("B34-R03 usage whose currency differs from the settlement currency is excluded and raised as an explainable anomaly that blocks locking", async () => {
  const { service } = fresh();
  await service.publishContract(contract());
  await service.ingest(usage({ id: "usage-cny", quantity: 2, revenueMinor: 200 }));
  await service.ingest(usage({ id: "usage-eur", orderId: "order-eur", currency: "EUR", quantity: 5, revenueMinor: 300 }));
  const result = await service.settle(request({ paymentsMinor: 200 }));
  assert.deepEqual([...result.anomalies], ["usage_currency_mismatch:usage-eur"]);
  assert.equal(result.statement.breakdown.usageChargeMinor, 200, "mismatched-currency units must not be billed");
  assert.equal(result.statement.amountMinor, 1_200);
  const preDecisionDigest = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", preDecisionDigest), /anomaly/);
  await service.decideAnomaly(PARTNER, {
    statementId: "statement-b34",
    anomaly: "usage_currency_mismatch:usage-eur",
    decision: "resolved",
    decidedBy: ["finance-1", "risk-1"],
    reason: "EUR event belongs to a separate EUR contract",
    evidenceSha256: sha256("eur-evidence"),
  });
  const postDecisionDigest = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  assert.notEqual(postDecisionDigest, preDecisionDigest, "the export must bind the two-person anomaly decision");
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", preDecisionDigest), /accounting export/);
  const locked = await service.lock(PARTNER, "statement-b34", postDecisionDigest);
  assert.equal(locked.state, "locked");
});

test("B34-R05 lock accepts only the server-generated balanced accounting export, including applied adjustments, and the locked export is stable", async () => {
  const { service } = fresh();
  await service.publishContract(contract({ saasMinor: 1_000, perUnitMinor: 100, minimumCommitmentMinor: 5_000 }));
  await service.ingest(usage({ quantity: 2, revenueMinor: 200 }));
  const settled = await service.settle(request({ paymentsMinor: 200, taxMinor: 30 }));
  assert.equal(settled.statement.breakdown.minimumTopUpMinor, 3_800);
  assert.equal(settled.statement.amountMinor, 5_000 + 30);

  const exported = await service.accountingExport(PARTNER, "statement-b34");
  const debit = exported.lines.reduce((sum, line) => sum + line.debitMinor, 0);
  const credit = exported.lines.reduce((sum, line) => sum + line.creditMinor, 0);
  assert.equal(debit, credit);
  assert.equal(exported.lines.find((line) => line.account === "minimum_commitment_topup")?.creditMinor, 3_800);
  assert.equal(exported.lines.find((line) => line.account === "tax_payable")?.creditMinor, 30);
  assert.equal(exported.lines.find((line) => line.account === "partner_settlement_receivable")?.debitMinor, 5_030);

  await assert.rejects(() => service.lock(PARTNER, "statement-b34", sha256("caller-asserted-export")), /accounting export/);
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", "not-a-digest"), /accounting export/);

  await service.proposeAdjustment(PARTNER, { id: "adj-1", statementId: "statement-b34", amountMinor: 100, reason: "verified correction", attachmentSha256: sha256("att"), proposedBy: "operator-1" });
  await service.approveAdjustment(PARTNER, "adj-1", "approver-1");
  await service.approveAdjustment(PARTNER, "adj-1", "approver-2");
  await service.applyAdjustment(PARTNER, "adj-1", "release-operator");
  const adjusted = await service.accountingExport(PARTNER, "statement-b34");
  assert.notEqual(adjusted.sha256, exported.sha256, "applied adjustments must change the export");
  assert.equal(adjusted.lines.find((line) => line.account === "settlement_adjustment")?.creditMinor, 100);
  assert.equal(adjusted.lines.find((line) => line.account === "partner_settlement_receivable")?.debitMinor, 5_130);
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", exported.sha256), /accounting export/);

  const locked = await service.lock(PARTNER, "statement-b34", adjusted.sha256);
  assert.equal(locked.state, "locked");
  assert.equal((await service.accountingExport(PARTNER, "statement-b34")).sha256, adjusted.sha256);
  assert.equal((await service.lock(PARTNER, "statement-b34", adjusted.sha256)).state, "locked", "a retry with the same digest replays the lock");
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", sha256("different-export")), /state is invalid/);
  await assert.rejects(() => service.accountingExport("another-partner", "statement-b34"), /outside partner scope/);
});

async function lockedAugust(service: PartnerMeteringSettlement): Promise<void> {
  await service.publishContract(contract());
  await service.ingest(usage());
  await service.settle(request());
  const digest = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  await service.lock(PARTNER, "statement-b34", digest);
}

test("B34-R03 settlement reconciles paid orders against usage and raises explainable anomalies for every kind of difference", async () => {
  const clean = fresh();
  await clean.service.publishContract(contract());
  await clean.service.ingest(usage());
  const reconciled = await clean.service.settle(
    request({
      printMinor: 300,
      paidOrders: [
        { orderId: "order-1", currency: "CNY", paidMinor: 400 },
        { orderId: "print-1", currency: "CNY", paidMinor: 300, kind: "print" },
      ],
    }),
  );
  assert.deepEqual([...reconciled.anomalies], []);

  const dirty = fresh();
  await dirty.service.publishContract(contract());
  await dirty.service.ingest(usage());
  await dirty.service.ingest(usage({ id: "usage-2", orderId: "order-2" }));
  const result = await dirty.service.settle(
    request({
      paymentsMinor: 500,
      paidOrders: [
        { orderId: "order-1", currency: "CNY", paidMinor: 400 },
        { orderId: "order-1", currency: "CNY", paidMinor: 400 },
        { orderId: "order-3", currency: "CNY", paidMinor: 100 },
        { orderId: "order-4", currency: "EUR", paidMinor: 900 },
      ],
    }),
  );
  assert.deepEqual(
    [...result.anomalies].sort(),
    [
      "duplicate_paid_order:order-1",
      "order_currency_mismatch:order-4",
      "paid_order_without_usage:order-3",
      "payment_usage_difference:-300",
      "usage_without_paid_order:order-2",
    ].sort(),
  );

  const refunds = fresh();
  await refunds.service.publishContract(contract());
  await refunds.service.ingest(usage());
  const overRefunded = await refunds.service.settle(
    request({ refundsMinor: 500, chargebacksMinor: 1_000, paidOrders: [{ orderId: "order-1", currency: "CNY", paidMinor: 400, refundedMinor: 500 }] }),
  ).catch((error: unknown) => error);
  assert.match(String((overRefunded as Error).message), /negative/, "a refund plus chargeback larger than the charge must never produce a negative statement");
  const bounded = await refunds.service.settle(
    request({ statementId: "statement-refund", refundsMinor: 500, paidOrders: [{ orderId: "order-1", currency: "CNY", paidMinor: 400, refundedMinor: 500 }] }),
  );
  assert.deepEqual(
    [...bounded.anomalies].sort(),
    ["order_refund_exceeds_payment:order-1", "refunds_exceed_payments"].sort(),
  );
  await assert.rejects(() => refunds.service.settle(request({ statementId: "statement-bad-order", paidOrders: [{ orderId: "", currency: "CNY", paidMinor: 1 }] })), /paid order is invalid/);
  await assert.rejects(() => refunds.service.settle(request({ statementId: "statement-bad-amount", paidOrders: [{ orderId: "o", currency: "CNY", paidMinor: -1 }] })), /paid order is invalid/);
  const chargebackHeavy = await refunds.service.settle(request({ statementId: "statement-cb", chargebacksMinor: 500 }));
  assert.ok(chargebackHeavy.anomalies.includes("chargebacks_exceed_payments"));
});

test("B34-R05 a refund arriving after lock is carried into the first unsettled period and never rewrites the locked statement", async () => {
  const { service } = fresh();
  await lockedAugust(service);
  const before = await service.statementArtifact("statement-b34", PARTNER);
  const refund = { id: "late-refund-1", partnerId: PARTNER, statementId: "statement-b34", orderId: "order-1", amountMinor: 150, currency: "CNY", reason: "customer return approved after settlement", mode: "next_period" as const };
  await assert.rejects(() => service.lateRefund({ ...refund, id: "lr-unlocked", statementId: "missing" }), /outside partner scope/);
  await assert.rejects(() => service.lateRefund({ ...refund, currency: "EUR" }), /currency/);
  await assert.rejects(() => service.lateRefund({ ...refund, amountMinor: 0 }), /invalid/);
  await assert.rejects(() => service.lateRefund({ ...refund, reason: " " }), /invalid/);
  const recorded = await service.lateRefund(refund);
  assert.equal(recorded.targetPeriod, "2026-09");
  assert.deepEqual(await service.lateRefund(refund), recorded, "same id and payload is idempotent");
  await assert.rejects(() => service.lateRefund({ ...refund, amountMinor: 151 }), /reused/);
  assert.equal((await service.statementArtifact("statement-b34", PARTNER)).sha256, before.sha256, "the locked statement is byte-for-byte unchanged");

  const september = await service.settle(request({ statementId: "statement-sep", period: "2026-09", paymentsMinor: 0 }));
  assert.equal(september.statement.breakdown.carriedRefundsMinor, 150);
  assert.equal(september.statement.amountMinor, 1_000 - 150);
  assert.deepEqual([...september.anomalies], []);

  const second = await service.lateRefund({ ...refund, id: "late-refund-2", amountMinor: 20 });
  assert.equal(second.targetPeriod, "2026-10", "a period that already has a statement is skipped");
  const october = await service.settle(request({ statementId: "statement-oct", period: "2026-10", paymentsMinor: 0 }));
  assert.equal(october.statement.breakdown.carriedRefundsMinor, 20);
  assert.equal(october.statement.amountMinor, 1_000 - 20);

  const draft = fresh();
  await draft.service.publishContract(contract());
  await draft.service.ingest(usage());
  await draft.service.settle(request());
  await assert.rejects(() => draft.service.lateRefund(refund), /LATE_REFUND_REQUIRES_LOCKED_STATEMENT/);
});

test("B34-R05 reopen-mode late refund requires a two-person adjustment before the statement can be locked again", async () => {
  const { service } = fresh();
  await lockedAugust(service);
  const refund = { id: "late-refund-r", partnerId: PARTNER, statementId: "statement-b34", orderId: "order-1", amountMinor: 100, currency: "CNY", reason: "chargeback reversal confirmed late", mode: "reopen" as const };
  await assert.rejects(() => service.lateRefund({ ...refund, amountMinor: 5_000 }), /LATE_REFUND_EXCEEDS_STATEMENT/);
  const recorded = await service.lateRefund(refund);
  assert.equal(recorded.adjustmentId, "late-refund:late-refund-r");
  const reopened = JSON.parse((await service.statementArtifact("statement-b34", PARTNER)).body) as { statement: { state: string; amountMinor: number } };
  assert.equal(reopened.statement.state, "reopened");
  assert.equal(reopened.statement.amountMinor, 1_400);

  const pendingDigest = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", pendingDigest), /state is invalid/);
  await assert.rejects(() => service.applyAdjustment(PARTNER, "late-refund:late-refund-r", "release-operator"), /two-person/);
  await service.approveAdjustment(PARTNER, "late-refund:late-refund-r", "approver-1");
  await service.approveAdjustment(PARTNER, "late-refund:late-refund-r", "approver-2");
  const applied = await service.applyAdjustment(PARTNER, "late-refund:late-refund-r", "release-operator");
  assert.equal(applied.amountMinor, 1_300);

  const exported = await service.accountingExport(PARTNER, "statement-b34");
  assert.equal(exported.lines.find((line) => line.account === "settlement_adjustment")?.debitMinor, 100);
  assert.equal(exported.lines.find((line) => line.account === "partner_settlement_receivable")?.debitMinor, 1_300);
  const relocked = await service.lock(PARTNER, "statement-b34", exported.sha256);
  assert.equal(relocked.state, "locked");
  assert.equal(relocked.amountMinor, 1_300);
});

test("B34-R04 partner statement detail is projected to the contract-allowed granularity and never leaks finer data", async () => {
  async function scenario(granularity: RateContract["detailGranularity"]) {
    const { service } = fresh();
    await service.publishContract(contract(granularity === undefined ? {} : { detailGranularity: granularity }));
    await service.ingest(usage());
    await service.ingest(usage({ id: "usage-2", storeId: "store-2", sku: "frame", orderId: "order-2", quantity: 1, revenueMinor: 100 }));
    await service.ingest(usage({ id: "usage-3", storeId: "store-1", sku: "artwork", orderId: "order-3", quantity: 2, revenueMinor: 200 }));
    await service.ingest(usage({ id: "usage-foreign", storeId: "store-1", sku: "artwork", orderId: "order-foreign", currency: "EUR", quantity: 50, revenueMinor: 5_000 }));
    await service.settle(request({ paymentsMinor: 700 }));
    return { detail: await service.detail("statement-b34", PARTNER), artifact: await service.statementArtifact("statement-b34", PARTNER) };
  }
  const order = await scenario(undefined);
  assert.equal(order.detail.length, 3, "foreign-currency usage that was excluded from billing must not appear in partner detail");
  assert.deepEqual(order.detail.map((row) => row.orderId), ["order-1", "order-2", "order-3"]);
  const sku = await scenario("sku");
  assert.deepEqual(sku.detail.map((row) => [row.sku, row.unit, row.quantity]), [["artwork", "generation", 6], ["frame", "generation", 1]]);
  assert.ok(sku.detail.every((row) => row.orderId === undefined && row.storeId === undefined));
  assert.ok(!sku.artifact.body.includes("order-1"));
  const store = await scenario("store");
  assert.deepEqual(store.detail.map((row) => [row.storeId, row.quantity]), [["store-1", 6], ["store-2", 1]]);
  assert.ok(store.detail.every((row) => row.sku === undefined && row.orderId === undefined));
  const summary = await scenario("summary");
  assert.deepEqual(summary.detail, [{ quantity: 7 }]);
  for (const leaked of ["order-1", "order-2", "store-1", "store-2", "frame"]) assert.ok(!summary.artifact.body.includes(leaked), `summary artifact must not leak ${leaked}`);
  await assert.rejects(() => fresh().service.publishContract(contract({ detailGranularity: "raw" as never })), /invalid/);
});

test("B34 natural-key idempotent ingest and contract publication replay identical payloads and reject divergent ones", async () => {
  const { service } = fresh();
  const contractValue = contract();
  const published = await service.publishContractOnce(contractValue);
  assert.equal(published.replayed, false);
  assert.equal((await service.publishContractOnce(contractValue)).replayed, true);
  await assert.rejects(() => service.publishContractOnce(contract({ saasMinor: 999 })), /IDEMPOTENCY_KEY_PAYLOAD_MISMATCH/);

  const first = await service.ingestOnce(usage());
  assert.equal(first.replayed, false);
  const replay = await service.ingestOnce(usage());
  assert.equal(replay.replayed, true);
  assert.equal(replay.event.eventSha256, first.event.eventSha256, "a replay must not append a second chained event");
  await assert.rejects(() => service.ingestOnce(usage({ quantity: 5 })), /IDEMPOTENCY_KEY_PAYLOAD_MISMATCH/);
  const second = await service.ingestOnce(usage({ id: "usage-2", orderId: "order-2" }));
  assert.equal(second.event.previousSha256, first.event.eventSha256);
});

test("B34-R03 anomaly decisions need a proposal and an independent confirmation by a different actor, and bind into the locked export", async () => {
  const { service } = fresh();
  await service.publishContract(contract());
  await service.ingest(usage());
  await service.ingest(usage({ id: "usage-eur", orderId: "order-eur", currency: "EUR" }));
  const settled = await service.settle(request());
  const anomaly = settled.anomalies[0] as string;
  assert.equal(anomaly, "usage_currency_mismatch:usage-eur");
  const base = { statementId: "statement-b34", anomaly, decision: "resolved" as const, reason: "separate EUR contract", evidenceSha256: sha256("evidence") };

  await assert.rejects(() => service.confirmAnomalyDecision(PARTNER, { statementId: "statement-b34", anomaly, confirmedBy: "finance-2" }), /pending proposal/);
  await assert.rejects(() => service.proposeAnomalyDecision(PARTNER, { ...base, proposedBy: " " }), /lacks scope/);
  await assert.rejects(() => service.proposeAnomalyDecision(PARTNER, { ...base, proposedBy: "finance-1", anomaly: "not_an_anomaly" }), /lacks scope/);
  await assert.rejects(() => service.proposeAnomalyDecision(PARTNER, { ...base, proposedBy: "finance-1", decision: "waived" }), /lacks scope/);
  await assert.rejects(() => service.proposeAnomalyDecision(PARTNER, { ...base, proposedBy: "finance-1", decision: "waived", waiverExpiresAt: "2026-01-01T00:00:00.000Z" }), /lacks scope/);
  const pending = await service.proposeAnomalyDecision(PARTNER, { ...base, proposedBy: "finance-1" });
  assert.equal(pending.proposedBy, "finance-1");
  await assert.rejects(() => service.proposeAnomalyDecision(PARTNER, { ...base, proposedBy: "finance-3" }), /already awaiting/);
  await assert.rejects(() => service.confirmAnomalyDecision(PARTNER, { statementId: "statement-b34", anomaly, confirmedBy: "finance-1" }), /independent second approver/);

  const view = await service.statementView("statement-b34", PARTNER);
  assert.equal(view.pendingAnomalyDecisions.length, 1);
  assert.deepEqual(view.anomalyDecisions, {});
  const stillBlocked = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", stillBlocked), /anomaly/);

  const decision = await service.confirmAnomalyDecision(PARTNER, { statementId: "statement-b34", anomaly, confirmedBy: "risk-1" });
  assert.deepEqual([...decision.decidedBy], ["finance-1", "risk-1"]);
  const after = await service.statementView("statement-b34", PARTNER);
  assert.equal(after.pendingAnomalyDecisions.length, 0);
  assert.equal(after.anomalyDecisions[anomaly]?.decision, "resolved");
  await assert.rejects(() => service.confirmAnomalyDecision(PARTNER, { statementId: "statement-b34", anomaly, confirmedBy: "risk-2" }), /pending proposal/);
  const digest = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  assert.notEqual(digest, stillBlocked);
  assert.equal((await service.lock(PARTNER, "statement-b34", digest)).state, "locked");
  await assert.rejects(() => service.statementView("statement-b34", "other-partner"), /outside partner scope/);
});

test("B34-R05 usage can never be written into an already settled period and the locked artifact is an immutable snapshot", async () => {
  const { service } = fresh();
  await lockedAugust(service);
  const before = await service.statementArtifact("statement-b34", PARTNER);
  const beforeDetail = await service.detail("statement-b34", PARTNER);
  await assert.rejects(() => service.ingest(usage({ id: "usage-after-lock", orderId: "order-late" })), /USAGE_PERIOD_ALREADY_SETTLED/);
  await assert.rejects(() => service.ingestOnce(usage({ id: "usage-after-lock-2", orderId: "order-late-2" })), /USAGE_PERIOD_ALREADY_SETTLED/);
  assert.equal((await service.statementArtifact("statement-b34", PARTNER)).sha256, before.sha256);
  assert.deepEqual(await service.detail("statement-b34", PARTNER), beforeDetail);

  const draft = fresh();
  await draft.service.publishContract(contract());
  await draft.service.ingest(usage());
  await draft.service.settle(request());
  await assert.rejects(() => draft.service.ingest(usage({ id: "usage-after-draft", orderId: "order-late" })), /USAGE_PERIOD_ALREADY_SETTLED/);
});

test("B34-R05 next_period late usage is billed once in the first unsettled period and never alters the locked statement", async () => {
  const { service } = fresh();
  await lockedAugust(service);
  const before = await service.statementArtifact("statement-b34", PARTNER);
  const late = usage({ id: "usage-late", orderId: "order-late", quantity: 2, revenueMinor: 200 });
  await assert.rejects(() => service.lateEvent({ ...late, currency: "EUR" }, "statement-b34", "next_period"), /currency/);
  await assert.rejects(() => service.lateEvent({ ...late, occurredAt: "2026-09-02T00:00:00.000Z" }, "statement-b34", "next_period"), /statement period/);
  await service.lateEvent(late, "statement-b34", "next_period");
  await service.lateEvent(late, "statement-b34", "next_period");
  await assert.rejects(() => service.lateEvent({ ...late, quantity: 3 }, "statement-b34", "next_period"), /IDEMPOTENCY_KEY_PAYLOAD_MISMATCH/);
  assert.equal(await service.allocationPeriod(PARTNER, "usage-late"), "2026-09");
  assert.equal((await service.statementArtifact("statement-b34", PARTNER)).sha256, before.sha256);

  const september = await service.settle(request({ statementId: "statement-sep", period: "2026-09", paymentsMinor: 200 }));
  assert.equal(september.statement.breakdown.usageChargeMinor, 200);
  assert.deepEqual([...september.statement.usageEventIds], ["usage-late"]);

  const second = fresh();
  await lockedAugust(second.service);
  await second.service.settle(request({ statementId: "statement-sep-early", period: "2026-09", paymentsMinor: 0 }));
  await second.service.lateEvent(late, "statement-b34", "next_period");
  assert.equal(await second.service.allocationPeriod(PARTNER, "usage-late"), "2026-10", "a period that already has a statement is skipped");
});

test("B34-R05 reopen-mode late usage bills exactly the marginal charge through a two-person adjustment before re-lock", async () => {
  const { service } = fresh();
  await lockedAugust(service);
  const late = usage({ id: "usage-late", orderId: "order-late", quantity: 2, revenueMinor: 200 });
  await service.lateEvent(late, "statement-b34", "reopen");
  const view = await service.statementView("statement-b34", PARTNER);
  assert.equal(view.statement.state, "reopened");
  assert.deepEqual([...view.statement.usageEventIds], ["usage-1", "usage-late"]);
  const adjustment = view.adjustments.find((item) => item.id === "late-usage:usage-late");
  assert.equal(adjustment?.amountMinor, 200, "two more units at 100 each");
  assert.equal(adjustment?.state, "proposed");

  const blockedDigest = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", blockedDigest), /state is invalid/);
  await service.approveAdjustment(PARTNER, "late-usage:usage-late", "approver-1");
  await service.approveAdjustment(PARTNER, "late-usage:usage-late", "approver-2");
  const applied = await service.applyAdjustment(PARTNER, "late-usage:usage-late", "release-operator");
  assert.equal(applied.amountMinor, 1_600);
  const exported = await service.accountingExport(PARTNER, "statement-b34");
  assert.equal(exported.lines.find((line) => line.account === "settlement_adjustment")?.creditMinor, 200);
  assert.equal((await service.lock(PARTNER, "statement-b34", exported.sha256)).state, "locked");
  const lockedArtifact = (await service.statementArtifact("statement-b34", PARTNER)).sha256;
  await service.lateEvent(late, "statement-b34", "reopen");
  const afterReplay = await service.statementView("statement-b34", PARTNER);
  assert.equal(afterReplay.statement.state, "locked", "replaying an already-billed late event must not reopen the locked statement");
  assert.equal((await service.statementArtifact("statement-b34", PARTNER)).sha256, lockedArtifact);
  await assert.rejects(() => service.lateEvent({ ...late, id: "usage-bogus", orderId: "order-bogus" }, "statement-b34", "bogus" as never), /late usage mode/);
});

test("B34 retried control actions replay instead of failing, so a lost ledger write cannot strand a statement", async () => {
  const { service } = fresh();
  await service.publishContract(contract());
  await service.ingest(usage());
  await service.ingest(usage({ id: "usage-eur", orderId: "order-eur", currency: "EUR" }));
  await service.settle(request());
  const adjustment = { id: "adj-replay", statementId: "statement-b34", amountMinor: 50, reason: "correction", attachmentSha256: sha256("att"), proposedBy: "operator-1" };
  await service.proposeAdjustment(PARTNER, adjustment);
  await service.proposeAdjustment(PARTNER, adjustment);
  await assert.rejects(() => service.proposeAdjustment(PARTNER, { ...adjustment, amountMinor: 51 }), /adjustment/);
  assert.deepEqual([...(await service.approveAdjustment(PARTNER, "adj-replay", "approver-1"))], ["approver-1"]);
  assert.deepEqual([...(await service.approveAdjustment(PARTNER, "adj-replay", "approver-1"))], ["approver-1"]);
  await service.approveAdjustment(PARTNER, "adj-replay", "approver-2");
  const applied = await service.applyAdjustment(PARTNER, "adj-replay", "release-operator");
  assert.equal((await service.applyAdjustment(PARTNER, "adj-replay", "release-operator")).amountMinor, applied.amountMinor);
  await assert.rejects(() => service.applyAdjustment(PARTNER, "adj-replay", "someone-else"), /two-person/);

  const anomaly = "usage_currency_mismatch:usage-eur";
  const proposal = { statementId: "statement-b34", anomaly, decision: "resolved" as const, reason: "separate contract", evidenceSha256: sha256("ev"), proposedBy: "finance-1" };
  const first = await service.proposeAnomalyDecision(PARTNER, proposal);
  assert.deepEqual(await service.proposeAnomalyDecision(PARTNER, proposal), first);
  const decision = await service.confirmAnomalyDecision(PARTNER, { statementId: "statement-b34", anomaly, confirmedBy: "risk-1" });
  assert.deepEqual(await service.confirmAnomalyDecision(PARTNER, { statementId: "statement-b34", anomaly, confirmedBy: "risk-1" }), decision);
  await assert.rejects(() => service.confirmAnomalyDecision(PARTNER, { statementId: "statement-b34", anomaly, confirmedBy: "risk-2" }), /pending proposal/);

  const digest = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  const locked = await service.lock(PARTNER, "statement-b34", digest);
  assert.deepEqual(await service.lock(PARTNER, "statement-b34", digest), locked);
});

test("B34-R04 partner projections never expose usage ids, order ids, anomaly detail or internal approvers", async () => {
  const { service } = fresh();
  await service.publishContract(contract({ detailGranularity: "summary" }));
  await service.ingest(usage());
  await service.ingest(usage({ id: "usage-2", orderId: "order-2" }));
  const result = await service.settle(request({ paymentsMinor: 800, paidOrders: [{ orderId: "order-1", currency: "CNY", paidMinor: 400 }, { orderId: "order-9", currency: "CNY", paidMinor: 400 }] }));
  assert.ok(result.anomalies.some((anomaly) => anomaly.includes("order-")), "internal anomalies are explainable with identifiers");
  await service.proposeAdjustment(PARTNER, { id: "adj-view", statementId: "statement-b34", amountMinor: 10, reason: "goodwill", attachmentSha256: sha256("a"), proposedBy: "operator-secret" });

  const partner = await service.partnerStatementView("statement-b34", PARTNER);
  const artifact = await service.statementArtifact("statement-b34", PARTNER);
  for (const body of [JSON.stringify(partner), artifact.body]) {
    for (const leaked of ["order-1", "order-2", "order-9", "usage-1", "usage-2", "store-1", "operator-secret", "usageEventIds"]) assert.ok(!body.includes(leaked), `partner projection leaked ${leaked}`);
  }
  assert.ok(partner.anomalyCodes.length > 0);
  assert.equal(partner.appliedAdjustments.length, 0, "unapplied adjustments are internal");
  assert.ok(partner.statement.contract.detailGranularity === "summary");
  const internal = await service.statementArtifact("statement-b34", PARTNER, "internal");
  assert.ok(internal.body.includes("order-9"), "finance keeps the full explainable artifact");
  assert.notEqual(internal.sha256, artifact.sha256);
});

test("B34-R02 contract money fields and rates must be integers", async () => {
  const { service } = fresh();
  await assert.rejects(() => service.publishContract(contract({ saasMinor: 10.5 })), /invalid/);
  await assert.rejects(() => service.publishContract(contract({ perUnitMinor: 0.5 })), /invalid/);
  await assert.rejects(() => service.publishContract(contract({ tiers: [{ throughUnits: 5, perUnitMinor: 1.5 }] })), /invalid/);
  await assert.rejects(() => service.publishContract(contract({ channelCommissionBasisPoints: 10.5 })), /invalid/);
});

test("B34-R04 applied adjustments and late refunds reach the partner only as generic categories, never with usage ids or finance free text", async () => {
  const { service } = fresh();
  await service.publishContract(contract({ detailGranularity: "summary" }));
  await service.ingest(usage());
  await service.settle(request());
  await service.lock(PARTNER, "statement-b34", (await service.accountingExport(PARTNER, "statement-b34")).sha256);
  const late = usage({ id: "usage-secret-late", orderId: "order-secret-late", quantity: 2, revenueMinor: 200 });
  await service.lateEvent(late, "statement-b34", "reopen");
  await service.approveAdjustment(PARTNER, "late-usage:usage-secret-late", "approver-1");
  await service.approveAdjustment(PARTNER, "late-usage:usage-secret-late", "approver-2");
  await service.applyAdjustment(PARTNER, "late-usage:usage-secret-late", "release-operator");
  await service.proposeAdjustment(PARTNER, { id: "manual-1", statementId: "statement-b34", amountMinor: 25, reason: "goodwill for order-777 at store-9", attachmentSha256: sha256("att"), proposedBy: "operator-secret" });
  await service.approveAdjustment(PARTNER, "manual-1", "approver-1");
  await service.approveAdjustment(PARTNER, "manual-1", "approver-2");
  await service.applyAdjustment(PARTNER, "manual-1", "release-operator-2");
  const exportDigest = (await service.accountingExport(PARTNER, "statement-b34")).sha256;
  await service.lock(PARTNER, "statement-b34", exportDigest);
  await service.lateRefund({ id: "late-refund-order-555", partnerId: PARTNER, statementId: "statement-b34", orderId: "order-555", amountMinor: 10, currency: "CNY", reason: "return of order-555", mode: "next_period" });

  const view = await service.partnerStatementView("statement-b34", PARTNER);
  assert.deepEqual(view.appliedAdjustments.map((item) => ({ ...item })), [
    { ref: "adjustment-1", category: "late_usage", amountMinor: 200 },
    { ref: "adjustment-2", category: "manual_adjustment", amountMinor: 25 },
  ]);
  assert.deepEqual(view.lateRefunds.map((item) => ({ ...item })), [{ ref: "late-refund-1", amountMinor: 10, currency: "CNY", mode: "next_period", targetPeriod: "2026-09" }]);
  const artifact = await service.statementArtifact("statement-b34", PARTNER);
  for (const body of [JSON.stringify(view), artifact.body]) {
    for (const leaked of ["usage-secret-late", "order-secret-late", "order-555", "order-777", "store-9", "operator-secret", "late-usage:", "late-refund:", "goodwill"]) assert.ok(!body.includes(leaked), `partner projection leaked ${leaked}`);
  }
  const internal = await service.statementView("statement-b34", PARTNER);
  assert.ok(internal.adjustments.some((item) => item.reason.includes("order-777")), "finance keeps the full reason");
});

test("B34-R05 a reopen-mode late event replays safely while the statement is still reopened, and a different mode is rejected", async () => {
  const { service } = fresh();
  await lockedAugust(service);
  const late = usage({ id: "usage-late", orderId: "order-late", quantity: 2, revenueMinor: 200 });
  await service.lateEvent(late, "statement-b34", "reopen");
  assert.equal((await service.statementView("statement-b34", PARTNER)).statement.state, "reopened");
  await service.lateEvent(late, "statement-b34", "reopen");
  assert.equal((await service.statementView("statement-b34", PARTNER)).adjustments.filter((item) => item.id === "late-usage:usage-late").length, 1);
  await assert.rejects(() => service.lateEvent(late, "statement-b34", "next_period"), /different payload or mode/);
  await assert.rejects(() => service.lateEvent({ ...late, id: "usage-late-2", orderId: "order-late-2" }, "statement-b34", "reopen"), /matching locked statement/);
});
