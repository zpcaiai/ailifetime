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
  await assert.rejects(() => service.lock(PARTNER, "statement-b34", adjusted.sha256), /state is invalid/);
  await assert.rejects(() => service.accountingExport("another-partner", "statement-b34"), /outside partner scope/);
});
