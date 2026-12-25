import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { LifeTimeMachineRuntime } from "@ltm/core";
import { ProductionDomainRuntime, StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const sha256Hex = (value) => createHash("sha256").update(value, "utf8").digest("hex");

const TOKENS = {
  partnerAdminA: "b34-pg-partner-admin-a-token-0001",
  financeA1: "b34-pg-finance-a1-token-00000002",
  financeA2: "b34-pg-finance-a2-token-00000003",
  financeA3: "b34-pg-finance-a3-token-00000004",
  platformOpsA: "b34-pg-platform-ops-a-token-0005",
  serviceA: "b34-pg-service-account-a-tok-006",
  consumerA: "b34-pg-consumer-a-token-00000007",
  partnerAdminB: "b34-pg-partner-admin-b-token-0008",
  financeB: "b34-pg-finance-b-token-000000009",
  partnerAdminPermA: "b34-pg-partner-admin-perm-a-token-10",
};

test(
  "B34 production HTTP + PostgreSQL 17 FORCE RLS: tenant-bound metering, month-boundary rate versions, order reconciliation, two-person anomaly/adjustment control, server-generated accounting export lock, refund-after-lock carry-forward, contract-granular partner detail, and cross-tenant isolation across restarts",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B34 PostgreSQL 17 HTTP verification");
    const dir = mkdtempSync(join(tmpdir(), "ltm-b34-pg-http-"));
    const pool = new Pool({ connectionString, max: 6, application_name: "ltm-b34-pg-http-test" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });
    const runtime = new LifeTimeMachineRuntime({
      databasePath: join(dir, "core.sqlite"),
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
      allowLegacyConsentPolicy: true,
    });

    const tenantA = `tenant-b34-a-${randomUUID()}`;
    const tenantB = `tenant-b34-b-${randomUUID()}`;
    const partnerA = `partner-b34-a-${randomUUID().slice(0, 8)}`;
    const partnerB = `partner-b34-b-${randomUUID().slice(0, 8)}`;
    const clock = () => new Date("2026-10-05T00:00:00.000Z");

    const actor = (token, actorId, tenantId, roles, extra = {}) => ({
      token,
      actorId,
      tenantId,
      roles,
      allowedPurposes: ["partner_control"],
      ...extra,
    });
    const authenticator = new StaticTokenAuthenticator([
      actor(TOKENS.partnerAdminA, "partner-admin-a", tenantA, ["partner_admin"], { permissions: ["partner.tenant.manage"] }),
      actor(TOKENS.financeA1, "finance-a-1", tenantA, ["finance_operator"]),
      actor(TOKENS.financeA2, "finance-a-2", tenantA, ["finance_operator"]),
      actor(TOKENS.financeA3, "finance-a-3", tenantA, ["finance_operator"]),
      actor(TOKENS.platformOpsA, "platform-ops-a", tenantA, ["platform_admin"]),
      actor(TOKENS.serviceA, "usage-meter-a", tenantA, ["service_account"]),
      actor(TOKENS.consumerA, "consumer-a", tenantA, ["consumer"]),
      actor(TOKENS.partnerAdminB, "partner-admin-b", tenantB, ["partner_admin"], { permissions: ["partner.tenant.manage"] }),
      actor(TOKENS.financeB, "finance-b-1", tenantB, ["finance_operator"]),
      actor(TOKENS.partnerAdminPermA, "partner-admin-perm-a", tenantA, ["partner_admin"], { permissions: ["partner.settlement.manage"] }),
    ]);

    const startServer = () =>
      createApiServer({
        runtime,
        authenticator,
        capabilityRegistry: createCapabilityRegistry(),
        domainRuntime,
        staticDirectory: null,
        appEnvironment: "test",
        clock,
      });
    let server = startServer();
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    let baseUrl = `http://127.0.0.1:${server.address().port}`;

    t.after(async () => {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
      runtime.close();
      await pool.end();
      rmSync(dir, { recursive: true, force: true });
    });

    async function api(method, path, { token, body, idem } = {}) {
      const headers = { "x-purpose": "partner_control" };
      if (token !== undefined) headers.authorization = `Bearer ${token}`;
      if (method === "POST") headers["idempotency-key"] = idem ?? `idem-${randomUUID()}`;
      if (body !== undefined) headers["content-type"] = "application/json";
      const res = await fetch(`${baseUrl}${path}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      return { status: res.status, json: await res.json() };
    }
    const S = "/v1/partners/settlement";
    const rowKey = (tenantId, partnerId) => `b34:${sha256Hex(`${tenantId}\u0000${partnerId}`)}`;
    const q = (partnerId) => `?partnerId=${partnerId}`;

    // 0. Consumers and anonymous callers are barred outright.
    assert.equal((await api("POST", `${S}/usage`, { token: TOKENS.consumerA, body: {} })).status, 403);
    assert.equal((await api("GET", `${S}/statements/x${q(partnerA)}`)).status, 401);

    const v1 = {
      partnerId: partnerA,
      id: "contract-b34",
      currency: "CNY",
      version: 1,
      effectiveFrom: "2026-08-01T00:00:00.000Z",
      saasMinor: 1_000,
      includedUnits: 0,
      perUnitMinor: 100,
      minimumCommitmentMinor: 0,
      tiers: [],
      channelCommissionBasisPoints: 1_000,
      physicalRevenueShareBasisPoints: 500,
      detailGranularity: "sku",
    };

    // 1. A partner that is not enrolled in the caller's hierarchy cannot be written to (row-hijack guard).
    const notEnrolled = await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: v1 });
    assert.equal(notEnrolled.status, 403);
    assert.match(notEnrolled.json.error.message, /CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN/);
    const hijackTenantRow = await api("POST", `${S}/contracts`, { token: TOKENS.financeB, body: { ...v1, partnerId: tenantA } });
    assert.equal(hijackTenantRow.status, 403);

    const enroll = await api("POST", "/v1/partners/tenants/nodes", {
      token: TOKENS.partnerAdminA,
      body: { id: partnerA, kind: "partner", roles: ["partner_admin"], dataDomains: ["orders"], active: true },
    });
    assert.equal(enroll.status, 201);

    // 2. Rate contracts: role gate, idempotency, immutable/ordered versions, month boundaries.
    assert.equal((await api("POST", `${S}/contracts`, { token: TOKENS.partnerAdminA, body: v1 })).status, 403, "partners cannot publish their own rates");
    assert.equal((await api("POST", `${S}/contracts`, { token: TOKENS.partnerAdminPermA, body: v1 })).status, 403, "a partner_admin holding the settlement permission still cannot act as finance");
    const published = await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: v1, idem: "idem-b34-contract-v1" });
    assert.equal(published.status, 201);
    const replayedContract = await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: v1, idem: "idem-b34-contract-v1" });
    assert.equal(replayedContract.status, 200);
    assert.equal(replayedContract.json.data.replayed, true);
    const mutatedSameKey = await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: { ...v1, saasMinor: 1 }, idem: "idem-b34-contract-v1" });
    assert.equal(mutatedSameKey.status, 409);
    assert.equal(mutatedSameKey.json.error.code, "IDEMPOTENCY_CONFLICT");
    const naturalKeyMutation = await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: { ...v1, saasMinor: 1 } });
    assert.equal(naturalKeyMutation.status, 409, "a different key cannot silently mutate an immutable rate version");
    const midMonth = await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: { ...v1, version: 2, effectiveFrom: "2026-09-15T00:00:00.000Z" } });
    assert.equal(midMonth.status, 422);
    assert.match(midMonth.json.error.message, /month boundaries/);
    const badGranularity = await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: { ...v1, version: 2, effectiveFrom: "2026-09-01T00:00:00.000Z", detailGranularity: "raw" } });
    assert.equal(badGranularity.status, 422);
    const v2 = { ...v1, version: 2, effectiveFrom: "2026-09-01T00:00:00.000Z", saasMinor: 2_000 };
    assert.equal((await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: v2 })).status, 201);
    const outOfOrder = await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: { ...v1, version: 3, effectiveFrom: "2026-09-01T00:00:00.000Z" } });
    assert.equal(outOfOrder.status, 409);

    // 3. Usage ingestion: service account only, anonymous customers only, currency bound, replay-safe.
    const usage = (over) => ({
      partnerId: partnerA,
      id: "usage-1",
      storeId: "store-1",
      customerPseudonym: "anon_3f9a1c7d2b84e605",
      sku: "artwork",
      model: "model-1",
      unit: "generation",
      quantity: 3,
      costMinor: 60,
      revenueMinor: 300,
      orderId: "order-1",
      currency: "CNY",
      occurredAt: "2026-08-10T00:00:00.000Z",
      ...over,
    });
    assert.equal((await api("POST", `${S}/usage`, { token: TOKENS.partnerAdminA, body: usage() })).status, 403, "partners cannot self-report usage");
    const emailRef = await api("POST", `${S}/usage`, { token: TOKENS.serviceA, body: usage({ id: "usage-email", customerPseudonym: "buyer@example.com" }) });
    assert.equal(emailRef.status, 422);
    assert.match(emailRef.json.error.message, /anonymous/);
    const unknownField = await api("POST", `${S}/usage`, { token: TOKENS.serviceA, body: usage({ customerEmail: "x@example.com" }) });
    assert.equal(unknownField.status, 422);
    const first = await api("POST", `${S}/usage`, { token: TOKENS.serviceA, body: usage(), idem: "idem-b34-usage-1" });
    assert.equal(first.status, 201);
    assert.match(first.json.data.event.eventSha256, /^[a-f0-9]{64}$/);
    const replay = await api("POST", `${S}/usage`, { token: TOKENS.serviceA, body: usage(), idem: "idem-b34-usage-1" });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.data.event.eventSha256, first.json.data.event.eventSha256);
    const tamper = await api("POST", `${S}/usage`, { token: TOKENS.serviceA, body: usage({ quantity: 9 }) });
    assert.equal(tamper.status, 409);
    assert.equal((await api("POST", `${S}/usage`, { token: TOKENS.serviceA, body: usage({ id: "usage-2", storeId: "store-2", sku: "frame", quantity: 1, costMinor: 20, revenueMinor: 100, orderId: "order-2" }) })).status, 201);
    assert.equal((await api("POST", `${S}/usage`, { token: TOKENS.serviceA, body: usage({ id: "usage-eur", orderId: "order-eur", currency: "EUR", quantity: 5, revenueMinor: 500 }) })).status, 201);

    // 4. Settlement with order-level reconciliation: only the foreign-currency event is anomalous.
    const settlement = {
      partnerId: partnerA,
      statementId: "statement-aug",
      currency: "CNY",
      period: "2026-08",
      contractId: "contract-b34",
      contractVersion: 1,
      paymentsMinor: 400,
      refundsMinor: 0,
      chargebacksMinor: 0,
      printMinor: 200,
      taxMinor: 0,
      paidOrders: [
        { orderId: "order-1", currency: "CNY", paidMinor: 300 },
        { orderId: "order-2", currency: "CNY", paidMinor: 100 },
        { orderId: "print-1", currency: "CNY", paidMinor: 200, kind: "print" },
      ],
    };
    assert.equal((await api("POST", `${S}/statements`, { token: TOKENS.partnerAdminA, body: settlement })).status, 403);
    const wrongVersion = await api("POST", `${S}/statements`, { token: TOKENS.financeA1, body: { ...settlement, statementId: "statement-wrong", contractVersion: 2 } });
    assert.equal(wrongVersion.status, 409);
    assert.match(wrongVersion.json.error.message, /RATE_VERSION_NOT_EFFECTIVE_FOR_PERIOD/);
    const wrongCurrency = await api("POST", `${S}/statements`, { token: TOKENS.financeA1, body: { ...settlement, statementId: "statement-eur", currency: "EUR" } });
    assert.equal(wrongCurrency.status, 422);
    const settled = await api("POST", `${S}/statements`, { token: TOKENS.financeA1, body: settlement, idem: "idem-b34-settle-aug" });
    assert.equal(settled.status, 201);
    assert.deepEqual(settled.json.data.anomalies, ["usage_currency_mismatch:usage-eur"]);
    // 1000 SaaS + 4 units * 100 + 10% commission on 400 + 5% physical share on 200
    assert.equal(settled.json.data.statement.amountMinor, 1_450);
    assert.equal(settled.json.data.statement.breakdown.commissionMinor, 40);
    assert.equal(settled.json.data.statement.breakdown.physicalShareMinor, 10);
    const settleReplay = await api("POST", `${S}/statements`, { token: TOKENS.financeA1, body: settlement, idem: "idem-b34-settle-aug" });
    assert.equal(settleReplay.status, 200);
    assert.equal(settleReplay.json.data.statement.artifactSha256, settled.json.data.statement.artifactSha256);

    // 4b. Usage can no longer be written into a settled period; history is a snapshot.
    const afterSettle = await api("POST", `${S}/usage`, { token: TOKENS.serviceA, body: usage({ id: "usage-after-settle", orderId: "order-after", occurredAt: "2026-08-20T00:00:00.000Z" }) });
    assert.equal(afterSettle.status, 409);
    assert.match(afterSettle.json.error.message, /USAGE_PERIOD_ALREADY_SETTLED/);

    // 5. Partner-visible detail follows the contract granularity (sku) and never leaks orders or stores.
    const detail = await api("GET", `${S}/statements/statement-aug/detail${q(partnerA)}`, { token: TOKENS.partnerAdminA });
    assert.equal(detail.status, 200);
    assert.deepEqual(detail.json.data.detail.map((row) => [row.sku, row.quantity]).sort(), [["artwork", 3], ["frame", 1]]);
    for (const row of detail.json.data.detail) assert.ok(row.orderId === undefined && row.storeId === undefined);
    const artifact = await api("GET", `${S}/statements/statement-aug/artifact${q(partnerA)}`, { token: TOKENS.partnerAdminA });
    assert.equal(artifact.status, 200);
    assert.ok(!artifact.json.data.body.includes("order-1") && !artifact.json.data.body.includes("store-1"));
    assert.equal(artifact.json.data.sha256, sha256Hex(artifact.json.data.body));
    const partnerView = await api("GET", `${S}/statements/statement-aug${q(partnerA)}`, { token: TOKENS.partnerAdminA });
    assert.equal(partnerView.status, 200);
    assert.deepEqual(partnerView.json.data.anomalyCodes, [{ code: "usage_currency_mismatch", count: 1 }]);
    for (const leaked of ["order-1", "order-2", "order-eur", "usage-1", "usage-eur", "store-1", "usageEventIds", "anomalies"]) assert.ok(!JSON.stringify(partnerView.json.data).includes(leaked), `partner view leaked ${leaked}`);
    const financeView = await api("GET", `${S}/statements/statement-aug${q(partnerA)}`, { token: TOKENS.financeA1 });
    assert.deepEqual(financeView.json.data.anomalies, ["usage_currency_mismatch:usage-eur"]);
    assert.equal(financeView.json.data.statement.usageEventIds.length, 2);
    const financeArtifact = await api("GET", `${S}/statements/statement-aug/artifact${q(partnerA)}`, { token: TOKENS.financeA1 });
    assert.ok(financeArtifact.json.data.body.includes("usage-eur"));
    assert.notEqual(financeArtifact.json.data.sha256, artifact.json.data.sha256);
    assert.equal((await api("GET", `${S}/statements/statement-aug/accounting-export${q(partnerA)}`, { token: TOKENS.partnerAdminA })).status, 403, "partners cannot read internal accounting exports");
    assert.equal((await api("GET", `${S}/statements/statement-aug/detail`, { token: TOKENS.partnerAdminA })).status, 422);

    // 6. Dispute blocks lock until an internal finance principal resolves it.
    const dispute = { partnerId: partnerA, id: "dispute-1", reason: "meter count mismatch", attachmentSha256: sha256Hex("dispute-evidence") };
    assert.equal((await api("POST", `${S}/statements/statement-aug/disputes`, { token: TOKENS.consumerA, body: dispute })).status, 403);
    assert.equal((await api("POST", `${S}/statements/statement-aug/disputes`, { token: TOKENS.partnerAdminA, body: dispute, idem: "idem-b34-dispute-1" })).status, 201);
    assert.equal((await api("POST", `${S}/statements/statement-aug/disputes`, { token: TOKENS.partnerAdminA, body: dispute, idem: "idem-b34-dispute-1" })).status, 200);
    const exportBeforeDispute = await api("GET", `${S}/statements/statement-aug/accounting-export${q(partnerA)}`, { token: TOKENS.financeA1 });
    assert.equal(exportBeforeDispute.status, 200);
    const blockedByDispute = await api("POST", `${S}/statements/statement-aug/lock`, { token: TOKENS.financeA1, body: { partnerId: partnerA, accountingExportSha256: exportBeforeDispute.json.data.sha256 } });
    assert.equal(blockedByDispute.status, 422);
    assert.equal((await api("POST", `${S}/disputes/dispute-1/resolve`, { token: TOKENS.partnerAdminA, body: { partnerId: partnerA, resolution: "self-resolved" } })).status, 403);
    assert.equal((await api("POST", `${S}/disputes/dispute-1/resolve`, { token: TOKENS.financeA1, body: { partnerId: partnerA, resolution: "source events verified" } })).status, 200);

    // 7. Platform adjustment: reason + attachment + two independent approvers + a third applier.
    const adjustment = { partnerId: partnerA, id: "adjustment-1", amountMinor: 100, reason: "verified correction", attachmentSha256: sha256Hex("adjustment-attachment") };
    assert.equal((await api("POST", `${S}/statements/statement-aug/adjustments`, { token: TOKENS.partnerAdminA, body: adjustment })).status, 403);
    assert.equal((await api("POST", `${S}/statements/statement-aug/adjustments`, { token: TOKENS.financeA1, body: { ...adjustment, amountMinor: -1_000_000, id: "adjustment-negative" } })).status, 422, "an adjustment may never make a statement negative");
    assert.equal((await api("POST", `${S}/statements/statement-aug/adjustments`, { token: TOKENS.financeA1, body: adjustment })).status, 201);
    const selfApprove = await api("POST", `${S}/adjustments/adjustment-1/approve`, { token: TOKENS.financeA1, body: { partnerId: partnerA } });
    assert.equal(selfApprove.status, 409, "the proposer cannot approve their own adjustment");
    assert.equal((await api("POST", `${S}/adjustments/adjustment-1/approve`, { token: TOKENS.financeA2, body: { partnerId: partnerA } })).json.data.approvals.length, 1);
    assert.equal((await api("POST", `${S}/adjustments/adjustment-1/apply`, { token: TOKENS.financeA3, body: { partnerId: partnerA } })).status, 403, "one approval is not enough");
    assert.equal((await api("POST", `${S}/adjustments/adjustment-1/approve`, { token: TOKENS.platformOpsA, body: { partnerId: partnerA } })).json.data.approvals.length, 2);
    const applied = await api("POST", `${S}/adjustments/adjustment-1/apply`, { token: TOKENS.financeA3, body: { partnerId: partnerA } });
    assert.equal(applied.status, 200);
    assert.equal(applied.json.data.statement.amountMinor, 1_550);

    // 8. Anomalies need proposal + independent confirmation; the export binds the decision; lock needs the exact digest.
    const proposal = { partnerId: partnerA, anomaly: "usage_currency_mismatch:usage-eur", decision: "resolved", reason: "EUR usage belongs to a separate EUR contract", evidenceSha256: sha256Hex("eur-evidence") };
    const stale = await api("GET", `${S}/statements/statement-aug/accounting-export${q(partnerA)}`, { token: TOKENS.financeA1 });
    assert.equal((await api("POST", `${S}/statements/statement-aug/anomalies/propose`, { token: TOKENS.financeA1, body: proposal })).status, 201);
    assert.equal((await api("POST", `${S}/statements/statement-aug/anomalies/confirm`, { token: TOKENS.financeA1, body: { partnerId: partnerA, anomaly: proposal.anomaly } })).status, 403, "the proposer cannot confirm");
    const pendingView = await api("GET", `${S}/statements/statement-aug${q(partnerA)}`, { token: TOKENS.financeA1 });
    assert.equal(pendingView.json.data.pendingAnomalyDecisions.length, 1);
    assert.equal((await api("POST", `${S}/statements/statement-aug/lock`, { token: TOKENS.financeA1, body: { partnerId: partnerA, accountingExportSha256: stale.json.data.sha256 } })).status, 422);
    assert.equal((await api("POST", `${S}/statements/statement-aug/anomalies/confirm`, { token: TOKENS.financeA2, body: { partnerId: partnerA, anomaly: proposal.anomaly } })).status, 200);

    const finalExport = await api("GET", `${S}/statements/statement-aug/accounting-export${q(partnerA)}`, { token: TOKENS.financeA1 });
    assert.notEqual(finalExport.json.data.sha256, stale.json.data.sha256);
    const debit = finalExport.json.data.lines.reduce((sum, line) => sum + line.debitMinor, 0);
    const credit = finalExport.json.data.lines.reduce((sum, line) => sum + line.creditMinor, 0);
    assert.equal(debit, credit);
    assert.equal(finalExport.json.data.lines.find((line) => line.account === "partner_settlement_receivable").debitMinor, 1_550);
    const forged = await api("POST", `${S}/statements/statement-aug/lock`, { token: TOKENS.financeA1, body: { partnerId: partnerA, accountingExportSha256: sha256Hex("caller-asserted-export") } });
    assert.equal(forged.status, 422);
    assert.match(forged.json.error.message, /accounting export/);
    const locked = await api("POST", `${S}/statements/statement-aug/lock`, { token: TOKENS.financeA1, body: { partnerId: partnerA, accountingExportSha256: finalExport.json.data.sha256 }, idem: "idem-b34-lock-aug" });
    assert.equal(locked.status, 200);
    assert.equal(locked.json.data.statement.state, "locked");
    const lockReplay = await api("POST", `${S}/statements/statement-aug/lock`, { token: TOKENS.financeA1, body: { partnerId: partnerA, accountingExportSha256: finalExport.json.data.sha256 }, idem: "idem-b34-lock-aug" });
    assert.equal(lockReplay.status, 200, "a same-key retry replays instead of conflicting");
    assert.equal(lockReplay.json.data.replayed, true);
    const lockedArtifactSha = (await api("GET", `${S}/statements/statement-aug/artifact${q(partnerA)}`, { token: TOKENS.partnerAdminA })).json.data.sha256;

    // 9. A refund after lock never rewrites history; it is carried into the first unsettled period on the correct rate version.
    const lateRefund = { partnerId: partnerA, id: "late-refund-1", orderId: "order-1", amountMinor: 150, currency: "CNY", reason: "customer return approved after settlement", mode: "next_period" };
    assert.equal((await api("POST", `${S}/statements/statement-aug/late-refunds`, { token: TOKENS.partnerAdminA, body: lateRefund })).status, 403);
    const recorded = await api("POST", `${S}/statements/statement-aug/late-refunds`, { token: TOKENS.financeA1, body: lateRefund, idem: "idem-b34-late-refund-1" });
    assert.equal(recorded.status, 201);
    assert.equal(recorded.json.data.refund.targetPeriod, "2026-09");
    assert.equal((await api("GET", `${S}/statements/statement-aug/artifact${q(partnerA)}`, { token: TOKENS.partnerAdminA })).json.data.sha256, lockedArtifactSha, "the locked statement is unchanged");
    const lateUsage = usage({ id: "usage-late", orderId: "order-late", quantity: 2, costMinor: 40, revenueMinor: 200, mode: "next_period" });
    assert.equal((await api("POST", `${S}/statements/statement-aug/late-events`, { token: TOKENS.partnerAdminA, body: { ...lateUsage } })).status, 403);
    assert.equal((await api("POST", `${S}/statements/statement-aug/late-events`, { token: TOKENS.serviceA, body: { ...lateUsage, currency: "EUR" } })).status, 422);
    assert.equal((await api("POST", `${S}/statements/statement-aug/late-events`, { token: TOKENS.serviceA, body: lateUsage, idem: "idem-b34-late-usage" })).status, 201);
    assert.equal((await api("POST", `${S}/statements/statement-aug/late-events`, { token: TOKENS.serviceA, body: lateUsage, idem: "idem-b34-late-usage" })).status, 200);
    assert.equal((await api("GET", `${S}/statements/statement-aug/artifact${q(partnerA)}`, { token: TOKENS.partnerAdminA })).json.data.sha256, lockedArtifactSha, "late usage must not alter the locked statement");
    const septemberOnV1 = await api("POST", `${S}/statements`, { token: TOKENS.financeA1, body: { ...settlement, statementId: "statement-sep-v1", period: "2026-09", paymentsMinor: 0, printMinor: 0, paidOrders: [] } });
    assert.equal(septemberOnV1.status, 409, "a rate version cannot straddle a month boundary");
    const september = await api("POST", `${S}/statements`, { token: TOKENS.financeA1, body: { ...settlement, statementId: "statement-sep", period: "2026-09", contractVersion: 2, paymentsMinor: 200, printMinor: 0, paidOrders: [{ orderId: "order-late", currency: "CNY", paidMinor: 200 }] } });
    assert.equal(september.status, 201);
    assert.deepEqual(september.json.data.anomalies, []);
    assert.equal(september.json.data.statement.breakdown.carriedRefundsMinor, 150);
    // 2000 SaaS (v2) + 2 late units * 100 + 10% commission on 200 - 150 carried refund
    assert.equal(september.json.data.statement.amountMinor, 2_000 + 200 + 20 - 150);
    assert.equal(september.json.data.statement.breakdown.usageChargeMinor, 200);
    const septemberDetail = await api("GET", `${S}/statements/statement-sep/detail${q(partnerA)}`, { token: TOKENS.partnerAdminA });
    assert.deepEqual(septemberDetail.json.data.detail.map((row) => [row.sku, row.quantity]), [["artwork", 2]]);

    // 10. Cross-tenant isolation: tenant B can neither read nor write tenant A's partner, even after enrolling its own partner.
    assert.equal((await api("GET", `${S}/statements/statement-aug${q(partnerA)}`, { token: TOKENS.partnerAdminB })).status, 403);
    assert.equal((await api("GET", `${S}/statements/statement-aug/accounting-export${q(partnerA)}`, { token: TOKENS.financeB })).status, 403);
    assert.equal((await api("POST", `${S}/usage`, { token: TOKENS.financeB, body: usage({ id: "usage-hijack" }) })).status, 403);
    assert.equal((await api("POST", `${S}/contracts`, { token: TOKENS.financeB, body: { ...v1, partnerId: partnerB } })).status, 403, "unenrolled partner rows cannot be claimed");
    assert.equal((await api("POST", "/v1/partners/tenants/nodes", { token: TOKENS.partnerAdminB, body: { id: partnerB, kind: "partner", roles: ["partner_admin"], dataDomains: ["orders"], active: true } })).status, 201);
    assert.equal((await api("POST", `${S}/contracts`, { token: TOKENS.financeB, body: { ...v1, partnerId: partnerB, id: "contract-b" } })).status, 201);
    assert.equal((await api("GET", `${S}/statements/statement-aug${q(partnerB)}`, { token: TOKENS.financeB })).status, 403, "statement ids are scoped to their own partner row");
    assert.equal((await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: { ...v1, partnerId: partnerB, id: "contract-a-in-b" } })).status, 403, "tenant A cannot write into tenant B's partner");
    assert.equal((await api("GET", `${S}/statements/statement-aug/artifact${q(partnerA)}`, { token: TOKENS.partnerAdminA })).json.data.sha256, lockedArtifactSha);

    // 10b. Partner ids are only unique inside a hierarchy: tenant B enrolling a node with tenant A's partner id cannot squat or read A's data.
    assert.equal((await api("POST", "/v1/partners/tenants/nodes", { token: TOKENS.partnerAdminB, body: { id: partnerA, kind: "partner", roles: ["partner_admin"], dataDomains: ["orders"], active: true } })).status, 201);
    assert.equal((await api("POST", `${S}/contracts`, { token: TOKENS.financeB, body: { ...v1, partnerId: partnerA, id: "contract-squat" } })).status, 201, "B writes only into its own tenant-scoped row");
    assert.equal((await api("GET", `${S}/statements/statement-aug${q(partnerA)}`, { token: TOKENS.financeB })).status, 403, "B cannot see A's statements even with a colliding partner id");
    assert.equal((await api("GET", `${S}/statements/statement-aug${q(partnerA)}`, { token: TOKENS.financeA1 })).status, 200, "A is unaffected by B's colliding enrollment");
    assert.equal((await api("POST", `${S}/contracts`, { token: TOKENS.financeA1, body: { ...v1, version: 3, effectiveFrom: "2026-11-01T00:00:00.000Z" } })).status, 201, "A can still manage its own rate contracts");

    // 11. Durability across restart + PostgreSQL FORCE RLS.
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    server = startServer();
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    baseUrl = `http://127.0.0.1:${server.address().port}`;
    const restored = await api("GET", `${S}/statements/statement-aug${q(partnerA)}`, { token: TOKENS.partnerAdminA });
    assert.equal(restored.json.data.statement.state, "locked");
    assert.equal(restored.json.data.statement.amountMinor, 1_550);
    assert.equal(restored.json.data.lateRefunds.length, 1);
    assert.equal(restored.json.data.statement.usageEventIds, undefined, "partner view never exposes usage ids");
    assert.equal((await api("GET", `${S}/statements/statement-aug/accounting-export${q(partnerA)}`, { token: TOKENS.financeA1 })).json.data.sha256, finalExport.json.data.sha256);

    const client = await pool.connect();
    try {
      await client.query("BEGIN READ ONLY");
      await client.query("SELECT set_config('app.partner_id', $1, true)", [rowKey(tenantA, partnerA)]);
      const own = await client.query("SELECT count(*)::int AS n FROM ltm.partner_usage_events WHERE partner_id = $1", [rowKey(tenantA, partnerA)]);
      assert.equal(own.rows[0].n, 4, "three billed-period events plus the carried late event");
      await client.query("COMMIT");
      await client.query("BEGIN READ ONLY");
      await client.query("SELECT set_config('app.partner_id', $1, true)", [rowKey(tenantB, partnerB)]);
      const foreign = await client.query("SELECT count(*)::int AS n FROM ltm.partner_usage_events WHERE partner_id = $1", [rowKey(tenantA, partnerA)]);
      assert.equal(foreign.rows[0].n, 0, "FORCE RLS must hide another partner's usage events");
      await client.query("COMMIT");
    } finally {
      client.release();
    }
  },
);
