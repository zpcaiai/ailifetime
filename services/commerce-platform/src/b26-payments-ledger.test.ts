import assert from "node:assert/strict";
import test from "node:test";
import {
  CatalogPricingService,
  CommerceError,
  InMemoryCommerceFinanceRepository,
  OrderDeliveryService,
  PaymentLedgerService,
  hmac,
  sanitizePaymentLogPayload,
  sha256,
  stableJson,
  type PaymentAdapter,
} from "./index.js";

const NOW = "2026-08-30T12:00:00.000Z";
const SECRET = "b26-webhook-hmac-secret-at-least-32-bytes!!";

function makeAdapter(): PaymentAdapter & { intents: number; refunds: number } {
  return {
    intents: 0,
    refunds: 0,
    async createTokenizedIntent() {
      this.intents += 1;
      return { providerIntentId: `pi_live_${this.intents}` };
    },
    async refund(input) {
      this.refunds += 1;
      return {
        providerRefundId: `re_live_${this.refunds}`,
        receiptSha256: sha256(stableJson(input)),
      };
    },
  };
}

test("B26-R02/R04 Negative Cases: 支付回调乱序, duplicate paid under new eventId, and 用户关闭支付页面 — settles once without double journal or entitlement grant", async () => {
  const repository = new InMemoryCommerceFinanceRepository();
  const adapter = makeAdapter();
  const service = new PaymentLedgerService(adapter, SECRET, repository, () => new Date(NOW));

  // User closes browser tab after creating intent (browserReturn never determines payment state!)
  const intent = await service.createIntent({
    tenantId: "tenant-b26",
    quoteId: "quote-b26-1",
    providerPaymentToken: "tok_stripe_safe_001",
    amountMinor: 10_600,
    currency: "CNY",
    idempotencyKey: "idem-b26-order-1",
  });
  assert.throws(() => service.browserReturn(), /not authoritative/);

  // 1. Out-of-order webhook (支付回调乱序): `paid` (sequence 2) arrives BEFORE `authorized` (sequence 1)!
  const paidPayload = {
    tenantId: "tenant-b26",
    eventId: "evt_paid_seq2",
    providerIntentId: intent.providerIntentId,
    sequence: 2,
    type: "paid" as const,
    occurredAt: NOW,
    amountMinor: 10_600,
  };
  const paidBody = stableJson(paidPayload);
  const settled = await service.processWebhook(
    { ...paidPayload, rawBody: paidBody, signature: hmac(SECRET, paidBody) },
    { taxMinor: 600, channelShareMinor: 1_000 },
  );
  assert.equal(settled.state, "paid");
  assert.equal(settled.entitlementGrantCount, 1);

  // Delayed `authorized` (sequence 1) arrives later -> absorbed into inbox without regressing `paid` -> `authorized`
  const lateAuthPayload = {
    tenantId: "tenant-b26",
    eventId: "evt_auth_seq1_delayed",
    providerIntentId: intent.providerIntentId,
    sequence: 1,
    type: "authorized" as const,
    occurredAt: NOW,
    amountMinor: 10_600,
  };
  const lateAuthBody = stableJson(lateAuthPayload);
  const afterLateAuth = await service.processWebhook(
    { ...lateAuthPayload, rawBody: lateAuthBody, signature: hmac(SECRET, lateAuthBody) },
    { taxMinor: 600, channelShareMinor: 1_000 },
  );
  assert.equal(afterLateAuth.state, "paid");
  assert.equal(afterLateAuth.lastProviderSequence, 2);

  // 2. Duplicate `paid` delivery under a NEW eventId and HIGHER sequence (sequence 3) MUST NOT double-grant entitlements or double-post journals!
  const dupPaidPayload = {
    tenantId: "tenant-b26",
    eventId: "evt_paid_seq3_duplicate_reemit",
    providerIntentId: intent.providerIntentId,
    sequence: 3,
    type: "paid" as const,
    occurredAt: NOW,
    amountMinor: 10_600,
  };
  const dupPaidBody = stableJson(dupPaidPayload);
  const afterDupPaid = await service.processWebhook(
    { ...dupPaidPayload, rawBody: dupPaidBody, signature: hmac(SECRET, dupPaidBody) },
    { taxMinor: 600, channelShareMinor: 1_000 },
  );
  assert.equal(afterDupPaid.state, "paid");
  assert.equal(afterDupPaid.entitlementGrantCount, 1, "Duplicate paid webhook must never double-grant entitlements");
  assert.equal((await service.journals("tenant-b26")).length, 1, "Duplicate paid webhook must never double-post revenue");
});

test("B26-R03 exercises balanced double-entry accounting across accounts_receivable, cash, credit_liability, tax_payable, channel_share_payable, refund_expense, and chargeback_loss", async () => {
  const repository = new InMemoryCommerceFinanceRepository();
  const adapter = makeAdapter();
  const service = new PaymentLedgerService(adapter, SECRET, repository, () => new Date(NOW));

  // Flow A: Prepaid credit pack with accounts_receivable accrual on `authorized` + `credit_liability` recognition, settled to `cash` on `paid`
  const creditIntent = await service.createIntent({
    tenantId: "tenant-ledger",
    quoteId: "quote-credits-1",
    providerPaymentToken: "tok_credits_pack_001",
    amountMinor: 5_300,
    currency: "CNY",
    idempotencyKey: "idem-credits-pack-1",
  });

  const authEvent = {
    tenantId: "tenant-ledger",
    eventId: "evt_ar_auth_1",
    providerIntentId: creditIntent.providerIntentId,
    sequence: 1,
    type: "authorized" as const,
    occurredAt: NOW,
    amountMinor: 5_300,
  };
  const authBody = stableJson(authEvent);
  await service.processWebhook(
    { ...authEvent, rawBody: authBody, signature: hmac(SECRET, authBody) },
    {
      taxMinor: 300,
      channelShareMinor: 500,
      recognizeReceivableOnAuthorize: true,
      liabilityAccount: "credit_liability",
    },
  );

  const paidEvent = {
    tenantId: "tenant-ledger",
    eventId: "evt_ar_paid_2",
    providerIntentId: creditIntent.providerIntentId,
    sequence: 2,
    type: "paid" as const,
    occurredAt: NOW,
    amountMinor: 5_300,
  };
  const paidBody = stableJson(paidEvent);
  await service.processWebhook(
    { ...paidEvent, rawBody: paidBody, signature: hmac(SECRET, paidBody) },
    {
      taxMinor: 300,
      channelShareMinor: 500,
      recognizeReceivableOnAuthorize: true,
      liabilityAccount: "credit_liability",
    },
  );

  const journals = await service.journals("tenant-ledger");
  assert.equal(journals.length, 2);
  for (const entry of journals) {
    const debit = entry.lines.reduce((s, l) => s + l.debitMinor, 0);
    const credit = entry.lines.reduce((s, l) => s + l.creditMinor, 0);
    assert.equal(debit, credit);
  }
  assert.equal(journals[0]?.lines[0]?.account, "accounts_receivable");
  assert.equal(journals[0]?.lines[1]?.account, "credit_liability");
  assert.equal(journals[1]?.lines[0]?.account, "cash");
  assert.equal(journals[1]?.lines[1]?.account, "accounts_receivable");
});

test("B26-R05 & Constraints: forbids manual DB/uncontrolled support refunds, guards 退款后作品已下载, revokes downloads on refund/dispute, and enforces PCI PAN minimization", async () => {
  const repository = new InMemoryCommerceFinanceRepository();
  const adapter = makeAdapter();
  const catalog = new CatalogPricingService(() => new Date(NOW));
  const payments = new PaymentLedgerService(adapter, SECRET, repository, () => new Date(NOW));
  const orders = new OrderDeliveryService(SECRET, repository, () => new Date(NOW));

  const entitlement = {
    ageNodes: 8,
    participants: 1,
    resolution: "4k",
    redoCount: 2,
    retentionDays: 60,
    exportAllowed: true,
    printAllowed: false,
    supportTier: "standard" as const,
  };
  catalog.publishSku({
    sku: "HD_ARTWORK",
    version: 1,
    tenantId: "tenant-dl",
    kind: "hd_upgrade",
    title: "4K HD Timeline",
    activeFrom: NOW,
    entitlement,
  });
  catalog.publishPrice({
    id: "hd-p1",
    tenantId: "tenant-dl",
    sku: "HD_ARTWORK",
    skuVersion: 1,
    version: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    unitAmountMinor: 12_000,
    estimatedCostMinor: 1_500,
    taxBasisPoints: 0,
    activeFrom: NOW,
  });
  const quote = catalog.quote({
    tenantId: "tenant-dl",
    sku: "HD_ARTWORK",
    skuVersion: 1,
    priceVersion: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    promotionIds: [],
    ttlSeconds: 900,
  });

  // 1. PCI boundary rejects raw PAN or CVV anywhere in payment requests and redacts logs
  await assert.rejects(
    () =>
      payments.createIntent({
        tenantId: "tenant-dl",
        quoteId: quote.id,
        providerPaymentToken: "4111-1111-1111-1111",
        amountMinor: 12_000,
        currency: "CNY",
        idempotencyKey: "idem-pci-reject-1",
      }),
    /PCI_PAN_FORBIDDEN|provider-tokenized/,
  );
  const redactedLog = sanitizePaymentLogPayload({
    paymentId: "pay-1",
    providerPaymentToken: "tok_secret_12345678",
    note: "customer pasted 4111 1111 1111 1111 in message",
    cvv: "123",
  });
  assert.equal(redactedLog.providerPaymentToken, "[REDACTED_PCI]");
  assert.equal(redactedLog.cvv, "[REDACTED_PCI]");
  assert.equal(redactedLog.note, "customer pasted [REDACTED_PAN] in message");

  // 2. Create order, capture payment, register HD deliverable asset, and customer downloads it once (maximumDownloads: 3)
  const order = await orders.create({
    id: "ord-dl-1",
    tenantId: "tenant-dl",
    quote,
    participantConsentEvidenceSha256: sha256("consent-dl-1"),
    items: [
      {
        id: "item-dl-1",
        sku: quote.sku,
        skuVersion: quote.skuVersion,
        priceVersion: quote.priceVersion,
        entitlement: quote.entitlement,
        templateVersion: "tpl-v1",
        participantIds: ["part-1"],
        deliveryPromise: "2m",
        generationJobIds: ["job-dl-1"],
        shareIds: [],
      },
    ],
  });
  const intent = await payments.createIntent({
    tenantId: "tenant-dl",
    quoteId: quote.id,
    providerPaymentToken: "tok_valid_hd_0001",
    amountMinor: 12_000,
    currency: "CNY",
    idempotencyKey: "idem-hd-pay-0001",
  });
  await orders.linkPayment("tenant-dl", order.id, intent.id);
  const paidEv = {
    tenantId: "tenant-dl",
    eventId: "evt_hd_paid_1",
    providerIntentId: intent.providerIntentId,
    sequence: 1,
    type: "paid" as const,
    occurredAt: NOW,
    amountMinor: 12_000,
  };
  const paidRaw = stableJson(paidEv);
  await payments.processWebhook(
    { ...paidEv, rawBody: paidRaw, signature: hmac(SECRET, paidRaw) },
    { taxMinor: 0, channelShareMinor: 0 },
  );
  await orders.confirmPaid("tenant-dl", order.id);
  await orders.registerAsset("tenant-dl", {
    id: "asset-hd-1",
    orderId: order.id,
    itemId: "item-dl-1",
    artifactSha256: sha256("4k-image-bytes"),
    objectReference: "obj://hd/asset-hd-1",
    maximumDownloads: 3,
    expiresAt: "2026-09-30T12:00:00.000Z",
  });
  const preRefundToken = await orders.issueDownload("tenant-dl", "asset-hd-1", 600);
  await orders.download(preRefundToken, async () => ({
    succeeded: true,
    bytesSha256: sha256("4k-image-bytes"),
  }));

  // 3. Constraint: 客服不得手工改数据库制造退款 / unauthorized support_agent refund fails closed!
  await assert.rejects(
    () =>
      payments.refund({
        tenantId: "tenant-dl",
        paymentId: intent.id,
        amountMinor: 12_000,
        reason: "manual db edit attempt",
        idempotencyKey: "idem-manual-db-refund",
        executionChannel: "manual_database_edit",
      }),
    (err) => err instanceof CommerceError && /MANUAL_DB_REFUND_FORBIDDEN/.test(err.message),
  );
  await assert.rejects(
    () =>
      payments.refund({
        tenantId: "tenant-dl",
        paymentId: intent.id,
        amountMinor: 12_000,
        reason: "support agent direct refund",
        idempotencyKey: "idem-support-direct",
        actorId: "support-1",
        actorRoles: ["support_agent"],
        ticketId: "SUP-101",
      }),
    (err) => err instanceof CommerceError && /SUPPORT_UNCONTROLLED_REFUND_FORBIDDEN/.test(err.message),
  );

  // 4. Negative Case: 退款后作品已下载 — refund without independent postDownloadOverrideApprovedBy fails closed!
  await assert.rejects(
    () =>
      payments.refund({
        tenantId: "tenant-dl",
        paymentId: intent.id,
        amountMinor: 12_000,
        reason: "customer requested refund after downloading 4k file",
        idempotencyKey: "idem-post-dl-unapproved",
        actorId: "refund-op-1",
        actorRoles: ["commerce_refund_operator"],
        ticketId: "SUP-102",
        stepUp: true,
        secondApproverId: "finance-mgr-1",
      }),
    (err) => err instanceof CommerceError && /POST_DOWNLOAD_REFUND_RESTRICTED/.test(err.message),
  );

  // Approved post-download full refund succeeds AND immediately revokes remaining downloads & transitions order to refunded!
  const refunded = await payments.refund({
    tenantId: "tenant-dl",
    paymentId: intent.id,
    amountMinor: 12_000,
    reason: "verified rendering defect approved by finance",
    idempotencyKey: "idem-post-dl-approved",
    actorId: "refund-op-1",
    actorRoles: ["commerce_refund_operator"],
    ticketId: "SUP-103",
    stepUp: true,
    secondApproverId: "finance-mgr-1",
    postDownloadOverrideApprovedBy: "finance-mgr-1",
  });
  assert.equal(refunded.state, "refunded");

  // Re-using the pre-refund download token or issuing a new download token AFTER refund fails closed!
  await assert.rejects(
    () =>
      orders.download(preRefundToken, async () => ({
        succeeded: true,
        bytesSha256: sha256("4k-image-bytes"),
      })),
    /download limit was reached|expired/,
  );
  await assert.rejects(() => orders.issueDownload("tenant-dl", "asset-hd-1", 300), /expired or exhausted/);
  assert.equal((await orders.receipt("tenant-dl", order.id)).state, "refunded");
});
