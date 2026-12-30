import assert from "node:assert/strict";
import test from "node:test";
import {
  B28_ORDER_STATES,
  b28Sha256,
  buildB28OrderReceiptAndLicenseDossier,
  evaluateB28PartialFailureAndItemRemedy,
  evaluateB28VerifiedOrderEventTransition,
  mintB28SignedDownloadToken,
  projectB28PublicDeliveryAssetView,
  validateAndBuildB28OrderSnapshot,
  verifyB28SignedDownloadTokenAndIntegrity,
} from "../dist/b28-orders-digital-delivery-engine.js";

const SAMPLE_ENTITLEMENT = {
  ageNodes: 10,
  participants: 2,
  resolution: "4k",
  redoCount: 1,
  retentionDays: 90,
  exportAllowed: true,
  printAllowed: true,
  supportTier: "priority",
};

const SECRET_HEX = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

test("B28-R01, B28-R03, Constraint 2 & Negative Case 1: immutable order-item snapshots, all 8 states via verified events only, and duplicate completion event deduplication", () => {
  assert.deepEqual(B28_ORDER_STATES, [
    "awaiting-consent",
    "paid",
    "processing",
    "partial",
    "fulfilled",
    "cancelled",
    "refunded",
    "disputed",
  ]);

  const quoteSha = b28Sha256("quote-b28-001");
  const consentSha = b28Sha256("consent-b28-001");
  const order0 = validateAndBuildB28OrderSnapshot({
    orderId: "ord_b28_001",
    tenantId: "tenant_b28_unit",
    buyerActorId: "buyer_alice",
    consentVerified: false,
    jurisdictionRegion: "CN",
    nowIso: "2027-01-07T08:00:00.000Z",
    items: [
      {
        itemId: "item_timeline_hd",
        quoteId: "qt_001",
        sku: "SKU_TIMELINE_VIDEO_BUNDLE",
        skuVersion: 2,
        priceVersion: 3,
        subtotalMinor: 9_000,
        taxMinor: 900,
        totalMinor: 9_900,
        currency: "CNY",
        entitlement: SAMPLE_ENTITLEMENT,
        templateId: "tpl_family_cinema",
        templateVersion: "v2.1",
        participantIds: ["part_alice", "part_bob"],
        deliveryPromise: { slaTargetMinutes: 10, summary: "4K 10-node timeline + 15s companion video within 10m" },
        quoteSnapshotSha256: quoteSha,
        expectedNodeCount: 10,
        companionVideoRequired: true,
      },
    ],
  });

  assert.equal(order0.state, "awaiting-consent");
  assert.equal(order0.totalMinor, 9_900);
  assert.equal(order0.items[0].quoteSnapshotSha256, quoteSha);

  // Constraint 2: Reject unverified client event source
  assert.throws(
    () =>
      evaluateB28VerifiedOrderEventTransition(order0, {
        eventId: "ev_spoof_1",
        eventSource: "client_assertion",
        sourceArtifactSha256: b28Sha256("fake"),
        occurredAtIso: "2027-01-07T08:01:00.000Z",
        eventKind: "payment.settled",
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "UNVERIFIED_ORDER_EVENT_SOURCE",
  );

  // Verified payment arrives BEFORE participant consent completes -> records settlementVerified, stays in awaiting-consent!
  const stepPay = evaluateB28VerifiedOrderEventTransition(order0, {
    eventId: "ev_pay_001",
    eventSource: "verified_payment_ledger",
    sourceArtifactSha256: b28Sha256("pay_001"),
    occurredAtIso: "2027-01-07T08:01:00.000Z",
    eventKind: "payment.settled",
    paymentId: "pay_b26_001",
    settlementKind: "b26_payment",
    settledAmountMinor: 9_900,
    settledCurrency: "CNY",
  });
  assert.equal(stepPay.nextState, "awaiting-consent");
  assert.equal(stepPay.nextOrder.settlementVerified, true);

  // Verified participant consent arrives -> automatically transitions awaiting-consent -> paid!
  const stepConsent = evaluateB28VerifiedOrderEventTransition(stepPay.nextOrder, {
    eventId: "ev_consent_001",
    eventSource: "verified_consent_authority",
    sourceArtifactSha256: consentSha,
    occurredAtIso: "2027-01-07T08:02:00.000Z",
    eventKind: "consent.verified",
    consentEvidenceSha256: consentSha,
  });
  assert.equal(stepConsent.nextState, "paid");

  // Workflow starts -> paid -> processing
  const stepProc = evaluateB28VerifiedOrderEventTransition(stepConsent.nextOrder, {
    eventId: "ev_wf_start_001",
    eventSource: "verified_generation_workflow",
    sourceArtifactSha256: b28Sha256("job_001"),
    occurredAtIso: "2027-01-07T08:03:00.000Z",
    eventKind: "workflow.started",
    itemId: "item_timeline_hd",
    generationJobId: "job_b09_001",
    videoJobId: "job_b16_001",
  });
  assert.equal(stepProc.nextState, "processing");

  // Full completion -> processing -> fulfilled
  const stepDone = evaluateB28VerifiedOrderEventTransition(stepProc.nextOrder, {
    eventId: "ev_wf_done_001",
    eventSource: "verified_generation_workflow",
    sourceArtifactSha256: b28Sha256("job_done_001"),
    occurredAtIso: "2027-01-07T08:06:00.000Z",
    eventKind: "workflow.item_outcome",
    itemId: "item_timeline_hd",
    deliveredNodeCount: 10,
    failedNodeIds: [],
    companionVideoDelivered: true,
    exportId: "exp_b10_001",
    shareId: "shr_b10_001",
  });
  assert.equal(stepDone.nextState, "fulfilled");
  assert.equal(stepDone.deduplicated, false);

  // Negative Case 1: Duplicate order completion event (both exact same eventId AND re-emitted identical outcome eventId) deduplicates cleanly!
  const dupSameId = evaluateB28VerifiedOrderEventTransition(stepDone.nextOrder, {
    eventId: "ev_wf_done_001",
    eventSource: "verified_generation_workflow",
    sourceArtifactSha256: b28Sha256("job_done_001"),
    occurredAtIso: "2027-01-07T08:06:05.000Z",
    eventKind: "workflow.item_outcome",
    itemId: "item_timeline_hd",
    deliveredNodeCount: 10,
    failedNodeIds: [],
    companionVideoDelivered: true,
  });
  assert.equal(dupSameId.deduplicated, true);
  assert.equal(dupSameId.stateChanged, false);

  const dupNewIdSamePayload = evaluateB28VerifiedOrderEventTransition(stepDone.nextOrder, {
    eventId: "ev_wf_done_001_retry",
    eventSource: "verified_generation_workflow",
    sourceArtifactSha256: b28Sha256("job_done_001"),
    occurredAtIso: "2027-01-07T08:06:10.000Z",
    eventKind: "workflow.item_outcome",
    itemId: "item_timeline_hd",
    deliveredNodeCount: 10,
    failedNodeIds: [],
    companionVideoDelivered: true,
    exportId: "exp_b10_001",
    shareId: "shr_b10_001",
  });
  assert.equal(dupNewIdSamePayload.deduplicated, true);
  assert.equal(dupNewIdSamePayload.stateChanged, false);

  // Dispute & refund transitions: fulfilled -> disputed -> refunded (terminal)
  const stepDispute = evaluateB28VerifiedOrderEventTransition(dupNewIdSamePayload.nextOrder, {
    eventId: "ev_dispute_001",
    eventSource: "verified_payment_ledger",
    sourceArtifactSha256: b28Sha256("disp_001"),
    occurredAtIso: "2027-01-07T09:00:00.000Z",
    eventKind: "payment.disputed",
  });
  assert.equal(stepDispute.nextState, "disputed");
  assert.equal(stepDispute.revokeCloudDeliveryAndShares, true);

  const stepRefund = evaluateB28VerifiedOrderEventTransition(stepDispute.nextOrder, {
    eventId: "ev_refund_001",
    eventSource: "verified_payment_ledger",
    sourceArtifactSha256: b28Sha256("ref_001"),
    occurredAtIso: "2027-01-07T09:10:00.000Z",
    eventKind: "payment.refunded",
    refundAmountMinor: 9_900,
    refundCause: "platform_technical_fault",
  });
  assert.equal(stepRefund.nextState, "refunded");
  assert.equal(
    stepRefund.nextOrder.postRefundPolicy,
    "revoke_cloud_and_statutory_fault_retain_downloaded_personal_copy",
  );
});

test("B28-R02, Constraint 1 & Negative Case 2: short-lived actor-bound signed download tokens reject forwarded recipients, redact internal S3 URIs, and never charge failed downloads", () => {
  const quoteSha = b28Sha256("quote-b28-dl");
  const consentSha = b28Sha256("consent-b28-dl");
  let order = validateAndBuildB28OrderSnapshot({
    orderId: "ord_b28_dl",
    tenantId: "tenant_b28_unit",
    buyerActorId: "buyer_alice",
    consentVerified: true,
    consentEvidenceSha256: consentSha,
    nowIso: "2027-01-07T08:00:00.000Z",
    items: [
      {
        itemId: "item_1",
        quoteId: "qt_dl",
        sku: "SKU_4K",
        skuVersion: 1,
        priceVersion: 1,
        subtotalMinor: 3_000,
        taxMinor: 0,
        totalMinor: 3_000,
        currency: "USD",
        entitlement: SAMPLE_ENTITLEMENT,
        templateId: "tpl_1",
        templateVersion: "v1",
        participantIds: ["part_alice"],
        deliveryPromise: { slaTargetMinutes: 5, summary: "5m digital delivery" },
        quoteSnapshotSha256: quoteSha,
        expectedNodeCount: 10,
      },
    ],
  });

  order = evaluateB28VerifiedOrderEventTransition(order, {
    eventId: "ev_dl_pay",
    eventSource: "verified_payment_ledger",
    sourceArtifactSha256: b28Sha256("pay_dl"),
    occurredAtIso: "2027-01-07T08:01:00.000Z",
    eventKind: "payment.settled",
    paymentId: "pay_dl_1",
    settledAmountMinor: 3_000,
    settledCurrency: "USD",
  }).nextOrder;

  order = evaluateB28VerifiedOrderEventTransition(order, {
    eventId: "ev_dl_done",
    eventSource: "verified_generation_workflow",
    sourceArtifactSha256: b28Sha256("wf_dl"),
    occurredAtIso: "2027-01-07T08:02:00.000Z",
    eventKind: "workflow.item_outcome",
    itemId: "item_1",
    deliveredNodeCount: 10,
    failedNodeIds: [],
  }).nextOrder;

  const assetBytesSha = b28Sha256("verified-4k-composite-image-bytes");
  const storedAsset = {
    assetId: "ast_b28_001",
    tenantId: "tenant_b28_unit",
    orderId: "ord_b28_dl",
    itemId: "item_1",
    deliverableKind: "timeline_composite",
    artifactSha256: assetBytesSha,
    internalStorageUri: "s3://ltm-prod-private-derived-vault/tenant_b28_unit/ord_b28_dl/raw.jpg",
    contentType: "image/jpeg",
    byteLength: 4_194_304,
    visibleAiLabelApplied: true,
    c2paManifestDigestSha256: b28Sha256("c2pa-manifest-001"),
    maximumDownloads: 2,
    downloadCount: 0,
    expiresAt: "2027-01-14T08:00:00.000Z",
    status: "active",
    createdAt: "2027-01-07T08:02:00.000Z",
    updatedAt: "2027-01-07T08:02:00.000Z",
  };

  // Constraint 1: Public asset view completely strips internalStorageUri!
  const pubView = projectB28PublicDeliveryAssetView(storedAsset);
  assert.equal("internalStorageUri" in pubView, false);
  assert.equal(JSON.stringify(pubView).includes("s3://"), false);

  const nowMs = Date.parse("2027-01-07T08:03:00.000Z");
  const minted = mintB28SignedDownloadToken({
    signingSecretHex: SECRET_HEX,
    order,
    asset: storedAsset,
    recipientActorId: "buyer_alice",
    ttlSeconds: 300,
    nowMs,
  });
  assert.equal(minted.accountPermissionsTransferred, false);

  // Negative Case 2: Forwarded download token redeemed by another user ('intruder_mallory') fails closed with 403!
  assert.throws(
    () =>
      verifyB28SignedDownloadTokenAndIntegrity({
        signingSecretHex: SECRET_HEX,
        downloadToken: minted.downloadToken,
        callerTenantId: "tenant_b28_unit",
        callerActorId: "intruder_mallory",
        order,
        asset: storedAsset,
        nowMs: nowMs + 10_000,
        fetchedObjectOutcome: { fetchSucceeded: true, actualBytesSha256: assetBytesSha },
      }),
    (err) =>
      err.code === "AUTH_FORBIDDEN" &&
      err.details?.reasonCode === "FORWARDED_DELIVERY_TOKEN_FORBIDDEN",
  );

  // B28-R02: Failed or corrupted download does NOT charge download quota!
  assert.throws(
    () =>
      verifyB28SignedDownloadTokenAndIntegrity({
        signingSecretHex: SECRET_HEX,
        downloadToken: minted.downloadToken,
        callerTenantId: "tenant_b28_unit",
        callerActorId: "buyer_alice",
        order,
        asset: storedAsset,
        nowMs: nowMs + 15_000,
        fetchedObjectOutcome: { fetchSucceeded: true, actualBytesSha256: b28Sha256("corrupted-bytes") },
      }),
    (err) =>
      err.code === "DEPENDENCY_UNAVAILABLE" &&
      err.details?.downloadQuotaCharged === false,
  );

  // Valid download succeeds and increments count by 1 (remaining = 1)
  const dlOk = verifyB28SignedDownloadTokenAndIntegrity({
    signingSecretHex: SECRET_HEX,
    downloadToken: minted.downloadToken,
    callerTenantId: "tenant_b28_unit",
    callerActorId: "buyer_alice",
    order,
    asset: storedAsset,
    nowMs: nowMs + 20_000,
    fetchedObjectOutcome: { fetchSucceeded: true, actualBytesSha256: assetBytesSha },
  });
  assert.equal(dlOk.nextDownloadCount, 1);
  assert.equal(dlOk.remainingDownloads, 1);
});

test("B28-R04, B28-R05, Constraint 3 & Negative Case 3: partial node failure with generated video stays 'partial' (never 'fulfilled'), pro-rata remedies, and unified receipt/license/post-refund dossier", () => {
  const quoteSha = b28Sha256("quote-b28-partial");
  const consentSha = b28Sha256("consent-b28-partial");
  let order = validateAndBuildB28OrderSnapshot({
    orderId: "ord_b28_partial",
    tenantId: "tenant_b28_unit",
    buyerActorId: "buyer_alice",
    consentVerified: true,
    consentEvidenceSha256: consentSha,
    nowIso: "2027-01-07T10:00:00.000Z",
    items: [
      {
        itemId: "item_combo",
        quoteId: "qt_combo",
        sku: "SKU_COMBO_VIDEO",
        skuVersion: 1,
        priceVersion: 1,
        subtotalMinor: 12_000,
        taxMinor: 0,
        totalMinor: 12_000,
        currency: "USD",
        entitlement: SAMPLE_ENTITLEMENT,
        templateId: "tpl_cinema",
        templateVersion: "v1",
        participantIds: ["part_alice"],
        deliveryPromise: { slaTargetMinutes: 15, summary: "10 age nodes + video" },
        quoteSnapshotSha256: quoteSha,
        expectedNodeCount: 10,
        companionVideoRequired: true,
      },
    ],
  });

  order = evaluateB28VerifiedOrderEventTransition(order, {
    eventId: "ev_p_pay",
    eventSource: "verified_payment_ledger",
    sourceArtifactSha256: b28Sha256("pay_p"),
    occurredAtIso: "2027-01-07T10:01:00.000Z",
    eventKind: "payment.settled",
    paymentId: "pay_combo_1",
    settledAmountMinor: 12_000,
    settledCurrency: "USD",
  }).nextOrder;

  // Negative Case 3: 7 of 10 age nodes succeeded, 3 nodes failed, AND companion video succeeded!
  // Attempting to disguise this as explicitTargetState: 'fulfilled' MUST fail closed with 422!
  assert.throws(
    () =>
      evaluateB28VerifiedOrderEventTransition(order, {
        eventId: "ev_p_fake_fulfill",
        eventSource: "verified_generation_workflow",
        sourceArtifactSha256: b28Sha256("wf_p_fake"),
        occurredAtIso: "2027-01-07T10:05:00.000Z",
        eventKind: "workflow.item_outcome",
        itemId: "item_combo",
        deliveredNodeCount: 7,
        failedNodeIds: ["node_age_70", "node_age_80", "node_age_90"],
        companionVideoDelivered: true,
        explicitTargetState: "fulfilled",
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "PARTIAL_FAILURE_CANNOT_MASQUERADE_AS_FULFILLED",
  );

  // Recording truthful partial outcome transitions order to 'partial'
  const partialRes = evaluateB28VerifiedOrderEventTransition(order, {
    eventId: "ev_p_truth",
    eventSource: "verified_generation_workflow",
    sourceArtifactSha256: b28Sha256("wf_p_truth"),
    occurredAtIso: "2027-01-07T10:05:00.000Z",
    eventKind: "workflow.item_outcome",
    itemId: "item_combo",
    deliveredNodeCount: 7,
    failedNodeIds: ["node_age_70", "node_age_80", "node_age_90"],
    companionVideoDelivered: true,
  });
  assert.equal(partialRes.nextState, "partial");

  // Apply pro-rata partial refund for the 3 failed nodes (3 / (10 + 2) = 25% of 12,000 = 3,000 minor)
  const rem = evaluateB28PartialFailureAndItemRemedy({
    order: partialRes.nextOrder,
    itemId: "item_combo",
    remedyKind: "partial_refund",
    failureCause: "platform_technical_fault",
    reason: "Pro-rata refund for 3 failed upper-age nodes while preserving delivered video & 7 nodes",
    caseTicketId: "SUP-B28-101",
    nowIso: "2027-01-07T10:08:00.000Z",
  });
  assert.equal(rem.proRataFailedShareMinor, 3_000);
  assert.equal(rem.remedyEntry.refundAmountMinor, 3_000);
  assert.equal(rem.updatedOrder.state, "partial");
  assert.equal(rem.updatedOrder.refundedTotalMinor, 3_000);

  // P0-1 Regression: Once item is 'remedied_settled', repeated partial_refund or grant_pro_rata_credits fails closed!
  assert.throws(
    () =>
      evaluateB28PartialFailureAndItemRemedy({
        order: rem.updatedOrder,
        itemId: "item_combo",
        remedyKind: "grant_pro_rata_credits",
        failureCause: "platform_technical_fault",
        reason: "Attempted double-compensation mint after partial refund",
        nowIso: "2027-01-07T10:08:30.000Z",
      }),
    (err) => err.code === "VERSION_CONFLICT" && err.details?.reasonCode === "ITEM_REMEDY_ALREADY_SETTLED",
  );

  // P0-1 Regression: An order in 'processing' with 0 actual failed nodes CANNOT claim pro-rata credits!
  const inFlightProcessing = evaluateB28VerifiedOrderEventTransition(order, {
    eventId: "ev_p_started_only",
    eventSource: "verified_generation_workflow",
    sourceArtifactSha256: b28Sha256("wf_started"),
    occurredAtIso: "2027-01-07T10:02:00.000Z",
    eventKind: "workflow.started",
    itemId: "item_combo",
    generationJobId: "job_inflight_0",
  }).nextOrder;
  assert.throws(
    () =>
      evaluateB28PartialFailureAndItemRemedy({
        order: inFlightProcessing,
        itemId: "item_combo",
        remedyKind: "grant_pro_rata_credits",
        failureCause: "platform_technical_fault",
        reason: "Premature credit claim while 0 nodes have failed",
        nowIso: "2027-01-07T10:02:30.000Z",
      }),
    (err) => err.code === "VERSION_CONFLICT" && err.details?.reasonCode === "NO_PARTIAL_FAILURE_ON_ITEM",
  );

  // B28-R05: Build complete receipt, license, AI disclosure, retention/deletion & support dossier
  const dossier = buildB28OrderReceiptAndLicenseDossier({
    order: rem.updatedOrder,
    assets: [],
    remediesCount: 1,
    nowIso: "2027-01-07T10:09:00.000Z",
  });
  assert.equal(dossier.invoiceAndPaymentSummary.grossTotalMinor, 12_000);
  assert.equal(dossier.invoiceAndPaymentSummary.refundedTotalMinor, 3_000);
  assert.equal(dossier.invoiceAndPaymentSummary.netPaidMinor, 9_000);
  assert.equal(dossier.invoiceAndPaymentSummary.invoiceEligible, true);
  assert.equal(dossier.licenseCertificate.transferable, false);
  assert.equal(dossier.licenseCertificate.cloudRedownloadAllowed, true);
  assert.equal(dossier.aiLabelAndProvenanceNotice.illustrativeOnlyNotPredictive, true);
  assert.equal(dossier.customerSupportEntrypoint.partialFailureRemediesCount, 1);

  // P0-3 Regression: B27 credit-settled order rejects underpaid creditUnits=1, blocks fiat partial_refund, and reports netPaidMinor=0 & invoiceEligible=false!
  let creditOrd = validateAndBuildB28OrderSnapshot({
    orderId: "ord_b28_credit_p03",
    tenantId: "tenant_b28_unit",
    buyerActorId: "buyer_carol",
    consentVerified: true,
    consentEvidenceSha256: b28Sha256("carol_consent"),
    nowIso: "2027-01-07T11:00:00.000Z",
    items: [
      {
        itemId: "item_crd_1",
        quoteId: "qt_crd_1",
        sku: "SKU_4K_VIDEO",
        skuVersion: 1,
        priceVersion: 1,
        subtotalMinor: 12_000,
        taxMinor: 0,
        totalMinor: 12_000,
        currency: "CNY",
        entitlement: SAMPLE_ENTITLEMENT,
        templateId: "tpl_cinema",
        templateVersion: "v1",
        participantIds: ["part_carol"],
        deliveryPromise: { slaTargetMinutes: 15, summary: "10 nodes + video" },
        quoteSnapshotSha256: quoteSha,
        expectedNodeCount: 10,
        companionVideoRequired: true,
      },
    ],
  });
  assert.throws(
    () =>
      evaluateB28VerifiedOrderEventTransition(creditOrd, {
        eventId: "ev_crd_underpay",
        eventSource: "verified_payment_ledger",
        sourceArtifactSha256: b28Sha256("crd_1"),
        occurredAtIso: "2027-01-07T11:01:00.000Z",
        eventKind: "payment.settled",
        paymentId: "crd_consume_1",
        settlementKind: "b27_credits",
        settledCreditUnits: 1,
      }),
    (err) => err.details?.reasonCode === "CLIENT_CREDIT_PRICE_OVERRIDE_FORBIDDEN",
  );
  creditOrd = evaluateB28VerifiedOrderEventTransition(creditOrd, {
    eventId: "ev_crd_exact_12",
    eventSource: "verified_payment_ledger",
    sourceArtifactSha256: b28Sha256("crd_12"),
    occurredAtIso: "2027-01-07T11:01:00.000Z",
    eventKind: "payment.settled",
    paymentId: "crd_consume_12",
    settlementKind: "b27_credits",
    settledCreditUnits: 12,
  }).nextOrder;
  const creditReceipt = buildB28OrderReceiptAndLicenseDossier({
    order: creditOrd,
    assets: [],
    remediesCount: 0,
    nowIso: "2027-01-07T11:02:00.000Z",
  });
  assert.equal(creditReceipt.invoiceAndPaymentSummary.netPaidMinor, 0);
  assert.equal(creditReceipt.invoiceAndPaymentSummary.settledCreditUnits, 12);
  assert.equal(creditReceipt.invoiceAndPaymentSummary.catalogReferenceTotalMinor, 12_000);
  assert.equal(creditReceipt.invoiceAndPaymentSummary.invoiceEligible, false);
});
