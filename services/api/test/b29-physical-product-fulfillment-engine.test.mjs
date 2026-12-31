import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import test from "node:test";

import {
  B29DomainError,
  B29_PRODUCT_KINDS,
  evaluateB29PrintPreflight,
  evaluateB29QualityResolution,
  evaluateB29VendorWebhookTransition,
  getB29ProductSpec,
  issueB29SeparatedTransferEnvelopes,
  lockB29SoftProof,
  sha256Hex,
  signB29VendorWebhook,
  verifyB29VendorDeletionReceipt,
} from "../dist/b29-physical-product-fulfillment-engine.js";

const SAMPLE_ASSET_SHA = sha256Hex("b29-synthetic-print-asset-v1");
const SAMPLE_ADDR_SHA = sha256Hex("b29-synthetic-recipient-address-v1");
const SAMPLE_EVIDENCE_SHA = sha256Hex("b29-synthetic-damage-photo-evidence-v1");

test("B29-R01: all 5 product specs define dimensions, bleed, color, DPI, QR cap, packaging, and no-secondary-use", () => {
  assert.deepEqual([...B29_PRODUCT_KINDS], [
    "photo-book",
    "frame",
    "postcard",
    "desk-calendar",
    "gift-box",
  ]);
  for (const kind of B29_PRODUCT_KINDS) {
    const spec = getB29ProductSpec(kind);
    assert.ok(spec.widthMm > 0 && spec.heightMm > 0);
    assert.ok(spec.bleedMm >= 2);
    assert.equal(spec.minDpi, 300);
    assert.equal(spec.fontsEmbeddedRequired, true);
    assert.equal(spec.qrAllowPermanentPublicFaceUrl, false);
    assert.equal(spec.secondaryUseProhibited, true);
    assert.ok(spec.maxVendorRetentionHours > 0 && spec.maxVendorRetentionHours <= 168);
  }
  assert.throws(
    () => getB29ProductSpec("unknown-item"),
    (err) => err instanceof B29DomainError && err.code === "B29_UNKNOWN_PRODUCT_KIND",
  );
});

test("B29-R02: preflight rejects low-resolution misprint and permanent public face QR URL, then locks soft proof", () => {
  const lowRes = evaluateB29PrintPreflight({
    orderId: "ord-b29-1",
    tenantId: "tenant-alpha",
    productKind: "photo-book",
    assetSha256: SAMPLE_ASSET_SHA,
    widthPx: 1200,
    heightPx: 1600,
    bleedMm: 3,
    colorProfile: "CMYK-FOGRA39",
    fontsEmbedded: true,
    aiDisclosureIncluded: true,
    qrTargetUrl: "https://example.test/public/faces/permanent-link",
    qrIsPermanentPublicFaceUrl: true,
    qrTtlSeconds: 99999999,
  });
  assert.equal(lowRes.passed, false);
  assert.ok(lowRes.issues.includes("LOW_RESOLUTION"));
  assert.ok(lowRes.issues.includes("PERMANENT_PUBLIC_FACE_QR_FORBIDDEN"));
  assert.ok(lowRes.issues.includes("QR_TTL_EXCEEDED_OR_MISSING"));

  const valid = evaluateB29PrintPreflight({
    orderId: "ord-b29-1",
    tenantId: "tenant-alpha",
    productKind: "photo-book",
    assetSha256: SAMPLE_ASSET_SHA,
    widthPx: 2600,
    heightPx: 3500,
    bleedMm: 3,
    colorProfile: "CMYK-FOGRA39",
    fontsEmbedded: true,
    aiDisclosureIncluded: true,
    qrTargetUrl: "https://example.test/ephemeral/share?t=signed",
    qrIsPermanentPublicFaceUrl: false,
    qrTtlSeconds: 3600 * 24,
  });
  assert.equal(valid.passed, true);
  assert.equal(valid.issues.length, 0);

  assert.throws(
    () =>
      lockB29SoftProof({
        orderId: "ord-b29-1",
        tenantId: "tenant-alpha",
        actorId: "usr-1",
        preflightResult: valid,
        assetSha256: SAMPLE_ASSET_SHA,
        addressDigestSha256: SAMPLE_ADDR_SHA,
        quantity: 2,
        vendorId: "vendor-print-cn-1",
        slaHours: 72,
        irreversibleNoticeAcknowledged: false,
        approvedAtIso: "2026-12-31T12:00:00.000Z",
      }),
    (err) => err instanceof B29DomainError && err.code === "B29_IRREVERSIBLE_NOTICE_REQUIRED",
  );

  const lock = lockB29SoftProof({
    orderId: "ord-b29-1",
    tenantId: "tenant-alpha",
    actorId: "usr-1",
    preflightResult: valid,
    assetSha256: SAMPLE_ASSET_SHA,
    addressDigestSha256: SAMPLE_ADDR_SHA,
    quantity: 2,
    vendorId: "vendor-print-cn-1",
    slaHours: 72,
    irreversibleNoticeAcknowledged: true,
    approvedAtIso: "2026-12-31T12:00:00.000Z",
  });
  assert.match(lock.lockHash, /^[0-9a-f]{64}$/);
  assert.equal(lock.irreversibleNoticeAcknowledged, true);
});

test("B29-R03: vendor webhooks verify HMAC, replay idempotently, and reject duplicate production or bad cancellation", () => {
  const secret = "vendor-webhook-secret-test-key";
  const unsigned = {
    eventId: "evt-b29-100",
    vendorId: "vendor-print-cn-1",
    orderId: "ord-b29-1",
    tenantId: "tenant-alpha",
    nextState: "in-production",
    vendorProductionKey: "prod-key-100",
    trackingNumber: null,
    occurredAtIso: "2026-12-31T12:05:00.000Z",
  };
  const sig = signB29VendorWebhook(unsigned, secret);

  // Bad signature fails closed
  assert.throws(
    () =>
      evaluateB29VendorWebhookTransition({
        currentState: "production-locked",
        event: { ...unsigned, signatureHex: "0".repeat(64) },
        webhookSecret: secret,
        seenEventIds: new Set(),
        activeProductionKeys: new Set(),
      }),
    (err) => err instanceof B29DomainError && err.code === "B29_INVALID_WEBHOOK_SIGNATURE",
  );

  // Duplicate vendor production key rejected
  assert.throws(
    () =>
      evaluateB29VendorWebhookTransition({
        currentState: "production-locked",
        event: { ...unsigned, signatureHex: sig },
        webhookSecret: secret,
        seenEventIds: new Set(),
        activeProductionKeys: new Set(["prod-key-100"]),
      }),
    (err) => err instanceof B29DomainError && err.code === "B29_DUPLICATE_VENDOR_PRODUCTION",
  );

  // Valid transition succeeds
  const applied = evaluateB29VendorWebhookTransition({
    currentState: "production-locked",
    event: { ...unsigned, signatureHex: sig },
    webhookSecret: secret,
    seenEventIds: new Set(),
    activeProductionKeys: new Set(),
  });
  assert.deepEqual(applied, { nextState: "in-production", idempotentReplay: false });

  // Exact event replay is idempotent
  const replay = evaluateB29VendorWebhookTransition({
    currentState: "in-production",
    event: { ...unsigned, signatureHex: sig },
    webhookSecret: secret,
    seenEventIds: new Set(["evt-b29-100"]),
    activeProductionKeys: new Set(["prod-key-100"]),
  });
  assert.deepEqual(replay, { nextState: "in-production", idempotentReplay: true });

  // Cancellation blocked once irreversible production started
  const cancelUnsigned = {
    ...unsigned,
    eventId: "evt-b29-cancel",
    nextState: "cancelled",
  };
  const cancelSig = signB29VendorWebhook(cancelUnsigned, secret);
  assert.throws(
    () =>
      evaluateB29VendorWebhookTransition({
        currentState: "in-production",
        event: { ...cancelUnsigned, signatureHex: cancelSig },
        webhookSecret: secret,
        seenEventIds: new Set(["evt-b29-100"]),
        activeProductionKeys: new Set(["prod-key-100"]),
      }),
    (err) => err instanceof B29DomainError && err.code === "B29_CANCELLATION_BLOCKED_IN_PRODUCTION",
  );
});

test("B29-R04: separated address and media envelopes enforce distinct secrets and verify deletion receipt", () => {
  assert.throws(
    () =>
      issueB29SeparatedTransferEnvelopes({
        orderId: "ord-b29-1",
        tenantId: "tenant-alpha",
        vendorId: "vendor-print-cn-1",
        productKind: "postcard",
        assetSha256: SAMPLE_ASSET_SHA,
        recipientDigestSha256: SAMPLE_ADDR_SHA,
        nowMs: Date.parse("2026-12-31T12:00:00.000Z"),
        addressSigningSecret: "same-secret",
        mediaSigningSecret: "same-secret",
      }),
    (err) => err instanceof B29DomainError && err.code === "B29_SEPARATE_CREDENTIALS_REQUIRED",
  );

  const { addressEnvelope, mediaEnvelope } = issueB29SeparatedTransferEnvelopes({
    orderId: "ord-b29-1",
    tenantId: "tenant-alpha",
    vendorId: "vendor-print-cn-1",
    productKind: "postcard",
    assetSha256: SAMPLE_ASSET_SHA,
    recipientDigestSha256: SAMPLE_ADDR_SHA,
    nowMs: Date.parse("2026-12-31T12:00:00.000Z"),
    addressSigningSecret: "addr-secret-only-1",
    mediaSigningSecret: "media-secret-only-2",
  });
  assert.equal(addressEnvelope.envelopeType, "shipping-address-only");
  assert.equal(mediaEnvelope.envelopeType, "print-media-only");
  assert.equal(addressEnvelope.secondaryUseProhibited, true);
  assert.equal(mediaEnvelope.secondaryUseProhibited, true);
  assert.notEqual(addressEnvelope.tokenHex, mediaEnvelope.tokenHex);

  const receiptSecret = "vendor-deletion-secret";
  const receiptPayload = [
    "rcpt-1",
    "ord-b29-1",
    "tenant-alpha",
    "vendor-print-cn-1",
    SAMPLE_ASSET_SHA,
    SAMPLE_ADDR_SHA,
    "2027-01-03T12:00:00.000Z",
  ].join("|");
  const receiptSig = createHmac("sha256", receiptSecret).update(receiptPayload, "utf8").digest("hex");

  assert.equal(
    verifyB29VendorDeletionReceipt(
      {
        receiptId: "rcpt-1",
        orderId: "ord-b29-1",
        tenantId: "tenant-alpha",
        vendorId: "vendor-print-cn-1",
        assetSha256: SAMPLE_ASSET_SHA,
        addressDigestSha256: SAMPLE_ADDR_SHA,
        deletedAtIso: "2027-01-03T12:00:00.000Z",
        signatureHex: receiptSig,
      },
      receiptSecret,
    ),
    true,
  );
  assert.equal(
    verifyB29VendorDeletionReceipt(
      {
        receiptId: "rcpt-1",
        orderId: "ord-b29-1",
        tenantId: "tenant-alpha",
        vendorId: "vendor-print-cn-1",
        assetSha256: SAMPLE_ASSET_SHA,
        addressDigestSha256: SAMPLE_ADDR_SHA,
        deletedAtIso: "2027-01-03T12:00:00.000Z",
        signatureHex: "a".repeat(64),
      },
      receiptSecret,
    ),
    false,
  );
});

test("B29-R05: quality resolution handles expired asset reupload and revoked consent forced refund", () => {
  const expiredReprint = evaluateB29QualityResolution({
    orderId: "ord-b29-1",
    tenantId: "tenant-alpha",
    currentState: "damaged",
    evidenceSha256s: [SAMPLE_EVIDENCE_SHA],
    originalAssetExpired: true,
    consentStillActive: true,
    requestedDecision: "reprint",
    faultParty: "vendor",
    orderUnitCostCents: 10000,
    shippingCostCents: 1500,
    partnerCommissionBps: 1000,
  });
  assert.equal(expiredReprint.decision, "reprint");
  assert.equal(expiredReprint.requiresCustomerReupload, true);
  assert.equal(expiredReprint.vendorPenaltyCents, 10000);
  assert.ok(expiredReprint.reasonCodes.includes("ORIGINAL_ASSET_EXPIRED_REUPLOAD_REQUIRED"));

  const revokedConsent = evaluateB29QualityResolution({
    orderId: "ord-b29-1",
    tenantId: "tenant-alpha",
    currentState: "returned",
    evidenceSha256s: [SAMPLE_EVIDENCE_SHA],
    originalAssetExpired: false,
    consentStillActive: false,
    requestedDecision: "reprint",
    faultParty: "vendor",
    orderUnitCostCents: 10000,
    shippingCostCents: 1500,
    partnerCommissionBps: 1000,
  });
  assert.equal(revokedConsent.decision, "refund");
  assert.equal(revokedConsent.customerRefundCents, 11500);
  assert.equal(revokedConsent.vendorPenaltyCents, 11500);
  assert.equal(revokedConsent.partnerSettlementDeltaCents, -1000);
  assert.ok(revokedConsent.reasonCodes.includes("CONSENT_REVOKED_FORBIDS_REPRINT"));
});
