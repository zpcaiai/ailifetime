import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const B29_ERROR_PREFIX = "B29";

export const B29_PRODUCT_KINDS = [
  "photo-book",
  "frame",
  "postcard",
  "desk-calendar",
  "gift-box",
] as const;
export type B29ProductKind = (typeof B29_PRODUCT_KINDS)[number];

export const B29_COLOR_PROFILES = ["CMYK-FOGRA39", "sRGB", "Display-P3"] as const;
export type B29ColorProfile = (typeof B29_COLOR_PROFILES)[number];

export const B29_FULFILLMENT_STATES = [
  "draft",
  "preflight-passed",
  "soft-proof-approved",
  "production-locked",
  "in-production",
  "shipped",
  "delivered",
  "returned",
  "damaged",
  "reprint-requested",
  "refunded",
  "cancelled",
] as const;
export type B29FulfillmentState = (typeof B29_FULFILLMENT_STATES)[number];

export const B29_LEGAL_TRANSITIONS: Readonly<Record<B29FulfillmentState, readonly B29FulfillmentState[]>> = {
  draft: ["preflight-passed", "cancelled"],
  "preflight-passed": ["soft-proof-approved", "cancelled"],
  "soft-proof-approved": ["production-locked", "cancelled"],
  "production-locked": ["in-production"],
  "in-production": ["shipped", "damaged"],
  shipped: ["delivered", "returned", "damaged"],
  delivered: ["returned", "damaged"],
  returned: ["reprint-requested", "refunded"],
  damaged: ["reprint-requested", "refunded"],
  "reprint-requested": ["production-locked", "refunded"],
  refunded: [],
  cancelled: [],
};

export const B29_IRREVERSIBLE_STATES = new Set<B29FulfillmentState>([
  "production-locked",
  "in-production",
  "shipped",
]);

export const B29_QUALITY_FAULT_PARTIES = [
  "vendor",
  "carrier",
  "platform",
  "customer",
  "undetermined",
] as const;
export type B29QualityFaultParty = (typeof B29_QUALITY_FAULT_PARTIES)[number];

export const B29_REMEDY_DECISIONS = ["reprint", "refund", "partial-refund", "reject"] as const;
export type B29RemedyDecision = (typeof B29_REMEDY_DECISIONS)[number];

export interface B29ProductSpec {
  productKind: B29ProductKind;
  widthMm: number;
  heightMm: number;
  bleedMm: number;
  colorProfile: B29ColorProfile;
  minDpi: number;
  fontsEmbeddedRequired: boolean;
  qrMaxTtlSeconds: number;
  qrAllowPermanentPublicFaceUrl: false;
  packagingCode: string;
  maxVendorRetentionHours: number;
  secondaryUseProhibited: true;
}

export const B29_PRODUCT_SPECS: Readonly<Record<B29ProductKind, B29ProductSpec>> = {
  "photo-book": {
    productKind: "photo-book",
    widthMm: 210,
    heightMm: 285,
    bleedMm: 3,
    colorProfile: "CMYK-FOGRA39",
    minDpi: 300,
    fontsEmbeddedRequired: true,
    qrMaxTtlSeconds: 86400 * 30,
    qrAllowPermanentPublicFaceUrl: false,
    packagingCode: "HARDCOVER-RIGID-BOX",
    maxVendorRetentionHours: 168,
    secondaryUseProhibited: true,
  },
  frame: {
    productKind: "frame",
    widthMm: 297,
    heightMm: 420,
    bleedMm: 2,
    colorProfile: "Display-P3",
    minDpi: 300,
    fontsEmbeddedRequired: true,
    qrMaxTtlSeconds: 86400 * 30,
    qrAllowPermanentPublicFaceUrl: false,
    packagingCode: "CORNER-GUARD-CARTON",
    maxVendorRetentionHours: 168,
    secondaryUseProhibited: true,
  },
  postcard: {
    productKind: "postcard",
    widthMm: 105,
    heightMm: 148,
    bleedMm: 3,
    colorProfile: "CMYK-FOGRA39",
    minDpi: 300,
    fontsEmbeddedRequired: true,
    qrMaxTtlSeconds: 86400 * 14,
    qrAllowPermanentPublicFaceUrl: false,
    packagingCode: "PROTECTIVE-SLEEVE",
    maxVendorRetentionHours: 96,
    secondaryUseProhibited: true,
  },
  "desk-calendar": {
    productKind: "desk-calendar",
    widthMm: 210,
    heightMm: 148,
    bleedMm: 3,
    colorProfile: "CMYK-FOGRA39",
    minDpi: 300,
    fontsEmbeddedRequired: true,
    qrMaxTtlSeconds: 86400 * 30,
    qrAllowPermanentPublicFaceUrl: false,
    packagingCode: "COIL-GUARD-SLEEVE",
    maxVendorRetentionHours: 168,
    secondaryUseProhibited: true,
  },
  "gift-box": {
    productKind: "gift-box",
    widthMm: 320,
    heightMm: 240,
    bleedMm: 4,
    colorProfile: "CMYK-FOGRA39",
    minDpi: 300,
    fontsEmbeddedRequired: true,
    qrMaxTtlSeconds: 86400 * 30,
    qrAllowPermanentPublicFaceUrl: false,
    packagingCode: "MAGNETIC-GIFT-BOX",
    maxVendorRetentionHours: 168,
    secondaryUseProhibited: true,
  },
};

export interface B29PreflightInput {
  orderId: string;
  tenantId: string;
  productKind: B29ProductKind;
  assetSha256: string;
  widthPx: number;
  heightPx: number;
  bleedMm: number;
  colorProfile: B29ColorProfile;
  fontsEmbedded: boolean;
  aiDisclosureIncluded: boolean;
  qrTargetUrl?: string | null;
  qrIsPermanentPublicFaceUrl?: boolean;
  qrTtlSeconds?: number | null;
}

export interface B29PreflightResult {
  passed: boolean;
  effectiveDpiX: number;
  effectiveDpiY: number;
  minRequiredDpi: number;
  spec: B29ProductSpec;
  issues: string[];
  preflightHash: string;
}

export interface B29SoftProofLockInput {
  orderId: string;
  tenantId: string;
  actorId: string;
  preflightResult: B29PreflightResult;
  assetSha256: string;
  addressDigestSha256: string;
  quantity: number;
  vendorId: string;
  slaHours: number;
  irreversibleNoticeAcknowledged: boolean;
  approvedAtIso: string;
}

export interface B29SoftProofLock {
  orderId: string;
  tenantId: string;
  actorId: string;
  assetSha256: string;
  addressDigestSha256: string;
  quantity: number;
  vendorId: string;
  slaHours: number;
  irreversibleNoticeAcknowledged: true;
  approvedAtIso: string;
  lockHash: string;
}

export interface B29VendorWebhookEvent {
  eventId: string;
  vendorId: string;
  orderId: string;
  tenantId: string;
  nextState: B29FulfillmentState;
  vendorProductionKey: string;
  trackingNumber?: string | null;
  occurredAtIso: string;
  signatureHex: string;
}

export interface B29AddressEnvelope {
  envelopeType: "shipping-address-only";
  orderId: string;
  tenantId: string;
  vendorId: string;
  recipientDigestSha256: string;
  purpose: "physical-shipment-label";
  expiresAtIso: string;
  secondaryUseProhibited: true;
  tokenHex: string;
}

export interface B29MediaEnvelope {
  envelopeType: "print-media-only";
  orderId: string;
  tenantId: string;
  vendorId: string;
  assetSha256: string;
  purpose: "print-manufacturing-only";
  expiresAtIso: string;
  secondaryUseProhibited: true;
  tokenHex: string;
}

export interface B29VendorDeletionReceipt {
  receiptId: string;
  orderId: string;
  tenantId: string;
  vendorId: string;
  assetSha256: string;
  addressDigestSha256: string;
  deletedAtIso: string;
  signatureHex: string;
}

export interface B29QualityResolutionInput {
  orderId: string;
  tenantId: string;
  currentState: B29FulfillmentState;
  evidenceSha256s: string[];
  originalAssetExpired: boolean;
  consentStillActive: boolean;
  requestedDecision: B29RemedyDecision;
  faultParty: B29QualityFaultParty;
  orderUnitCostCents: number;
  shippingCostCents: number;
  partnerCommissionBps: number;
}

export interface B29QualityResolutionResult {
  decision: B29RemedyDecision;
  faultParty: B29QualityFaultParty;
  vendorPenaltyCents: number;
  customerRefundCents: number;
  partnerSettlementDeltaCents: number;
  requiresCustomerReupload: boolean;
  reasonCodes: string[];
}

export class B29DomainError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 400) {
    super(message);
    this.name = "B29DomainError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hmacHex(secret: string, payload: string): string {
  return createHmac("sha256", secret).update(payload, "utf8").digest("hex");
}

function constantTimeMatchHex(expectedHex: string, actualHex: string): boolean {
  if (!/^[0-9a-f]{64}$/i.test(expectedHex) || !/^[0-9a-f]{64}$/i.test(actualHex)) {
    return false;
  }
  const a = Buffer.from(expectedHex.toLowerCase(), "hex");
  const b = Buffer.from(actualHex.toLowerCase(), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

function assertNonEmptyString(val: unknown, field: string): string {
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new B29DomainError("B29_VALIDATION_FAILED", `Field '${field}' must be a non-empty string.`, 400);
  }
  return val.trim();
}

function assertSha256(val: unknown, field: string): string {
  const s = assertNonEmptyString(val, field).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) {
    throw new B29DomainError("B29_INVALID_HASH", `Field '${field}' must be a valid 64-char hex sha256.`, 400);
  }
  return s;
}

export function getB29ProductSpec(productKind: string): B29ProductSpec {
  const spec = (B29_PRODUCT_SPECS as Record<string, B29ProductSpec | undefined>)[productKind];
  if (!spec) {
    throw new B29DomainError("B29_UNKNOWN_PRODUCT_KIND", `Unsupported product kind: ${productKind}`, 400);
  }
  return spec;
}

export function evaluateB29PrintPreflight(input: B29PreflightInput): B29PreflightResult {
  assertNonEmptyString(input.orderId, "orderId");
  assertNonEmptyString(input.tenantId, "tenantId");
  const assetSha256 = assertSha256(input.assetSha256, "assetSha256");
  const spec = getB29ProductSpec(input.productKind);

  if (!Number.isFinite(input.widthPx) || input.widthPx <= 0 || !Number.isFinite(input.heightPx) || input.heightPx <= 0) {
    throw new B29DomainError("B29_INVALID_DIMENSIONS", "Image pixel dimensions must be positive numbers.", 400);
  }

  const totalWidthMm = spec.widthMm + spec.bleedMm * 2;
  const totalHeightMm = spec.heightMm + spec.bleedMm * 2;
  const effectiveDpiX = Math.floor(input.widthPx / (totalWidthMm / 25.4));
  const effectiveDpiY = Math.floor(input.heightPx / (totalHeightMm / 25.4));

  const issues: string[] = [];
  if (effectiveDpiX < spec.minDpi || effectiveDpiY < spec.minDpi) {
    issues.push("LOW_RESOLUTION");
  }
  if (!Number.isFinite(input.bleedMm) || input.bleedMm < spec.bleedMm) {
    issues.push("INSUFFICIENT_BLEED");
  }
  if (!B29_COLOR_PROFILES.includes(input.colorProfile)) {
    issues.push("UNSUPPORTED_COLOR_PROFILE");
  } else if (input.colorProfile !== spec.colorProfile) {
    issues.push("COLOR_PROFILE_MISMATCH");
  }
  if (spec.fontsEmbeddedRequired && !input.fontsEmbedded) {
    issues.push("FONTS_NOT_EMBEDDED");
  }
  if (!input.aiDisclosureIncluded) {
    issues.push("MISSING_AI_DISCLOSURE");
  }

  if (input.qrTargetUrl) {
    const trimmed = input.qrTargetUrl.trim().toLowerCase();
    if (
      input.qrIsPermanentPublicFaceUrl === true ||
      trimmed.includes("/public/faces/") ||
      trimmed.includes("permanent=true")
    ) {
      issues.push("PERMANENT_PUBLIC_FACE_QR_FORBIDDEN");
    }
    if (
      typeof input.qrTtlSeconds !== "number" ||
      !Number.isFinite(input.qrTtlSeconds) ||
      input.qrTtlSeconds <= 0 ||
      input.qrTtlSeconds > spec.qrMaxTtlSeconds
    ) {
      issues.push("QR_TTL_EXCEEDED_OR_MISSING");
    }
  }

  const preflightHash = sha256Hex(
    JSON.stringify({
      orderId: input.orderId,
      tenantId: input.tenantId,
      productKind: input.productKind,
      assetSha256,
      effectiveDpiX,
      effectiveDpiY,
      bleedMm: input.bleedMm,
      colorProfile: input.colorProfile,
      fontsEmbedded: input.fontsEmbedded,
      aiDisclosureIncluded: input.aiDisclosureIncluded,
      issues,
    }),
  );

  return {
    passed: issues.length === 0,
    effectiveDpiX,
    effectiveDpiY,
    minRequiredDpi: spec.minDpi,
    spec,
    issues,
    preflightHash,
  };
}

export function lockB29SoftProof(input: B29SoftProofLockInput): B29SoftProofLock {
  const orderId = assertNonEmptyString(input.orderId, "orderId");
  const tenantId = assertNonEmptyString(input.tenantId, "tenantId");
  const actorId = assertNonEmptyString(input.actorId, "actorId");
  const assetSha256 = assertSha256(input.assetSha256, "assetSha256");
  const addressDigestSha256 = assertSha256(input.addressDigestSha256, "addressDigestSha256");
  const vendorId = assertNonEmptyString(input.vendorId, "vendorId");
  const approvedAtIso = assertNonEmptyString(input.approvedAtIso, "approvedAtIso");

  if (!input.preflightResult || !input.preflightResult.passed) {
    throw new B29DomainError(
      "B29_PREFLIGHT_NOT_PASSED",
      `Cannot lock soft proof before preflight passes: ${input.preflightResult?.issues?.join(",") || "unknown"}`,
      422,
    );
  }
  if (!Number.isInteger(input.quantity) || input.quantity <= 0 || input.quantity > 500) {
    throw new B29DomainError("B29_INVALID_QUANTITY", "Quantity must be an integer between 1 and 500.", 400);
  }
  if (!Number.isInteger(input.slaHours) || input.slaHours <= 0 || input.slaHours > 720) {
    throw new B29DomainError("B29_INVALID_SLA", "SLA hours must be an integer between 1 and 720.", 400);
  }
  if (input.irreversibleNoticeAcknowledged !== true) {
    throw new B29DomainError(
      "B29_IRREVERSIBLE_NOTICE_REQUIRED",
      "Customer must acknowledge irreversible production notice before locking soft proof.",
      422,
    );
  }

  const lockHash = sha256Hex(
    JSON.stringify({
      orderId,
      tenantId,
      actorId,
      assetSha256,
      addressDigestSha256,
      quantity: input.quantity,
      vendorId,
      slaHours: input.slaHours,
      preflightHash: input.preflightResult.preflightHash,
      approvedAtIso,
    }),
  );

  return {
    orderId,
    tenantId,
    actorId,
    assetSha256,
    addressDigestSha256,
    quantity: input.quantity,
    vendorId,
    slaHours: input.slaHours,
    irreversibleNoticeAcknowledged: true,
    approvedAtIso,
    lockHash,
  };
}

export function buildB29VendorWebhookSignaturePayload(event: Omit<B29VendorWebhookEvent, "signatureHex">): string {
  return [
    event.eventId,
    event.vendorId,
    event.orderId,
    event.tenantId,
    event.nextState,
    event.vendorProductionKey,
    event.trackingNumber ?? "",
    event.occurredAtIso,
  ].join("|");
}

export function signB29VendorWebhook(
  event: Omit<B29VendorWebhookEvent, "signatureHex">,
  secret: string,
): string {
  assertNonEmptyString(secret, "secret");
  return hmacHex(secret, buildB29VendorWebhookSignaturePayload(event));
}

export function evaluateB29VendorWebhookTransition(params: {
  currentState: B29FulfillmentState;
  event: B29VendorWebhookEvent;
  webhookSecret: string;
  seenEventIds: ReadonlySet<string>;
  activeProductionKeys: ReadonlySet<string>;
}): { nextState: B29FulfillmentState; idempotentReplay: boolean } {
  const { currentState, event, webhookSecret, seenEventIds, activeProductionKeys } = params;
  assertNonEmptyString(webhookSecret, "webhookSecret");
  assertNonEmptyString(event.eventId, "event.eventId");
  assertNonEmptyString(event.vendorProductionKey, "event.vendorProductionKey");

  const expectedSig = signB29VendorWebhook(
    {
      eventId: event.eventId,
      vendorId: event.vendorId,
      orderId: event.orderId,
      tenantId: event.tenantId,
      nextState: event.nextState,
      vendorProductionKey: event.vendorProductionKey,
      trackingNumber: event.trackingNumber ?? null,
      occurredAtIso: event.occurredAtIso,
    },
    webhookSecret,
  );
  if (!constantTimeMatchHex(expectedSig, event.signatureHex)) {
    throw new B29DomainError("B29_INVALID_WEBHOOK_SIGNATURE", "Vendor webhook HMAC signature verification failed.", 401);
  }

  if (seenEventIds.has(event.eventId)) {
    return { nextState: currentState, idempotentReplay: true };
  }

  if (event.nextState === "in-production" && activeProductionKeys.has(event.vendorProductionKey)) {
    throw new B29DomainError(
      "B29_DUPLICATE_VENDOR_PRODUCTION",
      `Duplicate vendor production key rejected: ${event.vendorProductionKey}`,
      409,
    );
  }

  if (event.nextState === "cancelled" && B29_IRREVERSIBLE_STATES.has(currentState)) {
    throw new B29DomainError(
      "B29_CANCELLATION_BLOCKED_IN_PRODUCTION",
      `Order in irreversible state '${currentState}' cannot be cancelled.`,
      409,
    );
  }

  const allowedNext = B29_LEGAL_TRANSITIONS[currentState];
  if (!allowedNext || !allowedNext.includes(event.nextState)) {
    throw new B29DomainError(
      "B29_ILLEGAL_STATE_TRANSITION",
      `Transition '${currentState}' -> '${event.nextState}' is not permitted.`,
      409,
    );
  }

  return { nextState: event.nextState, idempotentReplay: false };
}

export function issueB29SeparatedTransferEnvelopes(params: {
  orderId: string;
  tenantId: string;
  vendorId: string;
  productKind: B29ProductKind;
  assetSha256: string;
  recipientDigestSha256: string;
  nowMs: number;
  addressSigningSecret: string;
  mediaSigningSecret: string;
}): { addressEnvelope: B29AddressEnvelope; mediaEnvelope: B29MediaEnvelope } {
  const orderId = assertNonEmptyString(params.orderId, "orderId");
  const tenantId = assertNonEmptyString(params.tenantId, "tenantId");
  const vendorId = assertNonEmptyString(params.vendorId, "vendorId");
  const assetSha256 = assertSha256(params.assetSha256, "assetSha256");
  const recipientDigestSha256 = assertSha256(params.recipientDigestSha256, "recipientDigestSha256");
  const spec = getB29ProductSpec(params.productKind);

  if (params.addressSigningSecret === params.mediaSigningSecret) {
    throw new B29DomainError(
      "B29_SEPARATE_CREDENTIALS_REQUIRED",
      "Address and print-media transfer envelopes must use distinct signing secrets.",
      500,
    );
  }

  const expiresAtIso = new Date(params.nowMs + spec.maxVendorRetentionHours * 3600 * 1000).toISOString();

  const addressToken = hmacHex(
    params.addressSigningSecret,
    `addr|${orderId}|${tenantId}|${vendorId}|${recipientDigestSha256}|${expiresAtIso}`,
  );
  const mediaToken = hmacHex(
    params.mediaSigningSecret,
    `media|${orderId}|${tenantId}|${vendorId}|${assetSha256}|${expiresAtIso}`,
  );

  return {
    addressEnvelope: {
      envelopeType: "shipping-address-only",
      orderId,
      tenantId,
      vendorId,
      recipientDigestSha256,
      purpose: "physical-shipment-label",
      expiresAtIso,
      secondaryUseProhibited: true,
      tokenHex: addressToken,
    },
    mediaEnvelope: {
      envelopeType: "print-media-only",
      orderId,
      tenantId,
      vendorId,
      assetSha256,
      purpose: "print-manufacturing-only",
      expiresAtIso,
      secondaryUseProhibited: true,
      tokenHex: mediaToken,
    },
  };
}

export function verifyB29VendorDeletionReceipt(
  receipt: B29VendorDeletionReceipt,
  vendorReceiptSecret: string,
): boolean {
  assertNonEmptyString(vendorReceiptSecret, "vendorReceiptSecret");
  const payload = [
    receipt.receiptId,
    receipt.orderId,
    receipt.tenantId,
    receipt.vendorId,
    receipt.assetSha256,
    receipt.addressDigestSha256,
    receipt.deletedAtIso,
  ].join("|");
  return constantTimeMatchHex(hmacHex(vendorReceiptSecret, payload), receipt.signatureHex);
}

export function evaluateB29QualityResolution(input: B29QualityResolutionInput): B29QualityResolutionResult {
  assertNonEmptyString(input.orderId, "orderId");
  assertNonEmptyString(input.tenantId, "tenantId");

  if (!Array.isArray(input.evidenceSha256s) || input.evidenceSha256s.length === 0) {
    throw new B29DomainError("B29_QUALITY_EVIDENCE_REQUIRED", "At least one evidence sha256 is required.", 400);
  }
  for (const h of input.evidenceSha256s) {
    assertSha256(h, "evidenceSha256");
  }
  if (input.currentState !== "damaged" && input.currentState !== "returned") {
    throw new B29DomainError(
      "B29_INVALID_QUALITY_STATE",
      `Quality resolution is only allowed from 'damaged' or 'returned', got '${input.currentState}'.`,
      409,
    );
  }
  if (!Number.isInteger(input.orderUnitCostCents) || input.orderUnitCostCents < 0) {
    throw new B29DomainError("B29_INVALID_COST", "orderUnitCostCents must be a non-negative integer.", 400);
  }
  if (!Number.isInteger(input.shippingCostCents) || input.shippingCostCents < 0) {
    throw new B29DomainError("B29_INVALID_COST", "shippingCostCents must be a non-negative integer.", 400);
  }

  const totalCents = input.orderUnitCostCents + input.shippingCostCents;
  const reasonCodes: string[] = [];

  if (!input.consentStillActive && input.requestedDecision === "reprint") {
    reasonCodes.push("CONSENT_REVOKED_FORBIDS_REPRINT");
    const partnerDelta = -Math.floor((input.orderUnitCostCents * input.partnerCommissionBps) / 10000);
    return {
      decision: "refund",
      faultParty: input.faultParty,
      vendorPenaltyCents: input.faultParty === "vendor" ? totalCents : 0,
      customerRefundCents: totalCents,
      partnerSettlementDeltaCents: partnerDelta,
      requiresCustomerReupload: false,
      reasonCodes,
    };
  }

  if (input.originalAssetExpired && input.requestedDecision === "reprint") {
    reasonCodes.push("ORIGINAL_ASSET_EXPIRED_REUPLOAD_REQUIRED");
    return {
      decision: "reprint",
      faultParty: input.faultParty,
      vendorPenaltyCents: input.faultParty === "vendor" ? input.orderUnitCostCents : 0,
      customerRefundCents: 0,
      partnerSettlementDeltaCents: 0,
      requiresCustomerReupload: true,
      reasonCodes,
    };
  }

  let customerRefundCents = 0;
  let vendorPenaltyCents = 0;
  let partnerSettlementDeltaCents = 0;

  if (input.requestedDecision === "refund") {
    customerRefundCents = totalCents;
    partnerSettlementDeltaCents = -Math.floor((input.orderUnitCostCents * input.partnerCommissionBps) / 10000);
    reasonCodes.push("FULL_REFUND_APPROVED");
  } else if (input.requestedDecision === "partial-refund") {
    customerRefundCents = Math.floor(input.orderUnitCostCents / 2);
    partnerSettlementDeltaCents = -Math.floor((customerRefundCents * input.partnerCommissionBps) / 10000);
    reasonCodes.push("PARTIAL_REFUND_APPROVED");
  } else if (input.requestedDecision === "reprint") {
    reasonCodes.push("REPRINT_APPROVED");
  } else {
    reasonCodes.push("QUALITY_CLAIM_REJECTED");
  }

  if (input.faultParty === "vendor" && input.requestedDecision !== "reject") {
    vendorPenaltyCents = input.requestedDecision === "reprint" ? input.orderUnitCostCents : totalCents;
    reasonCodes.push("VENDOR_LIABILITY_ATTRIBUTED");
  } else if (input.faultParty === "carrier" && input.requestedDecision !== "reject") {
    reasonCodes.push("CARRIER_LIABILITY_ATTRIBUTED");
  }

  return {
    decision: input.requestedDecision,
    faultParty: input.faultParty,
    vendorPenaltyCents,
    customerRefundCents,
    partnerSettlementDeltaCents,
    requiresCustomerReupload: false,
    reasonCodes,
  };
}
