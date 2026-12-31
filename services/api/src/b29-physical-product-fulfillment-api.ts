import {
  B29DomainError,
  getB29ProductSpec,
  B29_PRODUCT_KINDS,
  type B29PreflightInput,
  type B29QualityFaultParty,
  type B29RemedyDecision,
  type B29VendorDeletionReceipt,
  type B29VendorWebhookEvent,
} from "./b29-physical-product-fulfillment-engine.js";
import type { B29PhysicalProductFulfillmentService } from "./b29-physical-product-fulfillment-service.js";

export interface B29HttpInput {
  readonly method: string;
  readonly path: string;
  readonly tenantId: string;
  readonly actorId: string;
  readonly readBody: () => Promise<Record<string, unknown>>;
  readonly service: B29PhysicalProductFulfillmentService;
  readonly nowMs?: number;
}

export interface B29HttpResult {
  readonly status: number;
  readonly data: unknown;
  readonly headers: Readonly<Record<string, string>>;
}

const B29_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "private, no-store, must-revalidate",
  "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
});

const ID_RE = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
const ORDER_GET_RE = new RegExp(`^/v1/commerce/b29/orders/(${ID_RE})$`, "u");
const ORDER_SOFT_PROOF_RE = new RegExp(`^/v1/commerce/b29/orders/(${ID_RE})/soft-proof$`, "u");
const ORDER_QUALITY_RE = new RegExp(`^/v1/commerce/b29/orders/(${ID_RE})/quality-resolution$`, "u");

function respond(status: number, data: unknown): B29HttpResult {
  return Object.freeze({ status, data, headers: B29_SECURITY_HEADERS });
}

export async function handleB29PhysicalProductFulfillmentRequest(
  input: B29HttpInput,
): Promise<B29HttpResult | undefined> {
  const { method, path, tenantId, actorId, service } = input;
  if (path !== "/v1/commerce/b29" && !path.startsWith("/v1/commerce/b29/")) {
    return undefined;
  }

  try {
    if (!tenantId || !actorId) {
      throw new B29DomainError("B29_AUTH_REQUIRED", "Authenticated tenantId and actorId are required.", 401);
    }

    if (method === "GET" && path === "/v1/commerce/b29/specs") {
      return respond(200, {
        specs: B29_PRODUCT_KINDS.map((kind) => getB29ProductSpec(kind)),
      });
    }

    if (method === "POST" && path === "/v1/commerce/b29/orders/preflight") {
      const body = await input.readBody();
      const result = await service.runPreflightAndCreateDraft({
        orderId: String(body.orderId ?? ""),
        tenantId,
        actorId,
        productKind: body.productKind as B29PreflightInput["productKind"],
        assetSha256: String(body.assetSha256 ?? ""),
        addressDigestSha256: String(body.addressDigestSha256 ?? ""),
        quantity: Number(body.quantity ?? 0),
        widthPx: Number(body.widthPx ?? 0),
        heightPx: Number(body.heightPx ?? 0),
        bleedMm: Number(body.bleedMm ?? 0),
        colorProfile: body.colorProfile as B29PreflightInput["colorProfile"],
        fontsEmbedded: Boolean(body.fontsEmbedded),
        aiDisclosureIncluded: Boolean(body.aiDisclosureIncluded),
        qrTargetUrl: body.qrTargetUrl ? String(body.qrTargetUrl) : null,
        qrIsPermanentPublicFaceUrl: Boolean(body.qrIsPermanentPublicFaceUrl),
        qrTtlSeconds:
          body.qrTtlSeconds === undefined || body.qrTtlSeconds === null
            ? null
            : Number(body.qrTtlSeconds),
      });
      return respond(result.preflight.passed ? 201 : 422, result);
    }

    const softProofMatch = ORDER_SOFT_PROOF_RE.exec(path);
    if (method === "POST" && softProofMatch) {
      const body = await input.readBody();
      const order = await service.approveSoftProofAndLockProduction({
        tenantId,
        orderId: softProofMatch[1]!,
        actorId,
        vendorId: String(body.vendorId ?? ""),
        slaHours: Number(body.slaHours ?? 0),
        irreversibleNoticeAcknowledged: body.irreversibleNoticeAcknowledged === true,
        ...(input.nowMs === undefined ? {} : { nowMs: input.nowMs }),
      });
      return respond(200, { order });
    }

    if (method === "POST" && path === "/v1/commerce/b29/webhooks/vendor") {
      const body = await input.readBody();
      const event: B29VendorWebhookEvent = {
        eventId: String(body.eventId ?? ""),
        vendorId: String(body.vendorId ?? ""),
        orderId: String(body.orderId ?? ""),
        tenantId,
        nextState: body.nextState as B29VendorWebhookEvent["nextState"],
        vendorProductionKey: String(body.vendorProductionKey ?? ""),
        trackingNumber: body.trackingNumber ? String(body.trackingNumber) : null,
        occurredAtIso: String(body.occurredAtIso ?? ""),
        signatureHex: String(body.signatureHex ?? ""),
      };
      const result = await service.applyVendorWebhook(event);
      return respond(200, result);
    }

    if (method === "POST" && path === "/v1/commerce/b29/vendors/deletion-receipts") {
      const body = await input.readBody();
      const receipt: B29VendorDeletionReceipt = {
        receiptId: String(body.receiptId ?? ""),
        orderId: String(body.orderId ?? ""),
        tenantId,
        vendorId: String(body.vendorId ?? ""),
        assetSha256: String(body.assetSha256 ?? ""),
        addressDigestSha256: String(body.addressDigestSha256 ?? ""),
        deletedAtIso: String(body.deletedAtIso ?? ""),
        signatureHex: String(body.signatureHex ?? ""),
      };
      const result = await service.recordVendorDeletionReceipt(receipt);
      return respond(201, result);
    }

    const qualityMatch = ORDER_QUALITY_RE.exec(path);
    if (method === "POST" && qualityMatch) {
      const body = await input.readBody();
      const result = await service.resolveQualityIssue({
        tenantId,
        orderId: qualityMatch[1]!,
        evidenceSha256s: Array.isArray(body.evidenceSha256s)
          ? body.evidenceSha256s.map((x) => String(x))
          : [],
        originalAssetExpired: Boolean(body.originalAssetExpired),
        consentStillActive: body.consentStillActive !== false,
        requestedDecision: body.requestedDecision as B29RemedyDecision,
        faultParty: body.faultParty as B29QualityFaultParty,
        orderUnitCostCents: Number(body.orderUnitCostCents ?? 0),
        shippingCostCents: Number(body.shippingCostCents ?? 0),
        partnerCommissionBps: Number(body.partnerCommissionBps ?? 0),
      });
      return respond(200, result);
    }

    const getMatch = ORDER_GET_RE.exec(path);
    if (method === "GET" && getMatch) {
      const order = await service.getOrder(tenantId, getMatch[1]!);
      if (!order) {
        return respond(404, { code: "B29_ORDER_NOT_FOUND", message: "Order not found." });
      }
      return respond(200, { order });
    }

    return respond(404, {
      code: "B29_NOT_FOUND",
      message: `Unknown B29 endpoint: ${method} ${path}`,
    });
  } catch (err) {
    if (err instanceof B29DomainError) {
      return respond(err.httpStatus, { code: err.code, message: err.message });
    }
    throw err;
  }
}
