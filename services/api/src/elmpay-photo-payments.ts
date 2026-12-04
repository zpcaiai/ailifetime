import { createHash, randomBytes, randomUUID } from "node:crypto";
import { request } from "node:https";
import { DomainError, type ActorContext } from "@ltm/core";
import type { PhotoCheckoutRequest, PhotoCheckoutResult } from "./photo-purchases.js";
import type { WechatPaymentProjection } from "./wechat-platform.js";
import type { ElmPayCaptureEvent } from "./elmpay-webhook.js";
import { readElmPayCredentialFiles, type ElmPayCredentialFiles, type ElmPayCredentials } from "./elmpay-credentials.js";

const uuid = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value);
const instant = (value: unknown): value is string =>
  typeof value === "string" && Number.isFinite(Date.parse(value));
const limit = 64 * 1024;
const unavailable = () => new DomainError("DEPENDENCY_UNAVAILABLE", "ElmPay did not return a verifiable payment response");

type ElmPayConfig = {
  apiOrigin: string;
  checkoutOrigin: string;
  projectId: string;
  returnRouteId: string;
} & (ElmPayCredentialFiles | { loadCredentials: () => Promise<ElmPayCredentials> });

function httpsOrigin(value: string): string {
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && !url.username && !url.password && url.href === url.origin + "/") return url.origin;
  } catch { /* Reject invalid origins without including the value in the error. */ }
  throw new DomainError("CONFIGURATION_INVALID", "ElmPay origins must be HTTPS origins");
}

export class ElmPayPhotoPayments {
  private readonly apiOrigin: string;
  private readonly checkoutOrigin: string;

  constructor(private readonly config: ElmPayConfig) {
    this.apiOrigin = httpsOrigin(config.apiOrigin);
    this.checkoutOrigin = httpsOrigin(config.checkoutOrigin);
    if (!uuid(config.projectId) || !/^[A-Za-z0-9._-]{1,80}$/.test(config.returnRouteId)) {
      throw new DomainError("CONFIGURATION_INVALID", "ElmPay project or return route is invalid");
    }
  }

  private async call(path: string, write?: { key: string; body: object }): Promise<Record<string, unknown>> {
    let token: string, cert: Buffer, key: Buffer, ca: Buffer | undefined;
    try {
      ({ token, cert, key, ca } = await ("loadCredentials" in this.config
        ? this.config.loadCredentials()
        : readElmPayCredentialFiles(this.config)));
      if (token.length > 16384 || !/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}$/.test(token)) throw unavailable();
    } catch { throw unavailable(); }
    const body = write && JSON.stringify(write.body);
    return new Promise((resolve, reject) => {
      const req = request(new URL(path, this.apiOrigin), {
        method: write ? "POST" : "GET", cert, key, ca, rejectUnauthorized: true, agent: false,
        signal: AbortSignal.timeout(8000),
        headers: {
          Authorization: `Bearer ${token}`,
          "X-Project-Id": this.config.projectId,
          "X-Request-Id": randomUUID(),
          traceparent: `00-${randomBytes(16).toString("hex")}-${randomBytes(8).toString("hex")}-01`,
          Accept: "application/json",
          ...(write && body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), "Idempotency-Key": write.key } : {}),
        },
      }, response => {
        response.on("error", () => reject(unavailable()));
        if (response.statusCode !== (write ? 201 : 200) || response.headers["x-elmpay-demo"] !== undefined ||
            !/^application\/json(?:;|$)/i.test(response.headers["content-type"] ?? "")) {
          response.destroy();
          reject(unavailable());
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > limit) {
            response.destroy();
            reject(unavailable());
          } else chunks.push(chunk);
        });
        response.on("end", () => {
          try {
            const result = JSON.parse(Buffer.concat(chunks).toString("utf8"));
            if (!result || typeof result !== "object" || Array.isArray(result)) throw unavailable();
            resolve(result);
          } catch { reject(unavailable()); }
        });
      });
      req.on("error", () => reject(unavailable()));
      req.end(body);
    });
  }

  async preparePhotoCheckout(_actor: ActorContext, input: PhotoCheckoutRequest): Promise<PhotoCheckoutResult & {
    provider: "elmpay"; sessionId: string; checkoutUrl: string; expiresAt: string;
  }> {
    const result = await this.call("/v1/checkout-sessions", { key: input.idempotencyKey, body: {
      business_order_no: input.purchaseId, amount: input.amountMinor, currency: input.currency,
      return_route_id: this.config.returnRouteId, payment_method: "wechat",
    } });
    if (result.status !== "OPEN" || !uuid(result.checkout_session_id) || !uuid(result.payment_intent_id) ||
        !instant(result.expires_at) || Date.parse(result.expires_at) <= Date.now() ||
        typeof result.checkout_url !== "string" || result.checkout_url.length > 2048) throw unavailable();
    let url: URL;
    try { url = new URL(result.checkout_url); } catch { throw unavailable(); }
    const fragment = new URLSearchParams(url.hash.slice(1));
    if (url.origin !== this.checkoutOrigin || url.username || url.password ||
        fragment.getAll("session").length !== 1 || fragment.getAll("token").length !== 1 ||
        fragment.get("session") !== result.checkout_session_id || !fragment.get("token")) throw unavailable();
    return {
      schemaVersion: "ltm.photo-checkout.v1", checkoutId: input.purchaseId, orderId: result.payment_intent_id,
      amountMinor: input.amountMinor, currency: input.currency, scopeSha256: input.scopeSha256,
      provider: "elmpay", sessionId: result.checkout_session_id, checkoutUrl: url.href, expiresAt: result.expires_at,
    };
  }

  async getPayment(_actor: ActorContext, input: {
    orderId: string; checkoutId: string; amountMinor: number;
  }): Promise<WechatPaymentProjection> {
    const payment = await this.readIntent(input.orderId);
    if (payment.checkoutId !== input.checkoutId || payment.amountMinor !== input.amountMinor) throw unavailable();
    return payment;
  }

  async resolveCapture(event: ElmPayCaptureEvent): Promise<WechatPaymentProjection | null> {
    const payment = await this.readIntent(event.intentId);
    if (createHash("sha256").update(payment.checkoutId).digest("hex") !== event.orderDigest) throw unavailable();
    return /^photo-[a-f0-9]{64}$/.test(payment.checkoutId) ? payment : null;
  }

  private async readIntent(orderId: string): Promise<WechatPaymentProjection> {
    if (!uuid(orderId)) throw unavailable();
    const result = await this.call(`/v1/payment_intents/${orderId}`);
    const captured = result.amount_captured, refunded = result.amount_refunded, version = result.version;
    const checkoutId = result.business_order_no, amountMinor = result.amount;
    if (result.id !== orderId || result.project_id !== this.config.projectId ||
        typeof checkoutId !== "string" || !checkoutId || checkoutId.length > 160 ||
        typeof amountMinor !== "number" || !Number.isSafeInteger(amountMinor) || amountMinor <= 0 || result.currency !== "CNY" ||
        typeof captured !== "number" || !Number.isSafeInteger(captured) || captured < 0 || captured > amountMinor ||
        typeof refunded !== "number" || !Number.isSafeInteger(refunded) || refunded < 0 || refunded > captured ||
        typeof version !== "number" || !Number.isSafeInteger(version) || version < 0 || !instant(result.updated_at)) throw unavailable();
    let state: WechatPaymentProjection["state"];
    switch (result.state) {
      case "CAPTURED":
        if (result.status !== "succeeded") throw unavailable();
        state = refunded > 0 ? "refunded" : captured === amountMinor ? "paid" : "pending";
        break;
      case "CREATED": case "REQUIRES_ACTION": case "AUTHORIZED": state = "pending"; break;
      case "CANCELED": case "EXPIRED": state = "closed"; break;
      case "FAILED": state = "failed"; break;
      default: throw unavailable();
    }
    return {
      schemaVersion: "ltm.wechat.payment-projection.v1", orderId, checkoutId,
      amountMinor, currency: "CNY", version, state, updatedAt: result.updated_at,
      providerTransactionReference: state === "paid" ? orderId : null,
    };
  }
}
