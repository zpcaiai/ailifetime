import { createHmac, timingSafeEqual } from "node:crypto";
import { DomainError } from "@ltm/core";

const captureType = "payment_intent.captured";
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const keyName = /^[A-Za-z0-9._:-]{1,128}$/;
const unauthorized = () => new DomainError("AUTH_UNAUTHENTICATED", "ElmPay webhook authentication failed");

export interface ElmPayCaptureEvent {
  readonly eventId: string;
  readonly intentId: string;
  readonly orderDigest: string;
}

export class ElmPayWebhook {
  private readonly keys = new Map<string, Buffer>();

  constructor(readonly tenantId: string, private readonly projectId: string, keysJson: string) {
    try {
      const keys: unknown = JSON.parse(keysJson);
      if (!tenantId || !keyName.test(tenantId) || !uuid.test(projectId) ||
          !keys || typeof keys !== "object" || Array.isArray(keys)) throw new Error();
      const entries = Object.entries(keys);
      if (entries.length < 1 || entries.length > 8) throw new Error();
      for (const [id, encoded] of entries) {
        if (!keyName.test(id) || typeof encoded !== "string" || !/^[A-Za-z0-9_-]{43,171}$/.test(encoded)) throw new Error();
        const key = Buffer.from(encoded, "base64url");
        if (key.length < 32 || key.length > 128 || key.toString("base64url") !== encoded) throw new Error();
        this.keys.set(id, key);
      }
    } catch {
      throw new DomainError("CONFIGURATION_INVALID", "ElmPay webhook tenant, project or signing keys are invalid");
    }
  }

  verify(body: Buffer, header: (name: string) => string | undefined, now = Date.now()): ElmPayCaptureEvent | null {
    const timestamp = header("x-elmpay-timestamp");
    const key = this.keys.get(header("x-elmpay-key-id") ?? "");
    const match = /^t=(\d{1,12}),v1=([A-Za-z0-9_-]{43})$/.exec(header("x-elmpay-signature") ?? "");
    if (!timestamp || !key || !match || match[1] !== timestamp ||
        Math.abs(Math.floor(now / 1000) - Number(timestamp)) > 300) throw unauthorized();
    const expected = createHmac("sha256", key).update(timestamp + ".").update(body).digest("base64url");
    if (!timingSafeEqual(Buffer.from(expected), Buffer.from(match[2]!))) throw unauthorized();

    let event: unknown;
    try { event = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body)); }
    catch { throw unauthorized(); }
    if (!event || typeof event !== "object" || Array.isArray(event)) throw unauthorized();
    const data = event as Record<string, unknown>;
    if (typeof data.event_id !== "string" || !uuid.test(data.event_id) || data.event_id !== header("x-elmpay-event-id") ||
        typeof data.event_name !== "string" || data.event_name !== header("x-elmpay-event-type") ||
        data.project_id !== this.projectId) throw unauthorized();
    if (data.event_name !== captureType) return null;
    const payload = data.payload as Record<string, unknown> | undefined;
    if (data.event_version !== 1 || data.aggregate_type !== "payment_intent" ||
        typeof data.aggregate_id !== "string" || !uuid.test(data.aggregate_id) ||
        !payload || payload.payment_intent_id !== data.aggregate_id || payload.project_id !== this.projectId ||
        typeof payload.business_order_digest !== "string" || !/^[0-9a-f]{64}$/.test(payload.business_order_digest)) throw unauthorized();
    return { eventId: data.event_id, intentId: data.aggregate_id, orderDigest: payload.business_order_digest };
  }
}
