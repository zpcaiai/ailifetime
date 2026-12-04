import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { ElmPayWebhook } from "../dist/elmpay-webhook.js";

const project = "11111111-1111-4111-8111-111111111111";
const intent = "33333333-3333-4333-8333-333333333333";
const eventId = "44444444-4444-4444-8444-444444444444";
const secret = Buffer.alloc(32, 7);
const now = 1787702400000;

function signed(data, timestamp = now / 1000) {
  const body = Buffer.from(JSON.stringify(data));
  const signature = createHmac("sha256", secret).update(timestamp + ".").update(body).digest("base64url");
  const headers = {
    "x-elmpay-timestamp": String(timestamp), "x-elmpay-signature": "t=" + timestamp + ",v1=" + signature,
    "x-elmpay-key-id": "key-1", "x-elmpay-event-id": data.event_id, "x-elmpay-event-type": data.event_name,
  };
  return { body, headers };
}

test("ElmPay verifies exact bytes, rotation key, freshness and signed event bindings", () => {
  const verifier = new ElmPayWebhook("tenant", project, JSON.stringify({ "key-1": secret.toString("base64url") }));
  const event = { event_id: eventId, event_name: "payment_intent.captured", event_version: 1,
    project_id: project, aggregate_type: "payment_intent", aggregate_id: intent,
    payload: { project_id: project, payment_intent_id: intent, business_order_digest: "a".repeat(64) } };
  const { body, headers } = signed(event);
  const check = ({ body: bytes, headers: values }) => verifier.verify(bytes, name => values[name], now);
  assert.deepEqual(check({ body, headers }), { eventId, intentId: intent, orderDigest: "a".repeat(64) });
  for (const invalid of [
    { body: Buffer.concat([body, Buffer.from(" ")]), headers },
    { body, headers: { ...headers, "x-elmpay-key-id": "wrong" } },
    { body, headers: { ...headers, "x-elmpay-event-type": "payment_intent.canceled" } },
    signed(event, now / 1000 - 301),
    signed(event, now / 1000 + 301),
    signed({ ...event, project_id: intent }),
    signed({ ...event, payload: { ...event.payload, payment_intent_id: eventId } }),
  ]) assert.throws(() => check(invalid), { code: "AUTH_UNAUTHENTICATED" });
  assert.equal(check(signed({ ...event, event_name: "payment_intent.canceled" })), null);
  assert.throws(() => new ElmPayWebhook("tenant", project, '{"key-1":"short"}'), { code: "CONFIGURATION_INVALID" });
});
