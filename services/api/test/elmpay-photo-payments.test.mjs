import assert from "node:assert/strict";
import { createHash, createHmac, randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { ElmPayPhotoPayments } from "../dist/elmpay-photo-payments.js";
import { ElmPayWebhook } from "../dist/elmpay-webhook.js";
import { createApiServer, StaticTokenAuthenticator } from "../dist/index.js";
import { timelineFixture } from "./timeline-fixtures.mjs";

test("ElmPay mTLS checkout and capture bind the exact project, order and quote", async t => {
  const dir = await mkdtemp(join(tmpdir(), "ltm-elmpay-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  for (const [name, cn] of [["server", "localhost"], ["client", "ltm"]]) {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
      "-subj", "/CN=" + cn, "-keyout", name + ".key", "-out", name + ".crt"], { cwd: dir, stdio: "ignore" });
  }
  const read = name => readFile(join(dir, name));
  await writeFile(join(dir, "token"), "header.payload.signature");
  const project = "11111111-1111-4111-8111-111111111111";
  const session = "22222222-2222-4222-8222-222222222222";
  const intent = "33333333-3333-4333-8333-333333333333";
  const purchase = "photo-" + "a".repeat(64);
  const quote = { purchaseId: purchase, amountMinor: 1990, currency: "CNY", scopeSha256: "b".repeat(64), idempotencyKey: "photo-checkout:" + purchase };
  const expires = "2099-11-11T16:00:00Z";
  let payment = { id: intent, project_id: project, business_order_no: purchase, amount: 1990, currency: "CNY",
    amount_captured: 0, amount_refunded: 0, status: "requires_capture", state: "AUTHORIZED", version: 1, updated_at: expires };
  let checkoutUrl = "https://pay.example.test/#session=" + session + "&token=test-session-token";
  let demo = false;
  const requests = [];
  const server = createServer({ cert: await read("server.crt"), key: await read("server.key"),
    ca: await read("client.crt"), requestCert: true, rejectUnauthorized: true }, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    requests.push({ authorized: req.socket.authorized, headers: req.headers, url: req.url, body: Buffer.concat(chunks).toString() });
    if (demo) res.setHeader("X-ElmPay-Demo", "true");
    res.setHeader("Content-Type", "application/json");
    res.statusCode = req.method === "POST" ? 201 : 200;
    res.end(JSON.stringify(req.method === "POST"
      ? { checkout_session_id: session, payment_intent_id: intent, checkout_url: checkoutUrl, expires_at: expires, status: "OPEN" }
      : payment));
  });
  await new Promise(resolve => server.listen(0, resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const config = { apiOrigin: "https://localhost:" + server.address().port, checkoutOrigin: "https://pay.example.test",
    projectId: project, returnRouteId: "photo-return", tokenFile: join(dir, "token"),
    certFile: join(dir, "client.crt"), keyFile: join(dir, "client.key"), caFile: join(dir, "server.crt") };
  const client = new ElmPayPhotoPayments(config);
  const checkout = await client.preparePhotoCheckout({}, quote);
  assert.equal(checkout.provider, "elmpay");
  assert.equal(checkout.orderId, intent);
  assert.equal(checkout.checkoutUrl, checkoutUrl);
  const [sent] = requests;
  assert.equal(sent.authorized, true);
  assert.equal(sent.url, "/v1/checkout-sessions");
  assert.equal(sent.headers["x-project-id"], project);
  assert.equal(sent.headers.authorization, "Bearer header.payload.signature");
  assert.equal(sent.headers["idempotency-key"], quote.idempotencyKey);
  assert.match(sent.headers.traceparent, /^00-[a-f0-9]{32}-[a-f0-9]{16}-01$/);
  assert.deepEqual(JSON.parse(sent.body), { business_order_no: purchase, amount: 1990, currency: "CNY",
    return_route_id: "photo-return", payment_method: "wechat" });

  const get = () => client.getPayment({}, { orderId: intent, checkoutId: purchase, amountMinor: 1990 });
  assert.equal((await get()).state, "pending");
  assert.equal(requests.at(-1).url, "/v1/payment_intents/" + intent);
  payment = { ...payment, status: "succeeded", state: "CAPTURED", amount_captured: 1500, version: 2 };
  assert.equal((await get()).state, "pending");
  payment = { ...payment, amount_captured: 1990, version: 3 };
  assert.equal((await get()).providerTransactionReference, intent);
  assert.equal((await get()).state, "paid");
  payment = { ...payment, amount_refunded: 1, version: 4 };
  assert.equal((await get()).state, "refunded");
  const verified = payment;
  for (const mismatch of [{ business_order_no: "other" }, { project_id: intent }, { amount: 990 }, { currency: "USD" }]) {
    payment = { ...verified, ...mismatch };
    await assert.rejects(get, { code: "DEPENDENCY_UNAVAILABLE" });
  }
  checkoutUrl = checkoutUrl.replace("pay.example.test", "other.example.test");
  await assert.rejects(client.preparePhotoCheckout({}, quote), { code: "DEPENDENCY_UNAVAILABLE" });
  demo = true;
  await assert.rejects(get, { code: "DEPENDENCY_UNAVAILABLE" });
  await assert.rejects(new ElmPayPhotoPayments({ ...config, caFile: undefined }).preparePhotoCheckout({}, quote),
    { code: "DEPENDENCY_UNAVAILABLE" });

  const databases = [{ name: "SQLite" }];
  if (process.env.LTM_TEST_POSTGRES_URL) databases.push({ name: "PostgreSQL", postgresConnectionString: process.env.LTM_TEST_POSTGRES_URL });
  for (const database of databases) await t.test(`signed offline capture queues once through mTLS and ${database.name}`, async dbtest => {
    demo = false;
    checkoutUrl = checkout.checkoutUrl;
    const fixture = await timelineFixture(join(dir, "orders.sqlite"), {
      verifiedConsent: true, postgresConnectionString: database.postgresConnectionString,
      tenantId: "elmpay-" + randomUUID(),
    });
    const secret = Buffer.alloc(32, 13);
    const webhook = new ElmPayWebhook(fixture.actor.tenantId, project, JSON.stringify({ "test-key": secret.toString("base64url") }));
    const api = createApiServer({ runtime: fixture.runtime, capabilityRegistry: fixture.registry, appEnvironment: "test",
      staticDirectory: null, clientIntegrations: { elmPayPhotoPayments: client, elmPayWebhook: webhook, requireElmPayPhotoCheckout: true },
      authenticator: new StaticTokenAuthenticator([{ token: "local-elmpay-photo-test", actorId: "user", tenantId: fixture.actor.tenantId,
        roles: ["consumer"], allowedPurposes: ["age_transformation"] }]) });
    await new Promise(resolve => api.listen(0, "127.0.0.1", resolve));
    const base = "http://127.0.0.1:" + api.address().port;
    let sequence = 0;
    async function post(path, body = {}) {
      const response = await fetch(base + "/v1/photo-purchases" + path, { method: "POST", body: JSON.stringify(body),
        headers: { Authorization: "Bearer local-elmpay-photo-test", "X-Purpose": "age_transformation",
          "Content-Type": "application/json", "Idempotency-Key": "elmpay-photo-test-" + ++sequence } });
      return { status: response.status, data: (await response.json()).data };
    }
    try {
      const input = { sku: "selected-age", generation: {
        sourceAssetId: "source", participantIds: ["user"], targetAges: [37], currentAge: 30,
        timelineProfile: "single-age-v1", seed: "elmpay-photo-seed", promptPolicyVersion: "age-policy-v1", illustrativeLabel: true,
      } };
      const created = await post("", input);
      assert.equal(created.status, 201);
      const id = created.data.purchaseId;
      const ready = await post("/" + id + "/checkout");
      assert.equal(ready.status, 200);
      assert.equal(ready.data.checkout.orderId, intent);
      assert.equal(JSON.parse(requests.at(-1).body).business_order_no, id);
      assert.equal(JSON.parse(requests.at(-1).body).amount, 590);
      payment = { ...verified, business_order_no: id, amount: 590, amount_captured: 0, amount_refunded: 0,
        state: "AUTHORIZED", status: "requires_capture", version: 1 };
      const confirm = () => post("/" + id + "/confirm");
      const events = async () => (await fixture.runtime.listOutbox(fixture.service, { limit: 200 })).filter(e =>
        e.eventType === "external_command.requested" && e.aggregateId === id + ":age");
      const eventId = randomUUID();
      const digest = createHash("sha256").update(id).digest("hex");
      async function notify({ orderDigest = digest, tamper = false, eventName = "payment_intent.captured", deliveryId = eventId } = {}) {
        const timestamp = Math.floor(Date.now() / 1000);
        const body = JSON.stringify({ event_id: deliveryId, event_name: eventName, event_version: 1,
          tenant_id: project, project_id: project, aggregate_type: "payment_intent", aggregate_id: intent, revision: 2,
          occurred_at: expires, recorded_at: expires, trace_id: "test-trace",
          payload: { project_id: project, payment_intent_id: intent, business_order_digest: orderDigest,
            currency: "CNY", amount_minor: 590, captured_at: expires, provider: "wechat" } });
        const signature = createHmac("sha256", secret).update(timestamp + ".").update(body).digest("base64url");
        const response = await fetch(base + "/v1/webhooks/elmpay", { method: "POST", body: tamper ? body + " " : body,
          headers: { "Content-Type": "application/json", "X-Elmpay-Event-Id": deliveryId, "X-Elmpay-Event-Type": eventName,
            "X-Elmpay-Key-Id": "test-key", "X-Elmpay-Timestamp": String(timestamp),
            "X-Elmpay-Signature": "t=" + timestamp + ",v1=" + signature } });
        return { status: response.status, body: await response.text() };
      }
      const merchantCalls = requests.length;
      assert.equal((await notify({ tamper: true })).status, 401);
      assert.equal((await notify({ eventName: "payment_intent.canceled" })).status, 204);
      assert.equal(requests.length, merchantCalls);
      assert.equal((await notify({ orderDigest: "0".repeat(64) })).status, 503);
      payment = { ...payment, amount_captured: 100, state: "CAPTURED", status: "succeeded", version: 2 };
      assert.equal((await notify()).status, 503);
      assert.equal((await events()).length, 0);
      payment = { ...payment, amount_captured: 590, version: 3 };
      const notifications = await Promise.all(Array.from({ length: 4 }, () => notify()));
      assert.deepEqual(notifications, Array.from({ length: 4 }, () => ({ status: 204, body: "" })));
      assert.equal((await events()).length, 1);
      const paid = await confirm();
      assert.equal(paid.status, 200);
      assert.equal(paid.data.commandId, id + ":age");
      assert.equal((await confirm()).data.commandId, paid.data.commandId);
      payment = { ...payment, amount_refunded: 1, version: 4 };
      assert.equal((await notify()).status, 204);
      assert.equal((await confirm()).data.paymentState, "refunded");
      assert.equal((await events()).length, 1);

      await dbtest.test("newer paid capture cannot replace a stored refund or recreate its proof", async () => {
        const record = await fixture.runtime.getRecord(fixture.actor, "commerce.photo-purchases", id);
        assert.equal(record.data.paymentState, "refunded");
        assert.equal(record.data.paymentProof, null);
        const hash = createHash("sha256").update(JSON.stringify(record)).digest("hex");
        const before = await events(), refunded = payment;
        try {
          payment = { ...payment, amount_refunded: 0, version: 5 };
          const rejected = await notify({ deliveryId: randomUUID() });
          assert.equal(rejected.status, 503);
          assert.equal(JSON.parse(rejected.body).error.code, "DEPENDENCY_UNAVAILABLE");
          assert.equal((await confirm()).status, 503);
          const after = await fixture.runtime.getRecord(fixture.actor, "commerce.photo-purchases", id);
          assert.equal(createHash("sha256").update(JSON.stringify(after)).digest("hex"), hash);
          assert.deepEqual(await events(), before);
        } finally { payment = refunded; }
        assert.equal((await confirm()).data.paymentState, "refunded");
      });

      await dbtest.test("newer pending, closed or failed projections cannot erase a stored refund", async () => {
        const record = await fixture.runtime.getRecord(fixture.actor, "commerce.photo-purchases", id);
        assert.equal(record.data.paymentState, "refunded");
        const hash = createHash("sha256").update(JSON.stringify(record)).digest("hex");
        const original = payment;
        try {
          for (const [state, status] of [["AUTHORIZED", "requires_capture"], ["CANCELED", "canceled"], ["FAILED", "failed"]]) {
            payment = { ...original, state, status, amount_refunded: 0, amount_captured: 0, version: 5 };
            assert.equal((await notify({ deliveryId: randomUUID() })).status, 503);
            const after = await fixture.runtime.getRecord(fixture.actor, "commerce.photo-purchases", id);
            assert.equal(createHash("sha256").update(JSON.stringify(after)).digest("hex"), hash);
          }
        } finally { payment = original; }
      });

      await dbtest.test("refund before generation cannot be reactivated by a newer paid notification", async () => {
        const created = await post("", input);
        assert.equal(created.status, 201);
        const refundedId = created.data.purchaseId;
        assert.equal((await post("/" + refundedId + "/checkout")).status, 200);
        const orderDigest = createHash("sha256").update(refundedId).digest("hex");
        const original = payment;
        const submitted = async () => (await fixture.runtime.listOutbox(fixture.service, { limit: 200 })).filter(event =>
          event.eventType === "external_command.requested" && event.aggregateId === refundedId + ":age");
        try {
          payment = { ...payment, business_order_no: refundedId, amount_refunded: 1, version: 6 };
          assert.equal((await notify({ orderDigest, deliveryId: randomUUID() })).status, 204);
          const record = await fixture.runtime.getRecord(fixture.actor, "commerce.photo-purchases", refundedId);
          assert.equal(record.data.paymentState, "refunded");
          assert.equal(record.data.paymentProof, null);
          assert.deepEqual(record.data.commands, {});
          assert.deepEqual(await submitted(), []);
          const hash = createHash("sha256").update(JSON.stringify(record)).digest("hex");
          payment = { ...payment, amount_refunded: 0, version: 7 };
          const rejected = await notify({ orderDigest, deliveryId: randomUUID() });
          assert.equal(rejected.status, 503);
          assert.equal(JSON.parse(rejected.body).error.code, "DEPENDENCY_UNAVAILABLE");
          const after = await fixture.runtime.getRecord(fixture.actor, "commerce.photo-purchases", refundedId);
          assert.equal(createHash("sha256").update(JSON.stringify(after)).digest("hex"), hash);
          assert.deepEqual(await submitted(), []);
        } finally { payment = original; }
      });

      await dbtest.test("a newer refunded projection and its repeat stay supported", async () => {
        payment = { ...payment, version: 8 };
        assert.equal((await notify({ deliveryId: randomUUID() })).status, 204);
        assert.equal((await confirm()).data.paymentState, "refunded");
        const record = await fixture.runtime.getRecord(fixture.actor, "commerce.photo-purchases", id);
        assert.equal(record.data.elmPayPaymentVersion, 8);
        assert.equal(record.data.paymentProof, null);
        const hash = createHash("sha256").update(JSON.stringify(record)).digest("hex");
        assert.equal((await notify({ deliveryId: randomUUID() })).status, 204);
        const repeated = await fixture.runtime.getRecord(fixture.actor, "commerce.photo-purchases", id);
        assert.equal(createHash("sha256").update(JSON.stringify(repeated)).digest("hex"), hash);
        assert.equal((await events()).length, 1);
      });

      const next = await post("", input);
      assert.equal(next.status, 201);
      const revoked = next.data.purchaseId;
      assert.equal((await post("/" + revoked + "/checkout")).status, 200);
      const consent = fixture.consent.value;
      await fixture.runtime.withdrawConsent(fixture.actor, { consentId: consent.id, expectedVersion: consent.version,
        reason: "withdrawn before payment notification", idempotencyKey: "withdraw-elmpay-consent" });
      payment = { ...payment, business_order_no: revoked, amount_refunded: 0 };
      const denied = await notify({ orderDigest: createHash("sha256").update(revoked).digest("hex"), deliveryId: randomUUID() });
      assert.equal(denied.status, 409);
      assert.equal(JSON.parse(denied.body).error.code, "CONSENT_WITHDRAWN");
      assert.equal((await fixture.runtime.listOutbox(fixture.service, { limit: 200 })).filter(e =>
        e.eventType === "external_command.requested" && e.aggregateId === revoked + ":age").length, 0);
    } finally {
      await new Promise(resolve => api.close(resolve));
      await fixture.runtime.close();
    }
  });
});
