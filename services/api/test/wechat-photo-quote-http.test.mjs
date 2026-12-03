import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { HttpWechatPlatformBroker } from "../dist/wechat-platform.js";

const actor = { actorId: "quote-consumer-0001", tenantId: "quote-tenant-0001", roles: ["consumer"], purpose: "commerce", requestId: "quote-request-0001" };
const sha = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");

function quote(imageCount, priceVersion = "photo-retail-cny.v4") {
  const purchaseId = "photo-" + sha({ imageCount, priceVersion });
  return { purchaseId, amountMinor: priceVersion === "photo-retail-cny.v4" ? 1990 : 990, currency: "CNY",
    sku: "wardrobe-series", priceVersion, imageCount, scopeSha256: sha({ purchaseId, imageCount }), idempotencyKey: "photo-checkout:" + purchaseId };
}

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), "wechat-photo-quote-http-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const token = "quote-http-test-workload-token-0001";
  const tokenFile = join(directory, "token");
  await writeFile(tokenFile, token, { mode: 0o600 });
  const calls = [];
  let transform = value => value;
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString());
    calls.push({ method: request.method, url: request.url, headers: request.headers, body });
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify(transform({ schemaVersion: "ltm.photo-checkout.v1", checkoutId: body.purchaseId,
      orderId: "quote-order-0001", amountMinor: body.product.amountMinor, currency: "CNY", scopeSha256: body.product.scopeSha256 })));
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  t.after(() => new Promise((resolve, reject) => {
    server.closeAllConnections();
    server.close(error => error ? reject(error) : resolve());
  }));
  const broker = new HttpWechatPlatformBroker({ baseUrl: "http://127.0.0.1:" + server.address().port,
    workloadTokenFile: tokenFile, allowInsecureLoopback: true, customerServiceAllowedOrigins: ["https://support.example.test"] });
  return { broker, calls, token, setTransform(value) { transform = value; } };
}

test("v4 forwards every quantity1..9 at CNY1990 over real HTTP with the exact trusted quote", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  for (let count = 1; count <= 9; count += 1) {
    const input = quote(count);
    const result = await f.broker.preparePhotoCheckout(actor, input);
    assert.equal(result.checkoutId, input.purchaseId);
    assert.equal(result.amountMinor, 1990);
    const sent = f.calls.at(-1);
    assert.equal(sent.method, "POST");
    assert.equal(sent.url, "/v1/wechat/photo-checkouts");
    assert.equal(sent.headers.authorization, "Bearer " + f.token);
    assert.equal(sent.headers["idempotency-key"], input.idempotencyKey);
    assert.equal(sent.headers["x-request-id"], actor.requestId);
    assert.deepEqual(sent.body, { principal: { actorId: actor.actorId, tenantId: actor.tenantId, roles: actor.roles, purpose: actor.purpose },
      purchaseId: input.purchaseId, product: { sku: input.sku, priceVersion: input.priceVersion, amountMinor: 1990,
        currency: "CNY", imageCount: count, scopeSha256: input.scopeSha256 } });
  }
  assert.equal(f.calls.length, 9);
});

test("v1..v3 preserve CNY990 and quantity1..4 while rejecting larger historical quotes before HTTP", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  for (const version of ["photo-retail-cny.v1", "photo-retail-cny.v2", "photo-retail-cny.v3"]) {
    for (let count = 1; count <= 4; count += 1) assert.equal((await f.broker.preparePhotoCheckout(actor, quote(count, version))).amountMinor, 990);
    const before = f.calls.length;
    for (const count of [5, 8, 9, 10]) await assert.rejects(f.broker.preparePhotoCheckout(actor, quote(count, version)), { code: "VALIDATION_FAILED" });
    await assert.rejects(f.broker.preparePhotoCheckout(actor, { ...quote(4, version), amountMinor: 1990 }), { code: "VALIDATION_FAILED" });
    assert.equal(f.calls.length, before);
  }
  assert.equal(f.calls.length, 12);
});

test("invalid v4 quantity, money, currency, scope and purpose produce no upstream HTTP requests", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  for (const count of [0, -1, 1.5, 9.5, 10, 256, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(f.broker.preparePhotoCheckout(actor, quote(count)), { code: "VALIDATION_FAILED" });
  }
  for (const changed of [{ amountMinor: 990 }, { amountMinor: 1991 }, { currency: "USD" }, { scopeSha256: "invalid" },
    { purchaseId: "invalid" }, { priceVersion: "photo-retail-cny.v99" }]) {
    await assert.rejects(f.broker.preparePhotoCheckout(actor, { ...quote(9), ...changed }), { code: "VALIDATION_FAILED" });
  }
  await assert.rejects(f.broker.preparePhotoCheckout({ ...actor, purpose: "notifications" }, quote(9)), { code: "AUTH_FORBIDDEN" });
  assert.equal(f.calls.length, 0);
});

test("untrusted HTTP responses cannot change the accepted quote amount or scope", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  f.setTransform(value => ({ ...value, amountMinor: 990 }));
  await assert.rejects(f.broker.preparePhotoCheckout(actor, quote(4)), {
    code: "EXTERNAL_ADAPTER_UNAVAILABLE", message: "merchant changed the photo checkout price or scope",
  });
  f.setTransform(value => ({ ...value, scopeSha256: "f".repeat(64) }));
  await assert.rejects(f.broker.preparePhotoCheckout(actor, quote(4)), {
    code: "EXTERNAL_ADAPTER_UNAVAILABLE", message: "merchant changed the photo checkout price or scope",
  });
  assert.equal(f.calls.length, 2);
});
