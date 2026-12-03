import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { ElmPayPhotoPayments } from "../dist/elmpay-photo-payments.js";

test("new ElmPay checkout requires a future expiry and unique fragment credentials over mTLS", async t => {
  const directory = await mkdtemp(join(tmpdir(), "ltm-checkout-validity-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  for (const name of ["server", "client"]) {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
      "-subj", "/CN=" + name, "-addext", "subjectAltName=IP:127.0.0.1",
      "-keyout", name + ".key", "-out", name + ".crt"], { cwd: directory, stdio: "ignore" });
  }
  const read = name => readFile(join(directory, name));
  await writeFile(join(directory, "token"), "header.payload.signature", { mode: 0o600 });
  const session = "22222222-2222-4222-8222-222222222222";
  const intent = "33333333-3333-4333-8333-333333333333";
  const privateToken = "PRIVATE_CHECKOUT_TOKEN_DO_NOT_REFLECT";
  const future = "2099-11-11T16:00:00Z";
  const url = "https://pay.example.test/#session=" + session + "&token=" + privateToken;
  const valid = { checkout_session_id: session, payment_intent_id: intent,
    checkout_url: url, expires_at: future, status: "OPEN" };
  let reply = valid;
  const received = [];
  const server = createServer({ cert: await read("server.crt"), key: await read("server.key"),
    ca: await read("client.crt"), requestCert: true, rejectUnauthorized: true }, async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    received.push({ authorized: request.socket.authorized, method: request.method, path: request.url,
      project: request.headers["x-project-id"], body: JSON.parse(Buffer.concat(chunks).toString()) });
    response.writeHead(201, { "content-type": "application/json" });
    response.end(JSON.stringify(reply));
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const config = { apiOrigin: "https://127.0.0.1:" + server.address().port,
    checkoutOrigin: "https://pay.example.test", projectId: "11111111-1111-4111-8111-111111111111",
    returnRouteId: "photo-return", tokenFile: join(directory, "token"), certFile: join(directory, "client.crt"),
    keyFile: join(directory, "client.key"), caFile: join(directory, "server.crt") };
  const client = new ElmPayPhotoPayments(config);
  const quote = { purchaseId: "photo-" + "a".repeat(64), amountMinor: 1990, currency: "CNY",
    scopeSha256: "b".repeat(64), idempotencyKey: "checkout-validity-test" };
  const prepare = () => client.preparePhotoCheckout({}, quote);
  await t.test("future session preserves the exact server-bound quote", async () => {
    const checkout = await prepare();
    assert.equal(checkout.checkoutUrl, url); assert.equal(checkout.expiresAt, future);
    assert.equal(checkout.sessionId, session); assert.equal(checkout.orderId, intent);
    assert.equal(checkout.amountMinor, 1990); assert.equal(checkout.scopeSha256, quote.scopeSha256);
    assert.equal(received.at(-1).authorized, true);
    assert.deepEqual(received.at(-1), { authorized: true, method: "POST", path: "/v1/checkout-sessions",
      project: config.projectId, body: { business_order_no: quote.purchaseId, amount: 1990,
        currency: "CNY", return_route_id: "photo-return", payment_method: "wechat" } });
  });
  const cases = [
    ["expired", { expires_at: "2000-01-01T00:00:00Z" }],
    ["expiry equals now", { expires_at: () => new Date(Date.now()).toISOString() }],
    ["unparseable expiry", { expires_at: privateToken }],
    ["missing expiry", { expires_at: undefined }],
    ["non-string expiry", { expires_at: 4070908800000 }],
    ["same session twice", { checkout_url: url + "&session=" + session }],
    ["different session twice", { checkout_url: url + "&session=" + intent }],
    ["same token twice", { checkout_url: url + "&token=" + privateToken }],
    ["different token twice", { checkout_url: url + "&token=other" }],
    ["encoded duplicate session", { checkout_url: url + "&%73ession=" + session }],
    ["encoded duplicate token", { checkout_url: url + "&%74oken=other" }],
    ["empty duplicate token", { checkout_url: url + "&token=" }],
  ];
  for (const [name, overrides] of cases) await t.test(name, async subtest => {
    if (name === "expiry equals now") {
      const now = Date.now();
      subtest.mock.method(Date, "now", () => now);
    }
    reply = { ...valid, ...overrides };
    if (typeof reply.expires_at === "function") reply.expires_at = reply.expires_at();
    await assert.rejects(prepare, error => {
      assert.equal(error.code, "DEPENDENCY_UNAVAILABLE");
      assert.equal(error.message, "ElmPay did not return a verifiable payment response");
      assert.ok(!error.message.includes(privateToken)); return true;
    });
  });
  await t.test("a valid response still works after rejected responses without another payment API", async () => {
    reply = valid;
    assert.equal((await prepare()).checkoutUrl, url);
    assert.equal(received.length, cases.length + 2);
    assert.ok(received.every(request => request.authorized && request.path === "/v1/checkout-sessions"));
  });
});
