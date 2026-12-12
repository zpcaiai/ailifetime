import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { HttpsEnterpriseIdentityProvider, OfficialWechatCodeExchange } from "./adapters.js";
import { BrokerError, RotatingSecretFile, sha256 } from "./contracts.js";

const LIMIT = 512 * 1024;
const ORIGIN = "https://idp.fixture.test";
const INPUT = { accessToken: "synthetic-subject-token-0001", idempotencyKey: "bounded-response-test", requestId: "bounded-response-request" };

function secretFixture() {
  const directory = mkdtempSync(join(tmpdir(), "ltm-json-bound-"));
  const path = join(directory, "credential");
  writeFileSync(path, "synthetic-response-credential-0001", { mode: 0o600 });
  return { credential: new RotatingSecretFile(path), close: () => rmSync(directory, { recursive: true, force: true }) };
}

function expectDependency(message: string, retryable: boolean) {
  return (error: unknown): boolean => {
    assert.ok(error instanceof BrokerError);
    assert.equal(error.code, "DEPENDENCY_UNAVAILABLE");
    assert.equal(error.message, message);
    assert.equal(error.retryable, retryable);
    return true;
  };
}

async function fixture(reply: (response: ServerResponse) => void) {
  const secret = secretFixture();
  const closed = Promise.withResolvers<void>();
  const server = createServer((request, response) => {
    request.resume();
    response.once("close", closed.resolve);
    reply(response);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const origin = `http://127.0.0.1:${address.port}`;
  // Test-only fixed-origin routing to owned HTTP; no real IdP, WeChat, or TLS acceptance.
  const transport: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    assert.ok(url.origin === ORIGIN || url.origin === "https://api.weixin.qq.com");
    return fetch(new URL(url.pathname + url.search, origin), init);
  };
  return {
    identity: new HttpsEnterpriseIdentityProvider(ORIGIN, secret.credential, transport, 5_000),
    wechat: new OfficialWechatCodeExchange("wx0123456789abcdef", secret.credential, transport, 5_000),
    async responseClosed() {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try { return await Promise.race([closed.promise.then(() => true), new Promise<boolean>(resolve => { timer = setTimeout(() => resolve(false), 1_000); })]); }
      finally { clearTimeout(timer); }
    },
    async close() {
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
      secret.close();
    },
  };
}

for (const operation of ["readiness", "session"] as const) {
  test(`HTTP chunked oversized ${operation} stops before the response ends`, { timeout: 6_000 }, async () => {
    const f = await fixture(response => { response.writeHead(200); response.write(Buffer.alloc(LIMIT + 1, 97)); });
    try {
      const started = performance.now();
      if (operation === "readiness") assert.equal(await f.identity.readiness(), false);
      else await assert.rejects(f.identity.refreshSession(INPUT), expectDependency("dependency response size is invalid", false));
      assert.ok(performance.now() - started < 1_000, "limit must apply before EOF or request timeout");
      assert.equal(await f.responseClosed(), true);
      console.log(JSON.stringify({ event: "dependency_json_bound", pid: process.pid, operation, limit: LIMIT, closed: true, scope: "native-http-fixture" }));
    } finally { await f.close(); }
  });
}

test("HTTP declared oversized response is cancelled before consuming the advertised body", { timeout: 6_000 }, async () => {
  const f = await fixture(response => { response.writeHead(200, { "content-length": String(LIMIT + 1) }); response.write("{"); });
  try {
    await assert.rejects(f.identity.refreshSession(INPUT), expectDependency("dependency response is too large", false));
    assert.equal(await f.responseClosed(), true);
  } finally { await f.close(); }
});

test("unit malformed content length is rejected and its Response stream is cancelled", async () => {
  const secret = secretFixture();
  let cancelled = 0;
  const transport: typeof fetch = async () => new Response(new ReadableStream({ cancel() { cancelled++; } }), { headers: { "content-length": "invalid" } });
  try {
    const idp = new HttpsEnterpriseIdentityProvider(ORIGIN, secret.credential, transport);
    await assert.rejects(idp.refreshSession(INPUT), expectDependency("dependency response is too large", false));
    assert.equal(cancelled, 1);
  } finally { secret.close(); }
});

test("HTTP UTF8 JSON received across writes preserves readiness", { timeout: 6_000 }, async () => {
  const bytes = Buffer.from(JSON.stringify({ ready: true, description: "小红书和微信" }));
  const split = bytes.indexOf(Buffer.from("小")) + 1;
  const f = await fixture(response => { response.writeHead(200); response.write(bytes.subarray(0, split)); setImmediate(() => response.end(bytes.subarray(split))); });
  try { assert.equal(await f.identity.readiness(), true); }
  finally { await f.close(); }
});

test("HTTP JSON at the existing exact byte limit remains valid", { timeout: 6_000 }, async () => {
  const overhead = Buffer.byteLength(JSON.stringify({ ready: true, padding: "" }));
  const bytes = Buffer.from(JSON.stringify({ ready: true, padding: "x".repeat(LIMIT - overhead) }));
  assert.equal(bytes.byteLength, LIMIT);
  const f = await fixture(response => { response.writeHead(200); response.end(bytes); });
  try { assert.equal(await f.identity.readiness(), true); }
  finally { await f.close(); }
});

for (const [name, payload, message] of [["empty", "", "dependency response size is invalid"], ["malformed", "{", "dependency returned invalid JSON"]] as const) {
  test(`HTTP ${name} session response stays a typed non-retryable error`, { timeout: 6_000 }, async () => {
    const f = await fixture(response => { response.writeHead(200); response.end(payload); });
    try { await assert.rejects(f.identity.refreshSession(INPUT), expectDependency(message, false)); }
    finally { await f.close(); }
  });
}

for (const status of [403, 503]) {
  test(`HTTP WeChat ${status} releases its unfinished body and retains retry classification`, { timeout: 6_000 }, async () => {
    const f = await fixture(response => { response.writeHead(status); response.write("{"); });
    try {
      await assert.rejects(f.wechat.exchange("synthetic-once-code"), expectDependency("WeChat code exchange failed", status >= 500));
      assert.equal(await f.responseClosed(), true);
    } finally { await f.close(); }
  });
}

test("HTTP successful WeChat response preserves only the session key digest", { timeout: 6_000 }, async () => {
  const sessionKey = "synthetic-session-key-0001";
  const f = await fixture(response => { response.writeHead(200); response.end(JSON.stringify({ openid: "synthetic-openid", session_key: sessionKey })); });
  try {
    const value = await f.wechat.exchange("synthetic-once-code");
    assert.equal(value.openId, "synthetic-openid");
    assert.equal(value.sessionKeySha256, sha256(sessionKey));
    assert.equal(JSON.stringify(value).includes(sessionKey), false);
  } finally { await f.close(); }
});

test("unit Response read failure is translated without exposing its private cause", async () => {
  const secret = secretFixture();
  const transport: typeof fetch = async () => new Response(new ReadableStream({ start(controller) { controller.error(new Error("synthetic-private-read-failure")); } }));
  try {
    const idp = new HttpsEnterpriseIdentityProvider(ORIGIN, secret.credential, transport);
    await assert.rejects(idp.refreshSession(INPUT), expectDependency("dependency response could not be read", true));
  } finally { secret.close(); }
});

test("unit early discard failure is typed and cannot accept an oversized response", async () => {
  const secret = secretFixture();
  const transport: typeof fetch = async () => new Response(new ReadableStream({ cancel() { throw new Error("synthetic-private-cancel-failure"); } }), { headers: { "content-length": String(LIMIT + 1) } });
  try {
    const idp = new HttpsEnterpriseIdentityProvider(ORIGIN, secret.credential, transport);
    await assert.rejects(idp.refreshSession(INPUT), expectDependency("dependency response body could not be released", true));
  } finally { secret.close(); }
});
