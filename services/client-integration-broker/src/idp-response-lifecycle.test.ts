import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { HttpsEnterpriseIdentityProvider } from "./adapters.js";
import { BrokerError, RotatingSecretFile } from "./contracts.js";

const SYNTHETIC_ORIGIN = "https://idp.fixture.test";
const requestInput = { accessToken: "synthetic-subject-token-0001", idempotencyKey: "idp-native-body-test", requestId: "idp-native-body-request" };

function credentialFixture() {
  const directory = mkdtempSync(join(tmpdir(), "ltm-idp-response-test-"));
  const path = join(directory, "credential");
  writeFileSync(path, "synthetic-fixture-credential-0001", { mode: 0o600 });
  return { credential: new RotatingSecretFile(path), close: () => rmSync(directory, { recursive: true, force: true }) };
}

async function fixture(status: number, payload: unknown, streaming = true) {
  const secret = credentialFixture();
  let reply = { status, payload, streaming };
  let requests = 0;
  const firstClosed = Promise.withResolvers<void>();
  const server = createServer((request, response) => {
    request.resume();
    requests++;
    if (requests === 1) response.once("close", firstClosed.resolve);
    response.writeHead(reply.status, { "content-type": "application/json" });
    if (reply.streaming) response.write('{"synthetic":"unfinished error response"');
    else response.end(JSON.stringify(reply.payload));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const origin = `http://127.0.0.1:${address.port}`;
  // Explicit test-only transport routing: real loopback HTTP, not HTTPS/IdP acceptance.
  const transport: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    assert.equal(url.origin, SYNTHETIC_ORIGIN);
    return fetch(new URL(url.pathname + url.search, origin), init);
  };
  const identity = new HttpsEnterpriseIdentityProvider(SYNTHETIC_ORIGIN, secret.credential, transport, 5_000);
  return {
    identity,
    replyWith(nextStatus: number, nextPayload: unknown) { reply = { status: nextStatus, payload: nextPayload, streaming: false }; },
    async firstResponseClosed(): Promise<boolean> {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([firstClosed.promise.then(() => true), new Promise<boolean>(resolve => { timer = setTimeout(() => resolve(false), 1_000); })]);
      } finally { clearTimeout(timer); }
    },
    async close() {
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
      secret.close();
    },
  };
}

for (const status of [401, 503]) {
  test(`HTTP transport readiness ${status} releases an unfinished body and permits a later healthy probe`, { timeout: 6_000 }, async () => {
    const f = await fixture(status, undefined);
    try {
      assert.equal(await f.identity.readiness(), false);
      assert.equal(await f.firstResponseClosed(), true, "unhealthy body must release the owned transport promptly");
      f.replyWith(200, { ready: true });
      assert.equal(await f.identity.readiness(), true);
      console.log(JSON.stringify({ event: "idp_failed_response_release", pid: process.pid, operation: "readiness", status, closed: true, scope: "native-http-fixture" }));
    } finally { await f.close(); }
  });
}

for (const status of [403, 503]) {
  test(`HTTP transport session ${status} preserves rejection retryability and releases its body`, { timeout: 6_000 }, async () => {
    const f = await fixture(status, undefined);
    try {
      await assert.rejects(f.identity.refreshSession(requestInput), error => {
        assert.ok(error instanceof BrokerError);
        assert.equal(error.code, "DEPENDENCY_UNAVAILABLE");
        assert.equal(error.message, "enterprise IdP rejected the session request");
        assert.equal(error.retryable, status >= 500);
        return true;
      });
      assert.equal(await f.firstResponseClosed(), true);
      console.log(JSON.stringify({ event: "idp_failed_response_release", pid: process.pid, operation: "session", status, closed: true, scope: "native-http-fixture" }));
    } finally { await f.close(); }
  });
}

for (const status of [200, 503]) {
  test(`HTTP transport invalid revoke ${status} releases its body without accepting the revocation`, { timeout: 6_000 }, async () => {
    const f = await fixture(status, undefined);
    try {
      await assert.rejects(f.identity.revokeSession(requestInput), error => {
        assert.ok(error instanceof BrokerError);
        assert.equal(error.code, "DEPENDENCY_UNAVAILABLE");
        assert.equal(error.message, "enterprise IdP returned an invalid revoke response");
        assert.equal(error.retryable, false);
        return true;
      });
      assert.equal(await f.firstResponseClosed(), true);
      console.log(JSON.stringify({ event: "idp_failed_response_release", pid: process.pid, operation: "revoke", status, closed: true, scope: "native-http-fixture" }));
    } finally { await f.close(); }
  });
}

test("HTTP transport successful session remains readable and retains the complete projection", { timeout: 6_000 }, async () => {
  const session = { accessToken: "synthetic-session-token-0001", expiresAt: new Date(Date.now() + 60_000).toISOString(), tenantId: "tenant-1", actorId: "actor-1", roles: ["consumer"], purpose: "media_upload" };
  const f = await fixture(200, { session }, false);
  try { assert.deepEqual(await f.identity.refreshSession(requestInput), session); }
  finally { await f.close(); }
});

test("HTTP transport successful readiness is parsed without prematurely cancelling the body", { timeout: 6_000 }, async () => {
  const f = await fixture(200, { ready: true }, false);
  try { assert.equal(await f.identity.readiness(), true); }
  finally { await f.close(); }
});

test("unit cancellation rejection stays fail-closed and never reflects its transport cause", async () => {
  const secret = credentialFixture();
  let cancellations = 0;
  const transport: typeof fetch = async () => new Response(new ReadableStream({
    cancel() { cancellations++; throw new Error("synthetic-private-transport-cause"); },
  }), { status: 503 });
  const identity = new HttpsEnterpriseIdentityProvider(SYNTHETIC_ORIGIN, secret.credential, transport);
  try {
    assert.equal(await identity.readiness(), false);
    for (const operation of [() => identity.refreshSession(requestInput), () => identity.revokeSession(requestInput)]) {
      await assert.rejects(operation(), error => {
        assert.ok(error instanceof BrokerError);
        assert.equal(error.code, "DEPENDENCY_UNAVAILABLE");
        assert.equal(error.message, "enterprise IdP response body could not be released");
        assert.equal(error.retryable, true);
        return true;
      });
    }
    assert.equal(cancellations, 3);
  } finally { secret.close(); }
});
