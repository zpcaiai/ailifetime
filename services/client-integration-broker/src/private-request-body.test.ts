import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { createServer, request as httpRequest } from "node:http";
import test from "node:test";
import { BrokerError } from "./contracts.js";
import { withPrivateRequestBody } from "./private-request-body.js";

const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
type Outcome = { readonly value: unknown } | { readonly error: unknown };

async function fixture(
  operation: (bytes: Buffer) => unknown | Promise<unknown>,
  options: { maximum?: number; timeoutMs?: number; contentLength?: number } = {},
) {
  const chunks: Buffer[] = [];
  const receivedDigests: string[] = [];
  const firstChunk = Promise.withResolvers<void>();
  const outcome = Promise.withResolvers<Outcome>();
  const server = createServer(async (request, response) => {
    request.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
      receivedDigests.push(digest(chunk));
      firstChunk.resolve();
    });
    try {
      const value = await withPrivateRequestBody(request, options.maximum ?? 64 * 1024, options.timeoutMs, operation);
      outcome.resolve({ value });
      if (!response.destroyed) response.end("synthetic-accepted");
    } catch (error) {
      outcome.resolve({ error });
      if (!response.destroyed) { response.statusCode = 400; response.end("synthetic-rejected"); }
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const transportErrors: string[] = [];
  const request = httpRequest({ hostname: "127.0.0.1", port: address.port, path: "/synthetic-body-fixture", method: "POST",
    agent: false, headers: options.contentLength === undefined ? { "transfer-encoding": "chunked" } : { "content-length": options.contentLength } }, response => {
    response.on("error", error => transportErrors.push(error.name));
    response.resume();
  });
  request.on("error", error => transportErrors.push(error.name));
  request.setTimeout(3_000, () => request.destroy(new Error("owned body fixture timed out")));
  return {
    request, chunks, receivedDigests, firstChunk: firstChunk.promise, outcome: outcome.promise, transportErrors,
    async close() {
      request.destroy();
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    },
  };
}

function assertInputWiped(chunks: readonly Buffer[]): void {
  assert.ok(chunks.length > 0, "native IncomingMessage must have emitted actual input bytes");
  assert.ok(chunks.every(chunk => chunk.every(value => value === 0)), "all collected native input buffers must be cleared");
}

test("native JSON input is parsed exactly and both input and copied body are cleared", { timeout: 5_000 }, async () => {
  const payload = Buffer.from('{"syntheticPhoto":"body-001","count":7}');
  let owned: Buffer | undefined;
  const f = await fixture(bytes => { owned = bytes; return JSON.parse(bytes.toString("utf8")) as unknown; });
  try {
    f.request.end(payload);
    const outcome = await f.outcome;
    assert.deepEqual(outcome, { value: { syntheticPhoto: "body-001", count: 7 } });
    assert.ok(owned?.every(value => value === 0));
    assertInputWiped(f.chunks);
    assert.ok(f.receivedDigests.includes(digest(payload)));
  } finally { await f.close(); }
});

test("native binary bytes remain intact throughout an awaited operation and are then wiped", { timeout: 5_000 }, async () => {
  const payload = Buffer.alloc(32 * 1024, 0x5b);
  const entered = Promise.withResolvers<Buffer>();
  const release = Promise.withResolvers<void>();
  const f = await fixture(async bytes => { entered.resolve(bytes); await release.promise; return { sha256: digest(bytes), bytes: bytes.length }; });
  try {
    f.request.end(payload);
    const owned = await entered.promise;
    assert.equal(digest(owned), digest(payload));
    assertInputWiped(f.chunks);
    release.resolve();
    assert.deepEqual(await f.outcome, { value: { sha256: digest(payload), bytes: payload.length } });
    assert.ok(owned.every(value => value === 0));
    console.log(JSON.stringify({ event: "private_request_body_success", pid: process.pid, bytes: payload.length, sha256: digest(payload), owned_wiped: true, input_wiped: true }));
  } finally { release.resolve(); await f.close(); }
});

test("an awaited operation failure preserves its original error and clears all private bytes", { timeout: 5_000 }, async () => {
  const failure = new Error("synthetic-operation-rejection");
  let owned: Buffer | undefined;
  const f = await fixture(async bytes => { owned = bytes; await Promise.resolve(); throw failure; });
  try {
    f.request.end(Buffer.alloc(1024, 0x6b));
    const outcome = await f.outcome;
    assert.ok("error" in outcome);
    assert.equal(outcome.error, failure);
    assert.ok(owned?.every(value => value === 0));
    assertInputWiped(f.chunks);
  } finally { await f.close(); }
});

test("a native malformed JSON parse clears the body without hiding its parser error", { timeout: 5_000 }, async () => {
  let owned: Buffer | undefined;
  const f = await fixture(bytes => { owned = bytes; return JSON.parse(bytes.toString("utf8")) as unknown; });
  try {
    f.request.end('{"syntheticPhoto":');
    const outcome = await f.outcome;
    assert.ok("error" in outcome && outcome.error instanceof SyntaxError);
    assert.ok(owned?.every(value => value === 0));
    assertInputWiped(f.chunks);
  } finally { await f.close(); }
});

test("native chunked size overflow clears every retained chunk and never starts the operation", { timeout: 5_000 }, async () => {
  let calls = 0;
  const f = await fixture(() => { calls++; return "must-not-run"; }, { maximum: 1024 });
  try {
    f.request.end(Buffer.alloc(32 * 1024, 0x7b));
    const outcome = await f.outcome;
    assert.ok("error" in outcome && outcome.error instanceof BrokerError);
    assert.equal(outcome.error.code, "VALIDATION_FAILED");
    assert.equal(outcome.error.message, "request body is too large");
    assert.equal(calls, 0);
    assertInputWiped(f.chunks);
  } finally { await f.close(); }
});

test("native client abort clears the already-read partial body without invoking the operation", { timeout: 5_000 }, async () => {
  let calls = 0;
  const f = await fixture(() => { calls++; return "must-not-run"; });
  try {
    f.request.write(Buffer.alloc(1024, 0x4b));
    await f.firstChunk;
    f.request.destroy();
    const outcome = await f.outcome;
    assert.ok("error" in outcome && outcome.error instanceof BrokerError);
    assert.equal(outcome.error.message, "request body could not be read");
    assert.equal(calls, 0);
    assertInputWiped(f.chunks);
  } finally { await f.close(); }
});

test("native partial-body timeout clears retained input and never invokes the operation", { timeout: 5_000 }, async () => {
  let calls = 0;
  const f = await fixture(() => { calls++; return "must-not-run"; }, { timeoutMs: 200 });
  try {
    f.request.write(Buffer.alloc(1024, 0x3b));
    await f.firstChunk;
    const outcome = await f.outcome;
    assert.ok("error" in outcome && outcome.error instanceof BrokerError);
    assert.equal(outcome.error.message, "request body could not be read");
    assert.equal(calls, 0);
    assertInputWiped(f.chunks);
  } finally { await f.close(); }
});

test("native declared oversize is rejected before allocating a body or calling the operation", { timeout: 5_000 }, async () => {
  let calls = 0;
  const f = await fixture(() => { calls++; return "must-not-run"; }, { maximum: 1024, contentLength: 2048 });
  try {
    f.request.flushHeaders();
    const outcome = await f.outcome;
    assert.ok("error" in outcome && outcome.error instanceof BrokerError);
    assert.equal(outcome.error.message, "request body is too large");
    assert.equal(calls, 0);
    assert.deepEqual(f.chunks, []);
  } finally { await f.close(); }
});
