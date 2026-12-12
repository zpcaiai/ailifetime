import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, get, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createTlsServer, get as getTls } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { sendPrivateMediaBytes } from "./private-media-response.js";

const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

async function fixture(tls: boolean) {
  const bytes = Buffer.alloc(16 * 1024 * 1024, 0x5a);
  const expected = digest(bytes);
  const ready = Promise.withResolvers<ServerResponse>();
  const finished = Promise.withResolvers<void>();
  const closed = Promise.withResolvers<void>();
  const errors: string[] = [];
  let cleanupListeners: ReturnType<ServerResponse["listeners"]> = [];
  let finishObserved = false;
  const listener = (_request: IncomingMessage, response: ServerResponse) => {
    response.setHeader("content-type", "application/octet-stream");
    response.setHeader("content-length", bytes.length);
    response.setHeader("cache-control", "private, no-store");
    response.once("finish", () => { finishObserved = true; finished.resolve(); });
    response.once("close", closed.resolve);
    ready.resolve(response);
    sendPrivateMediaBytes(response, bytes);
    cleanupListeners = response.listeners("finish").filter(callback => response.listeners("close").includes(callback));
  };
  const directory = tls ? await mkdtemp(join(tmpdir(), "ltm-private-response-tls-")) : undefined;
  let ca: Buffer | undefined;
  if (directory) {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-noenc", "-sha256", "-days", "1",
      "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", join(directory, "key.pem"), "-out", join(directory, "cert.pem")], { stdio: "ignore" });
    ca = await readFile(join(directory, "cert.pem"));
  }
  const server = directory
    ? createTlsServer({ key: await readFile(join(directory, "key.pem")), cert: ca }, listener)
    : createServer(listener);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const received = Promise.withResolvers<IncomingMessage>();
  const options = { hostname: "127.0.0.1", port: address.port, path: "/private-transport-fixture", agent: false as const };
  const request = tls ? getTls({ ...options, ca, rejectUnauthorized: true }, received.resolve) : get(options, received.resolve);
  request.once("error", received.reject);
  request.setTimeout(10_000, () => request.destroy(new Error("owned response fixture timed out")));
  const incoming = await received.promise;
  incoming.on("error", error => errors.push(error.name));
  incoming.pause();
  const response = await ready.promise;
  return {
    bytes, expected, incoming, response, finished: finished.promise, closed: closed.promise, cleanupListeners, errors,
    get finishObserved() { return finishObserved; },
    async close() {
      incoming.destroy();
      request.destroy();
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
      if (directory) await rm(directory, { recursive: true, force: true });
    },
  };
}

async function collect(incoming: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) {
    assert.ok(Buffer.isBuffer(chunk));
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

for (const tls of [false, true]) {
  test(`${tls ? "verified TLS" : "HTTP"} backpressure preserves every byte before wiping the owned buffer`, { timeout: 15_000 }, async () => {
    const f = await fixture(tls);
    try {
      assert.equal(f.response.writableFinished, false, "the paused client must produce actual transport backpressure");
      assert.equal(f.cleanupListeners.length, 1, "one writer callback owns both lifecycle registrations");
      const beforeRead = digest(f.bytes);
      assert.equal(f.incoming.headers["cache-control"], "private, no-store");
      const body = await collect(f.incoming);
      await f.finished;
      await f.closed;
      console.log(JSON.stringify({ event: "private_response_wire_observation", pid: process.pid, tls, bytes: body.length, expected_sha256: f.expected, actual_sha256: digest(body) }));
      assert.equal(body.length, 16 * 1024 * 1024);
      assert.equal(digest(body), f.expected);
      assert.equal(beforeRead, f.expected, "unfinished response still owns unmodified bytes");
      assert.ok(f.bytes.every(value => value === 0));
      for (const callback of f.cleanupListeners) {
        assert.equal(f.response.listeners("finish").includes(callback), false);
        assert.equal(f.response.listeners("close").includes(callback), false);
      }
      assert.deepEqual(f.errors, []);
      console.log(JSON.stringify({ event: "private_response_readback", pid: process.pid, tls, bytes: body.length, sha256: digest(body), wiped: true }));
    } finally { await f.close(); }
  });
  test(`${tls ? "verified TLS" : "HTTP"} disconnect wipes an unfinished private buffer and removes cleanup listeners`, { timeout: 15_000 }, async () => {
    const f = await fixture(tls);
    try {
      assert.equal(f.response.writableFinished, false);
      assert.equal(f.cleanupListeners.length, 1, "one writer callback owns both lifecycle registrations");
      assert.equal(digest(f.bytes), f.expected);
      f.incoming.destroy();
      await f.closed;
      assert.ok(f.bytes.every(value => value === 0));
      for (const callback of f.cleanupListeners) {
        assert.equal(f.response.listeners("finish").includes(callback), false);
        assert.equal(f.response.listeners("close").includes(callback), false);
      }
      console.log(JSON.stringify({ event: "private_response_abort_cleanup", pid: process.pid, tls, finish_observed: f.finishObserved, wiped: true }));
    } finally { await f.close(); }
  });
}

test("native transport cancellation releases owned bytes and cleanup listeners", { timeout: 10_000 }, async () => {
  const bytes = Buffer.alloc(16 * 1024 * 1024, 0x6c);
  const closed = Promise.withResolvers<ServerResponse>();
  let finished = false;
  let cleanupListeners: ReturnType<ServerResponse["listeners"]> = [];
  const server = createServer((_request, response) => {
    response.once("finish", () => { finished = true; });
    response.once("close", () => closed.resolve(response));
    sendPrivateMediaBytes(response, bytes);
    cleanupListeners = response.listeners("finish").filter(callback => response.listeners("close").includes(callback));
    assert.equal(response.writableFinished, false);
    response.destroy();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const request = get({ hostname: "127.0.0.1", port: address.port, agent: false });
  const requestErrors: Error[] = [];
  request.on("error", error => requestErrors.push(error));
  try {
    const response = await closed.promise;
    console.log(JSON.stringify({ event: "private_response_native_cancellation", pid: process.pid, finish_observed: finished, writable_finished: response.writableFinished }));
    assert.equal(response.destroyed, true);
    assert.equal(cleanupListeners.length, 1, "one writer callback owns both lifecycle registrations");
    assert.ok(bytes.every(value => value === 0));
    assert.equal(response.listenerCount("close"), 0);
    for (const callback of cleanupListeners) {
      assert.equal(response.listeners("finish").includes(callback), false);
      assert.equal(response.listeners("close").includes(callback), false);
    }
  } finally {
    request.destroy();
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test("native synchronous end failure clears owned bytes and rethrows the original transport error", { timeout: 10_000 }, async () => {
  const bytes = Buffer.alloc(1024, 0x7a);
  let failure: unknown;
  let listenerCounts: { before: number[]; after: number[] } | undefined;
  const server = createServer((_request, response) => {
    response.statusCode = 0;
    const before = [response.listenerCount("finish"), response.listenerCount("close")];
    try { sendPrivateMediaBytes(response, bytes); } catch (error) { failure = error; }
    listenerCounts = { before, after: [response.listenerCount("finish"), response.listenerCount("close")] };
    response.statusCode = 500;
    response.end("synthetic-write-failure");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const response = await fetch(`http://127.0.0.1:${address.port}/failure`);
    assert.equal(response.status, 500);
    assert.equal(await response.text(), "synthetic-write-failure");
    assert.ok(failure instanceof RangeError);
    assert.ok(bytes.every(value => value === 0));
    assert.ok(listenerCounts);
    assert.deepEqual(listenerCounts.after, listenerCounts.before);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test("a private buffer arriving after the client disconnected is cleared without retaining listeners", { timeout: 10_000 }, async () => {
  const bytes = Buffer.alloc(1024, 0x6a);
  const ready = Promise.withResolvers<ServerResponse>();
  const closed = Promise.withResolvers<void>();
  const server = createServer((_request, response) => {
    response.once("close", closed.resolve);
    ready.resolve(response);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const errors: string[] = [];
  const request = get({ hostname: "127.0.0.1", port: address.port, agent: false });
  request.on("error", error => errors.push(error.name));
  try {
    const response = await ready.promise;
    request.destroy();
    await closed.promise;
    const before = [response.listenerCount("finish"), response.listenerCount("close")];
    sendPrivateMediaBytes(response, bytes);
    assert.ok(bytes.every(value => value === 0));
    assert.deepEqual([response.listenerCount("finish"), response.listenerCount("close")], before);
  } finally {
    request.destroy();
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test("an already-ended native response clears a late buffer without a second body write", { timeout: 10_000 }, async () => {
  const bytes = Buffer.alloc(1024, 0x6b);
  const ended = Promise.withResolvers<void>();
  const closed = Promise.withResolvers<void>();
  const errors: string[] = [];
  const server = createServer((_request, response) => {
    response.on("error", error => errors.push(error.name));
    response.once("close", closed.resolve);
    response.once("finish", () => {
      try { sendPrivateMediaBytes(response, bytes); } catch (error) {
        errors.push(error instanceof Error ? error.name : "non-error transport failure");
      }
      ended.resolve();
    });
    response.end("synthetic-already-ended");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const response = await fetch(`http://127.0.0.1:${address.port}/ended`);
    assert.equal(await response.text(), "synthetic-already-ended");
    await ended.promise;
    await closed.promise;
    assert.ok(bytes.every(value => value === 0));
    assert.deepEqual(errors, []);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
