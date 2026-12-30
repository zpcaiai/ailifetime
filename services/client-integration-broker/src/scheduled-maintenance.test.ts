import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { get } from "node:https";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

function nextCommand(input: string): { readonly args: string[]; readonly remaining: string } | undefined {
  const end = input.indexOf("\r\n");
  if (end < 0) return undefined;
  assert.match(input.slice(0, end), /^\*\d+$/);
  const argumentCount = Number(input.slice(1, end));
  const args: string[] = [];
  let offset = end + 2;
  for (let index = 0; index < argumentCount; index += 1) {
    const lengthEnd = input.indexOf("\r\n", offset);
    if (lengthEnd < 0) return undefined;
    assert.match(input.slice(offset, lengthEnd), /^\$\d+$/);
    const length = Number(input.slice(offset + 1, lengthEnd));
    const from = lengthEnd + 2;
    const to = from + length;
    if (input.length < to + 2) return undefined;
    assert.equal(input.slice(to, to + 2), "\r\n");
    args.push(input.slice(from, to));
    offset = to + 2;
  }
  return { args, remaining: input.slice(offset) };
}

test("B05 scheduled maintenance stops reusing a registry cursor and continues the next tenant", { timeout: 15_000 }, async (context) => {
  const directory = mkdtempSync(join(tmpdir(), "ltm-maintenance-startup-"));
  context.after(() => rmSync(directory, { recursive: true, force: true }));
  const cert = join(directory, "cert.pem");
  const key = join(directory, "key.pem");
  const secret = join(directory, "secret");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-noenc", "-sha256", "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert], { stdio: "ignore" });
  writeFileSync(secret, "test-maintenance-workload-secret\n", { mode: 0o600 });

  const scans: string[] = [];
  let firstCursorVisits = 0;
  let tenantStarts = 0;
  const secondTenantFinished = Promise.withResolvers<void>();
  const sockets = new Set<Socket>();
  const redis = createServer(socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    socket.on("error", (error: NodeJS.ErrnoException) => {
      if (error.code !== "ECONNRESET" && error.code !== "EPIPE") throw error;
    });
    socket.setEncoding("utf8");
    let pending = "";
    socket.on("data", (chunk: string) => {
      pending += chunk;
      let command = nextCommand(pending);
      while (command !== undefined) {
        pending = command.remaining;
        const [operation, cursor] = command.args;
        if (operation === "SCAN") {
          assert.ok(cursor);
          scans.push(cursor);
          let next = "0";
          if (cursor === "0") {
            tenantStarts += 1;
            if (tenantStarts === 1) next = "11";
            else if (tenantStarts === 2) next = "5";
          } else if (cursor === "11" && ++firstCursorVisits === 1) next = "7";
          else if (cursor === "7") next = "11";
          else if (cursor === "5") next = "3";
          else if (cursor === "3") secondTenantFinished.resolve();
          socket.write(`*2\r\n$${next.length}\r\n${next}\r\n*0\r\n`);
        } else if (operation === "HELLO") {
          assert.equal(cursor, "3");
          socket.write("%7\r\n+server\r\n+redis\r\n+version\r\n+7.4.0\r\n+proto\r\n:3\r\n+id\r\n:1\r\n+mode\r\n+standalone\r\n+role\r\n+master\r\n+modules\r\n*0\r\n");
        } else if (operation === "CLIENT" || operation === "AUTH" || operation === "SELECT") {
          socket.write("+OK\r\n");
        } else if (operation === "PING") {
          socket.write("+PONG\r\n");
        } else {
          socket.write("-ERR unsupported fixture command\r\n");
        }
        command = nextCommand(pending);
      }
    });
  });
  redis.listen(0, "127.0.0.1");
  await once(redis, "listening");
  context.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve, reject) => redis.close(error => error ? reject(error) : resolve()));
  });
  const redisAddress = redis.address();
  assert.ok(redisAddress && typeof redisAddress !== "string");
  const reservation = createServer();
  reservation.listen(0, "127.0.0.1");
  await once(reservation, "listening");
  const address = reservation.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()));

  const child = spawn(process.execPath, [fileURLToPath(new URL("./main.js", import.meta.url))], {
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      APP_ENV: "test",
      HOST: "127.0.0.1",
      PORT: String(address.port),
      LTM_BROKER_TLS_CERT_FILE: cert,
      LTM_BROKER_TLS_KEY_FILE: key,
      LTM_BROKER_TLS_CA_FILE: cert,
      LTM_BROKER_WORKLOAD_TOKEN_SHA256S: "a".repeat(64),
      LTM_BROKER_REDIS_URL: `redis://:fixture@127.0.0.1:${redisAddress.port}/0`, // secret-scan: allow-test-fixture
      LTM_WECHAT_APP_ID: "wx0123456789abcdef",
      LTM_WECHAT_APP_SECRET_FILE: secret,
      LTM_ENTERPRISE_IDP_URL: "https://identity.example.invalid",
      LTM_ENTERPRISE_IDP_TOKEN_FILE: secret,
      LTM_MEDIA_S3_BUCKET: "ltm-maintenance-fixture",
      LTM_MEDIA_S3_REGION: "us-east-1",
      LTM_MEDIA_S3_KMS_KEY_ID: "fixture-key",
      LTM_MEDIA_LIFECYCLE_MAINTENANCE_TENANT_IDS: "tenant-1,tenant-2",
      ...(process.env.NODE_V8_COVERAGE === undefined ? {} : { NODE_V8_COVERAGE: process.env.NODE_V8_COVERAGE }),
    },
  });
  const exited = once(child, "exit");
  let stopped = false;
  context.after(async () => {
    if (stopped) return;
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    await exited;
  });
  const started = Promise.withResolvers<void>();
  const maintenanceFailed = Promise.withResolvers<void>();
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
    stdout += chunk;
    if (stdout.includes('"event":"client_integration_broker.started"')) started.resolve();
  });
  child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
    stderr += chunk;
    if (stderr.includes('"event":"media_lifecycle.maintenance_failed"')) maintenanceFailed.resolve();
  });
  await Promise.race([
    Promise.all([started.promise, secondTenantFinished.promise]),
    exited.then(([code, signal]) => { throw new Error(`broker exited early (${code}, ${signal}): ${stderr}`); }),
  ]);
  assert.deepEqual(scans, ["0", "11", "7", "0", "5", "3"]);
  await maintenanceFailed.promise;
  assert.equal(stderr.match(/"event":"media_lifecycle\.maintenance_failed"/g)?.length, 1);

  const status = await new Promise<number | undefined>((resolve, reject) => {
    const request = get({ host: "127.0.0.1", port: address.port, path: "/health/live", ca: readFileSync(cert) }, response => {
      response.resume();
      response.once("end", () => resolve(response.statusCode));
      response.once("error", reject);
    });
    request.once("error", reject);
  });
  assert.equal(status, 200);
  assert.ok(child.pid);
  child.kill("SIGTERM");
  assert.deepEqual(await exited, [0, null]);
  stopped = true;
  console.log(JSON.stringify({ event: "scheduled_media_maintenance", child_pid: child.pid, exit_code: 0, scans, tls_health_status: status }));
});
