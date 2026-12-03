import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const script = fileURLToPath(new URL("../elmpay-acceptance.mjs", import.meta.url));

test("ElmPay acceptance rejects unsafe inputs and keeps formal modes behind HTTPS readiness", async t => {
  const dir = await mkdtemp(join(tmpdir(), "elmpay-acceptance-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const certPath = join(dir, "cert.pem");
  const keyPath = join(dir, "key.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-out", certPath, "-keyout", keyPath],
  { stdio: "ignore" });
  const requests = [];
  const marker = "PRIVATE-ORDER-OR-CREDENTIAL-TEST-MARKER";
  const server = createServer({ cert: await readFile(certPath), key: await readFile(keyPath) }, (request, response) => {
    requests.push([request.method, request.url, request.headers.authorization]);
    response.writeHead(503).end(marker);
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const configPath = join(dir, marker + ".json");
  const environment = Object.fromEntries(["API_ORIGIN", "CHECKOUT_ORIGIN", "PROJECT_ID", "RETURN_ROUTE_ID",
    "TOKEN_ENDPOINT", "TOKEN_CLIENT_ID", "TOKEN_ISSUER", "TOKEN_AUDIENCE", "CREDENTIALS_SECRET_ARN", "CREDENTIALS_ROLE_ARN"]
    .map(name => ["LTM_ELMPAY_" + name, marker]));
  await writeFile(configPath, JSON.stringify({ productionChangeApproved: true, environment,
    productionApiOrigin: "https://127.0.0.1:" + server.address().port,
    intent: { orderId: "22222222-2222-4222-8222-222222222222", checkoutId: marker, amountMinor: 1990 },
    productionOidcFile: join(dir, "never-read") }), { mode: 0o600 });
  async function fails(mode, phase, observations, path = configPath) {
    await assert.rejects(run(process.execPath, [script, mode, path], {
      cwd: dir,
      env: { PATH: process.env.PATH, NODE_EXTRA_CA_CERTS: certPath }, timeout: 5000,
    }), error => {
      assert.equal(error.code, 1);
      assert.equal(error.stderr, "");
      assert.ok(!error.stdout.includes(marker));
      const receipt = JSON.parse(error.stdout);
      assert.equal(receipt.status, "FAIL");
      assert.equal(receipt.phase, phase);
      assert.deepEqual(receipt.observations, observations);
      return true;
    });
  }
  await chmod(configPath, 0o644);
  await fails("ledger", "formal-config", {});
  assert.equal(requests.length, 0);
  await chmod(configPath, 0o600);
  await fails("ledger", "formal-config", {}, marker + ".json");
  assert.equal(requests.length, 0);
  for (const mode of ["ledger", "renew", "rotate", "callback"]) {
    await fails(mode, "production-readiness", { readinessStatus: 503 });
  }
  assert.deepEqual(requests, Array.from({ length: 4 }, () => ["GET", "/health/ready", undefined]));
});
