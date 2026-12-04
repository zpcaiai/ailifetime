#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash, randomUUID, X509Certificate } from "node:crypto";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { createInterface } from "node:readline/promises";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const modes = ["local", "ready", "ledger", "renew", "rotate", "callback"];
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const digest = value => createHash("sha256").update(value).digest("hex");
const startedAt = new Date().toISOString();
const runId = randomUUID();
const [mode, configPath, ...extra] = process.argv.slice(2);
let phase = "arguments";
const observations = {};

function requireCondition(value) {
  if (!value) throw new Error("acceptance condition failed");
}

async function privateFile(path, maxBytes) {
  requireCondition(typeof path === "string" && isAbsolute(path));
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    requireCondition(stat.isFile() && stat.uid === process.getuid() &&
      (stat.mode & 0o077) === 0 && stat.size > 0 && stat.size <= maxBytes);
    const buffer = Buffer.alloc(maxBytes + 1);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await file.read(buffer, length, buffer.length - length, null);
      if (!bytesRead) break;
      length += bytesRead;
    }
    requireCondition(length > 0 && length <= maxBytes);
    return buffer.subarray(0, length);
  } finally {
    await file.close();
  }
}

function origin(value) {
  const url = new URL(value);
  requireCondition(url.protocol === "https:" && url.href === url.origin + "/");
  return url.origin;
}

function local() {
  phase = "local-integration";
  const result = spawnSync(process.execPath, ["--test", "--test-reporter=tap",
    "test/elmpay-credentials.test.mjs", "test/elmpay-photo-payments.test.mjs", "test/elmpay-webhook.test.mjs"], {
    cwd: fileURLToPath(new URL(".", import.meta.url)), encoding: "utf8", timeout: 60_000,
    env: { PATH: process.env.PATH, APP_ENV: "test" },
  });
  const summary = Object.fromEntries(Array.from((result.stdout ?? "").matchAll(/^# (tests|pass|fail|skipped) (\d+)$/gm),
    ([, key, count]) => [key, Number(count)]));
  Object.assign(observations, { tests: summary.tests ?? 0, passed: summary.pass ?? 0,
    failed: summary.fail ?? 0, skipped: summary.skipped ?? 0 });
  requireCondition(result.status === 0 && summary.tests > 0 && summary.tests === summary.pass &&
    summary.fail === 0 && summary.skipped === 0);
}

async function checkStatus(url, expected, receiptField, options, redirect = "error") {
  const response = await fetch(url, { ...options, redirect, signal: AbortSignal.timeout(10_000) });
  observations[receiptField] = response.status;
  await response.body?.cancel();
  requireCondition(response.status === expected);
}

async function readiness() {
  phase = "readiness-config";
  const config = JSON.parse(await privateFile(configPath, 4096));
  requireCondition(config !== null && typeof config === "object" && !Array.isArray(config) &&
    Object.keys(config).length === 1 && Object.hasOwn(config, "productionApiOrigin"));
  const api = origin(config.productionApiOrigin);
  phase = "production-readiness";
  // Observe redirects as non-ready HTTP responses; never request their target.
  await checkStatus(api + "/health/ready", 200, "readinessStatus", { headers: { connection: "close" } }, "manual");
}

function readinessFailure(error) {
  if (observations.readinessStatus !== undefined) return "http_status";
  const categories = new Map([
    ["ECONNRESET", "connection_reset"], ["ECONNREFUSED", "connection_refused"],
    ["ENOTFOUND", "dns"], ["EAI_AGAIN", "dns"], ["ETIMEDOUT", "timeout"],
    ["UND_ERR_CONNECT_TIMEOUT", "timeout"], ["UND_ERR_HEADERS_TIMEOUT", "timeout"],
    ["DEPTH_ZERO_SELF_SIGNED_CERT", "tls_certificate"], ["SELF_SIGNED_CERT_IN_CHAIN", "tls_certificate"],
    ["UNABLE_TO_VERIFY_LEAF_SIGNATURE", "tls_certificate"], ["UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "tls_certificate"],
    ["CERT_HAS_EXPIRED", "tls_certificate"], ["ERR_TLS_CERT_ALTNAME_INVALID", "tls_certificate"],
  ]);
  for (let depth = 0; depth < 4 && error; depth++, error = error.cause) {
    if (error.name === "TimeoutError" || error.name === "AbortError") return "timeout";
    const category = categories.get(error.code);
    if (category !== undefined) return category;
  }
  return "transport";
}

function signedHeaders(value, eventId) {
  requireCondition(value && value["x-elmpay-event-id"] === eventId &&
    value["x-elmpay-event-type"] === "payment_intent.captured");
  const timestamp = value["x-elmpay-timestamp"];
  const signature = value["x-elmpay-signature"];
  const keyId = value["x-elmpay-key-id"];
  requireCondition(typeof timestamp === "string" && /^\d{1,12}$/.test(timestamp) &&
    Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) <= 300 &&
    typeof signature === "string" && /^t=\d{1,12},v1=[A-Za-z0-9_-]{43}$/.test(signature) &&
    signature.startsWith("t=" + timestamp + ",") &&
    typeof keyId === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(keyId));
  return { "content-type": "application/json", "x-elmpay-event-id": eventId,
    "x-elmpay-event-type": "payment_intent.captured", "x-elmpay-key-id": keyId,
    "x-elmpay-timestamp": timestamp, "x-elmpay-signature": signature };
}

export async function observeCallbackOutbox(client, tenantId, checkoutId, amountMinor) {
  await client.query("BEGIN READ ONLY");
  try {
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    const purchase = await client.query(
      "SELECT data FROM ltm.records WHERE tenant_id=$1 AND collection='commerce.photo-purchases' AND id=$2 AND deleted_at IS NULL",
      [tenantId, checkoutId]);
    const scope = purchase.rows[0]?.data.scope;
    requireCondition(purchase.rows.length === 1 && scope?.amountMinor === amountMinor && scope.currency === "CNY");
    const expected = scope.sku === "wardrobe-series" ? scope.styleIds?.length : 1;
    requireCondition(Number.isSafeInteger(expected) && expected > 0 && expected <= 256);
    const bindings = await client.query(
      "SELECT id FROM ltm.records WHERE tenant_id=$1 AND collection='commerce.photo-command-bindings' AND data->>'purchaseId'=$2 AND data->>'kind'='photo_command_binding.v1' AND data->>'commandId'=id AND deleted_at IS NULL ORDER BY id LIMIT 257",
      [tenantId, checkoutId]);
    const commandIds = bindings.rows.map(row => row.id);
    requireCondition(commandIds.length === expected);
    const outbox = await client.query(
      "SELECT id,aggregate_id FROM ltm.outbox WHERE tenant_id=$1 AND aggregate_id=ANY($2::text[]) AND event_type='external_command.requested' ORDER BY aggregate_id,id LIMIT $3",
      [tenantId, commandIds, expected + 1]);
    return { commandIds, outbox: outbox.rows };
  } finally {
    await client.query("ROLLBACK");
  }
}

export function assertCallbackOutbox(current, previous) {
  requireCondition(JSON.stringify(current.commandIds) === JSON.stringify(previous.commandIds) &&
    current.commandIds.length > 0 && current.outbox.length === current.commandIds.length &&
    new Set(current.outbox.map(row => row.aggregate_id)).size === current.commandIds.length &&
    current.outbox.every(row => current.commandIds.includes(row.aggregate_id)));
  if (previous.outbox.length > 0) {
    requireCondition(JSON.stringify(current.outbox) === JSON.stringify(previous.outbox));
  }
}

async function callback(config, api, observeLedger) {
  phase = "callback-approval";
  const replay = config.callback;
  const { checkoutId, orderId, amountMinor } = config.intent;
  requireCondition(replay?.approvedForThisOrder === true && /^photo-[a-f0-9]{64}$/.test(checkoutId) &&
    uuid.test(replay.eventId) && /^[A-Za-z0-9._:-]{1,128}$/.test(replay.tenantId ?? ""));
  const body = await privateFile(replay.bodyFile, 65_536);
  const event = JSON.parse(body);
  const project = config.environment.LTM_ELMPAY_PROJECT_ID;
  requireCondition(event.event_id === replay.eventId && event.event_name === "payment_intent.captured" &&
    event.event_version === 1 && event.aggregate_type === "payment_intent" && event.aggregate_id === orderId &&
    event.project_id === project && event.payload?.payment_intent_id === orderId &&
    event.payload.project_id === project && event.payload.business_order_digest === digest(checkoutId) &&
    event.payload.amount_minor === amountMinor && event.payload.currency === "CNY");
  const delivery = await Promise.all([replay.firstHeadersFile, replay.repeatHeadersFile].map(async path =>
    signedHeaders(JSON.parse(await privateFile(path, 8192)), event.event_id)));
  const database = new URL((await privateFile(replay.readonlyDatabaseUrlFile, 4096)).toString().trim());
  requireCondition(["postgres:", "postgresql:"].includes(database.protocol) && database.search === "" && !database.hash);
  const { Client } = (await import("pg")).default;
  const client = new Client({ connectionString: database.href, ssl: { rejectUnauthorized: true },
    connectionTimeoutMillis: 5000, statement_timeout: 5000, query_timeout: 6000 });
  phase = "callback-ledger";
  requireCondition((await observeLedger()).paid);
  phase = "callback-outbox-baseline";
  await client.connect();
  const outbox = () => observeCallbackOutbox(client, replay.tenantId, checkoutId, amountMinor);
  try {
    const baseline = await outbox();
    observations.expectedCommands = baseline.commandIds.length;
    observations.before = baseline.outbox.length;
    requireCondition(observations.before === 0);
    const url = api + "/v1/webhooks/elmpay";
    phase = "callback-first-delivery";
    await checkStatus(url, 204, "firstStatus", { method: "POST", body, headers: delivery[0] });
    const first = await outbox();
    observations.afterFirst = first.outbox.length;
    assertCallbackOutbox(first, baseline);
    phase = "callback-repeat-delivery";
    await checkStatus(url, 204, "repeatStatus", { method: "POST", body, headers: delivery[1] });
    const repeated = await outbox();
    observations.afterRepeat = repeated.outbox.length;
    assertCallbackOutbox(repeated, first);
    observations.sameOutboxRecord = true;
  } finally {
    await client.end();
  }
}

async function formal() {
  phase = "formal-config";
  const config = JSON.parse(await privateFile(configPath, 32_768));
  const environment = config.environment;
  const intent = config.intent;
  requireCondition(config.productionChangeApproved === true &&
    uuid.test(intent?.orderId) && typeof intent.checkoutId === "string" && intent.checkoutId.length > 0 &&
    Number.isSafeInteger(intent.amountMinor) && intent.amountMinor > 0);
  for (const field of ["API_ORIGIN", "CHECKOUT_ORIGIN", "PROJECT_ID", "RETURN_ROUTE_ID", "TOKEN_ENDPOINT",
    "TOKEN_CLIENT_ID", "TOKEN_ISSUER", "TOKEN_AUDIENCE", "CREDENTIALS_SECRET_ARN", "CREDENTIALS_ROLE_ARN"]) {
    requireCondition(typeof environment?.["LTM_ELMPAY_" + field] === "string" && environment["LTM_ELMPAY_" + field].length > 0);
  }
  // Do not allow environment/profile endpoints to intercept AWS credential requests.
  process.env.AWS_IGNORE_CONFIGURED_ENDPOINT_URLS = "true";
  phase = "production-readiness";
  const api = origin(config.productionApiOrigin);
  await checkStatus(api + "/health/ready", 200, "readinessStatus");
  phase = "managed-credentials";
  const { configureVercelElmPayCredentials } = await import("./dist/vercel-elmpay-credentials.js");
  const { ElmPayPhotoPayments } = await import("./dist/elmpay-photo-payments.js");
  const { decodeJwt } = await import("jose");
  let oidcToken;
  const managed = configureVercelElmPayCredentials(environment, () => oidcToken);
  let snapshot;
  const payments = new ElmPayPhotoPayments({
    apiOrigin: environment.LTM_ELMPAY_API_ORIGIN, checkoutOrigin: environment.LTM_ELMPAY_CHECKOUT_ORIGIN,
    projectId: environment.LTM_ELMPAY_PROJECT_ID, returnRouteId: environment.LTM_ELMPAY_RETURN_ROUTE_ID,
    loadCredentials: async () => {
      oidcToken = (await privateFile(config.productionOidcFile, 16_384)).toString().trim();
      const identity = decodeJwt(oidcToken);
      requireCondition(identity.sub === "owner:zpchoney-6160s-projects:project:ailifetime-private-api:environment:production" &&
        identity.iss === "https://oidc.vercel.com/zpchoney-6160s-projects" &&
        identity.aud === "https://vercel.com/zpchoney-6160s-projects");
      const credentials = await managed.load();
      const certificate = new X509Certificate(credentials.cert);
      const claims = decodeJwt(credentials.token);
      snapshot = { fingerprint: digest(certificate.raw), tokenDigest: digest(credentials.token),
        exp: claims.exp, ttl: claims.exp - claims.iat };
      return credentials;
    },
  });
  async function observeLedger() {
    const payment = await payments.getPayment({}, intent);
    return { ...snapshot, paid: payment.state === "paid" };
  }
  try {
    if (mode === "callback") return await callback(config, api, observeLedger);
    phase = "ledger";
    const first = await observeLedger();
    observations.ledgerReads = 1;
    observations.initialTokenTtlSeconds = first.ttl;
    if (mode === "ledger") return;
    if (mode === "renew") {
      phase = "token-renewal";
      await sleep(Math.max(0, (first.exp - 15) * 1000 - Date.now() + 100));
    } else {
      phase = "certificate-rotation";
      requireCondition(/^[a-f0-9]{64}$/.test(config.expectedNewCertificateSha256 ?? "") &&
        config.expectedNewCertificateSha256 !== first.fingerprint && process.stdin.isTTY);
      const input = createInterface({ input: process.stdin, output: process.stderr });
      try {
        await input.question("Publish the approved AWSCURRENT version, then press Enter. ", { signal: AbortSignal.timeout(300_000) });
      } finally {
        input.close();
      }
    }
    const second = await observeLedger();
    observations.ledgerReads = 2;
    requireCondition(first.tokenDigest !== second.tokenDigest);
    if (mode === "renew") {
      requireCondition(first.fingerprint === second.fingerprint && second.exp > first.exp);
    } else {
      requireCondition(second.fingerprint === config.expectedNewCertificateSha256);
    }
    observations.newToken = true;
    observations.certificateChanged = first.fingerprint !== second.fingerprint;
    observations.finalTokenTtlSeconds = second.ttl;
  } finally {
    managed.close();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (mode === "--help" && !configPath) {
    process.stdout.write("Usage: node services/api/elmpay-acceptance.mjs local | {ready|ledger|renew|rotate|callback} PRIVATE_CONFIG.json\n");
  } else {
    let status = "FAIL";
    try {
      requireCondition(modes.includes(mode) && extra.length === 0 && Boolean(configPath) === (mode !== "local"));
      if (mode === "local") local();
      else if (mode === "ready") await readiness();
      else await formal();
      status = "PASS";
    } catch (error) {
      if (mode === "ready" && phase === "production-readiness") {
        observations.failureCategory = readinessFailure(error);
      }
      process.exitCode = 1;
    }
    // Do not serialize errors, order data, JWT claims, endpoint URLs, or secret references.
    process.stdout.write(JSON.stringify({ schema: "ltm.elmpay.acceptance.v1", runId, startedAt,
      finishedAt: new Date().toISOString(), pid: process.pid, mode: modes.includes(mode) ? mode : null,
      ...(mode === "ready" ? { scope: "READ_ONLY_HTTPS_READINESS", formalOperations: "NOT_RUN" } : {}),
      phase, status, observations }) + "\n");
  }
}
