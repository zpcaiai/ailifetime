import assert from "node:assert/strict";
import { once } from "node:events";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { S3Client } from "@aws-sdk/client-s3";
import {
  AwsS3MultipartObjectStore,
  HttpsEnterpriseIdentityProvider,
  OfficialWechatCodeExchange,
  RedisBrokerStore,
} from "./adapters.js";
import { BrokerError, RotatingSecretFile, sha256, type JsonValue, type MediaAssetRecord } from "./contracts.js";

function secretFixture(context: TestContext, value: string): string {
  const directory = mkdtempSync(join(tmpdir(), "ltm-client-broker-secret-"));
  context.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, "secret");
  writeFileSync(path, `${value}\n`, { mode: 0o400 });
  chmodSync(path, 0o400);
  return path;
}

test("official WeChat adapter calls only jscode2session and returns a one-way session-key binding", async (context) => {
  const appSecret = "wechat-app-secret-value-123456789";
  const sessionKey = "wechat-session-key-value-123456789";
  const secretPath = secretFixture(context, appSecret);
  let observedUrl: URL | undefined;
  const transport = (async (input: string | URL | Request) => {
    observedUrl = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    return new Response(JSON.stringify({ openid: "openid-verified", unionid: "unionid-verified", session_key: sessionKey }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
  const exchange = new OfficialWechatCodeExchange(
    "wx0123456789abcdef",
    new RotatingSecretFile(secretPath, 16, 512),
    transport,
    1_000,
    () => new Date("2026-08-24T08:00:00.000Z"),
  );
  const identity = await exchange.exchange("one-time-jscode");
  assert.equal(observedUrl?.origin, "https://api.weixin.qq.com");
  assert.equal(observedUrl?.pathname, "/sns/jscode2session");
  assert.equal(observedUrl?.searchParams.get("appid"), "wx0123456789abcdef");
  assert.equal(observedUrl?.searchParams.get("secret"), appSecret);
  assert.equal(observedUrl?.searchParams.get("js_code"), "one-time-jscode");
  assert.equal(observedUrl?.searchParams.get("grant_type"), "authorization_code");
  assert.equal(identity.sessionKeySha256, sha256(sessionKey));
  assert.equal(JSON.stringify(identity).includes(sessionKey), false);
  assert.equal(identity.verifiedAt, "2026-08-24T08:00:00.000Z");
  assert.equal(await exchange.readiness(), true);
});

test("enterprise IdP receives verified identity and remains the sole session and revocation authority", async (context) => {
  const credential = "enterprise-idp-workload-token-123456789";
  const credentialPath = secretFixture(context, credential);
  const session = {
    accessToken: "enterprise-issued-session-token-123456789",
    expiresAt: new Date(Date.now() + 60 * 60_000).toISOString(),
    tenantId: "enterprise-tenant",
    actorId: "enterprise-actor",
    roles: ["consumer"] as const,
    purpose: "client_session",
  };
  const requests: Array<{ url: URL; init?: RequestInit }> = [];
  const transport = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    requests.push({ url, ...(init === undefined ? {} : { init }) });
    if (url.pathname === "/health/ready") return new Response(JSON.stringify({ ready: true }), { status: 200 });
    if (url.pathname.endsWith("/revoke")) return new Response(null, { status: 204 });
    return new Response(JSON.stringify({ session }), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  const idp = new HttpsEnterpriseIdentityProvider(
    "https://identity.example.com",
    new RotatingSecretFile(credentialPath),
    transport,
    1_000,
  );
  const identity = {
    appId: "wx0123456789abcdef",
    openId: "openid-verified",
    sessionKeySha256: sha256("server-only-session-key"),
    verifiedAt: new Date().toISOString(),
  };
  assert.deepEqual(await idp.createSession({
    identity,
    consentVersion: "privacy-v3",
    clientRequestId: "client-request-1",
    idempotencyKey: "idp-create-key",
    requestId: "request-1",
  }), session);
  assert.deepEqual(await idp.refreshSession({
    accessToken: session.accessToken,
    idempotencyKey: "idp-refresh-key",
    requestId: "request-2",
  }), session);
  await idp.revokeSession({ accessToken: session.accessToken, idempotencyKey: "idp-revoke-key", requestId: "request-3" });
  assert.equal(await idp.readiness(), true);
  const create = requests.find((request) => request.url.pathname === "/v1/wechat/sessions");
  assert.ok(create);
  assert.equal(new Headers(create.init?.headers).get("authorization"), `Bearer ${credential}`);
  assert.equal(new Headers(create.init?.headers).get("idempotency-key"), "idp-create-key");
  assert.deepEqual(JSON.parse(String(create.init?.body)), {
    verifiedWechatIdentity: identity,
    consentVersion: "privacy-v3",
    clientRequestId: "client-request-1",
  });
  const refresh = requests.find((request) => request.url.pathname.endsWith("/refresh"));
  assert.equal(new Headers(refresh?.init?.headers).get("x-ltm-subject-token"), session.accessToken);
});

test("unsafe secret projections fail closed", (context) => {
  const path = secretFixture(context, "secret-projection-value-123456789");
  chmodSync(path, 0o666);
  const secret = new RotatingSecretFile(path);
  assert.equal(secret.ready(), false);
  assert.throws(() => secret.read(), (error: unknown) => error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE");
});

class FakeRedis {
  readonly values = new Map<string, string>();
  readonly setOptions = new Map<string, { readonly expiration?: { readonly type: "PX"; readonly value: number }; readonly condition?: "NX" } | undefined>();
  isReady = true;
  lastCompletedTtl = 0;

  get(key: string): Promise<string | null> { return Promise.resolve(this.values.get(key) ?? null); }
  set(key: string, value: string, options?: { readonly expiration?: { readonly type: "PX"; readonly value: number }; readonly condition?: "NX" }): Promise<string | null> {
    if (options?.condition === "NX" && this.values.has(key)) return Promise.resolve(null);
    this.values.set(key, value);
    this.setOptions.set(key, options);
    return Promise.resolve("OK");
  }
  del(key: string): Promise<number> { return Promise.resolve(this.values.delete(key) ? 1 : 0); }
  scan(cursor: string, options: { readonly MATCH: string; readonly COUNT: number }): Promise<{
    readonly cursor: string;
    readonly keys: readonly string[];
  }> {
    const prefix = options.MATCH.endsWith("*") ? options.MATCH.slice(0, -1) : options.MATCH;
    const keys = [...this.values.keys()].filter((key) => key.startsWith(prefix)).sort();
    const start = Number(cursor);
    const page = keys.slice(start, start + options.COUNT);
    const next = start + page.length;
    return Promise.resolve({ cursor: next < keys.length ? String(next) : "0", keys: page });
  }
  eval(script: string, options: { readonly keys: readonly string[]; readonly arguments: readonly string[] }): Promise<unknown> {
    const key = options.keys[0] ?? "";
    const current = this.values.get(key);
    if (script.includes("tonumber(value.version)")) {
      if (current === undefined || JSON.parse(current).version !== Number(options.arguments[0])) return Promise.resolve(0);
      this.values.set(key, options.arguments[1] ?? "");
      return Promise.resolve(1);
    }
    if (script.includes("PEXPIRE")) return Promise.resolve(current === options.arguments[0] ? 1 : 0);
    if (script.includes("ARGV[3]")) {
      if (current === undefined || JSON.parse(current).leaseId !== options.arguments[0]) return Promise.resolve(0);
      this.values.set(key, options.arguments[1] ?? "");
      this.lastCompletedTtl = Number(options.arguments[2]);
      return Promise.resolve(1);
    }
    if (current === undefined) return Promise.resolve(0);
    const parsed = current.startsWith("{") ? JSON.parse(current) as { leaseId?: string; state?: string } : undefined;
    const matches = parsed === undefined ? current === options.arguments[0] : parsed.leaseId === options.arguments[0];
    if (!matches) return Promise.resolve(0);
    this.values.delete(key);
    return Promise.resolve(1);
  }
  ping(): Promise<string> { return Promise.resolve("PONG"); }
  close(): Promise<void> { return Promise.resolve(); }
}

test("Redis idempotency applies per-operation result TTL and rejects key rebinding", async () => {
  const redis = new FakeRedis();
  const store = new RedisBrokerStore(redis as never);
  let calls = 0;
  const work = async (): Promise<JsonValue> => { calls += 1; return { session: { accessToken: "credential" } }; };
  const fingerprint = sha256("request-a");
  const first = await store.execute("wechat-session.create", "key-a", fingerprint, work, { completedTtlMs: 12_345 });
  const replay = await store.execute("wechat-session.create", "key-a", fingerprint, work, { completedTtlMs: 12_345 });
  assert.deepEqual(replay, first);
  assert.equal(calls, 1);
  assert.equal(redis.lastCompletedTtl, 12_345);
  await assert.rejects(
    store.execute("wechat-session.create", "key-a", sha256("request-b"), work),
    (error: unknown) => error instanceof BrokerError && error.code === "IDEMPOTENCY_CONFLICT",
  );
});

test("Redis upload work fails closed if its owner-token lease disappears", async () => {
  const redis = new FakeRedis();
  const store = new RedisBrokerStore(redis as never, "ltm:test:broker", 5);
  await assert.rejects(
    store.withUploadLease("upload-lease-test", async () => {
      redis.values.clear();
      await new Promise((resolve) => setTimeout(resolve, 25));
      return "must-not-succeed";
    }),
    (error: unknown) => error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE",
  );
});

function availableMediaAsset(mediaReference = "media-durable-1"): MediaAssetRecord {
  const sourceSha256 = sha256("source");
  const canonicalSha256 = sha256("canonical");
  const now = "2026-08-24T08:00:00.000Z";
  return {
    schemaVersion: "ltm.media-asset.v1",
    mediaReference,
    uploadId: "upload-durable-1",
    tenantId: "tenant-1",
    ownerActorId: "actor-1",
    ownerPrincipalSha256: sha256("principal"),
    objectKey: "media/v1/tenant-1/canonical.jpeg",
    sourceSha256,
    canonicalSha256,
    lineageSha256: sha256(`ltm-media-lineage-v1\n${sourceSha256}\n${canonicalSha256}\n`),
    byteLength: 1_024,
    width: 64,
    height: 48,
    metadataStripped: true,
    safetyEvidence: {
      version: "ltm.media-safety-evidence.v2",
      requestNonce: "scan_nonce_durable_1",
      evidenceId: "scan-durable-1",
      provider: "scanner-1",
      tenantId: "tenant-1",
      actorId: "actor-1",
      mediaReference,
      canonicalSha256,
      malwareState: "clean",
      contentPolicyState: "allowed",
      faceCount: 1,
      faceSubjectReferences: ["face-1"],
      assessedAt: now,
    },
    state: "available",
    version: 1,
    createdAt: now,
    updatedAt: now,
  };
}

test("Redis media asset registry is non-expiring and preserves a durable deletion tombstone", async () => {
  const redis = new FakeRedis();
  const prefix = "ltm:test:durable-assets";
  const store = new RedisBrokerStore(redis as never, prefix);
  const asset = availableMediaAsset();
  assert.deepEqual(await store.createAvailableAsset(asset), asset);
  const assetKey = `${prefix}:asset:${sha256(asset.mediaReference)}`;
  assert.deepEqual(redis.setOptions.get(assetKey), { condition: "NX" });
  assert.equal(redis.setOptions.get(assetKey)?.expiration, undefined);
  const pending: MediaAssetRecord = {
    ...asset,
    state: "deletion_pending",
    version: 2,
    deletion: {
      deletionRequestId: "delete-durable-1",
      auditId: "audit-durable-1",
      requestedByActorId: "admin-1",
      reason: "retention expired",
      requestedAt: asset.createdAt,
    },
  };
  assert.equal(await store.compareAndSwapAsset(asset.mediaReference, 1, pending), true);
  assert.deepEqual(await store.getAsset(asset.mediaReference), pending);
  assert.equal(redis.values.has(assetKey), true);
});

test("B05 Redis cursor rejects an out-of-range request without contacting Redis", async () => {
  const redis = new FakeRedis();
  const store = new RedisBrokerStore(redis as never);
  const requested: string[] = [];
  redis.scan = async (cursor) => {
    requested.push(cursor);
    return { cursor: "0", keys: [] };
  };
  for (const cursor of ["18446744073709551616", "99999999999999999999999999999999", "-1", "1\n"]) {
    await assert.rejects(store.listAssets({ limit: 1, cursor }), { code: "VALIDATION_FAILED", status: 400 });
  }
  assert.deepEqual(requested, []);
});

test("B05 Redis cursor preserves full unsigned range and accepts zero-padded requests", async () => {
  const redis = new FakeRedis();
  const store = new RedisBrokerStore(redis as never);
  const maximum = "18446744073709551615";
  const requested: string[] = [];
  redis.scan = async (cursor) => {
    requested.push(cursor);
    return { cursor: cursor === "0" ? maximum : "0", keys: [] };
  };
  const first = await store.listAssets({ limit: 1, cursor: "0000" });
  assert.deepEqual(first, { assets: [], cursor: maximum });
  assert.deepEqual(await store.listAssets({ limit: 1, cursor: first.cursor }), { assets: [] });
  assert.deepEqual(requested, ["0", maximum]);
});

test("B05 Redis cursor rejects malformed provider cursors before reading or buffering assets", async () => {
  const redis = new FakeRedis();
  const prefix = "ltm:test:scan-cursor-response";
  const store = new RedisBrokerStore(redis as never, prefix);
  for (const id of ["first", "second"]) await store.createAvailableAsset(availableMediaAsset(`media-${id}`));
  const keys = [...redis.values.keys()];
  const reads: string[] = [];
  const get = redis.get.bind(redis);
  redis.get = async (key) => { reads.push(key); return get(key); };
  for (const cursor of ["18446744073709551616", "00", "3\n", "-1"]) {
    redis.scan = async () => ({ cursor, keys });
    await assert.rejects(store.listAssets({ limit: 1 }), {
      code: "DEPENDENCY_UNAVAILABLE", message: "Redis media asset inventory response is invalid", retryable: false,
    });
    assert.deepEqual(reads, []);
    assert.deepEqual([...redis.values.keys()], keys);
  }
});

test("B05 Redis asset inventory resumes an oversized SCAN reply within the page limit", async () => {
  const redis = new FakeRedis();
  const prefix = "ltm:test:scan-continuation";
  const store = new RedisBrokerStore(redis as never, prefix);
  const otherWorker = new RedisBrokerStore(redis as never, prefix);
  const assets = ["first", "second", "third", "fourth"].map((id) => availableMediaAsset(`media-${id}`));
  for (const asset of assets) await store.createAvailableAsset(asset);
  const keys = assets.map((asset) => `${prefix}:asset:${sha256(asset.mediaReference)}`);
  const requests: Array<[string, number]> = [];
  redis.scan = async (cursor, options) => {
    requests.push([cursor, options.COUNT]);
    assert.equal(options.MATCH, `${prefix}:asset:*`);
    return cursor === "0"
      ? { cursor: "47", keys: keys.slice(0, 3) }
      : { cursor: "0", keys: keys.slice(3) };
  };

  const first = await store.listAssets({ limit: 1 });
  assert.deepEqual(first.assets, assets.slice(0, 1));
  assert.ok(first.cursor && first.cursor.length <= 32);
  const second = await otherWorker.listAssets({ limit: 1, cursor: first.cursor });
  assert.deepEqual(second.assets, assets.slice(1, 2));
  assert.ok(second.cursor && second.cursor !== first.cursor);
  assert.deepEqual(await store.listAssets({ limit: 1, cursor: first.cursor }), second);
  const third = await store.listAssets({ limit: 1, cursor: second.cursor });
  assert.deepEqual(third, { assets: assets.slice(2, 3), cursor: "47" });
  assert.deepEqual(requests, [["0", 1]]);
  assert.deepEqual(await store.listAssets({ limit: 1, cursor: third.cursor }), { assets: assets.slice(3) });
  assert.deepEqual(requests, [["0", 1], ["47", 1]]);
});

test("B05 Redis asset inventory drains a terminal SCAN reply and rejects lost continuation state", async () => {
  const redis = new FakeRedis();
  const prefix = "ltm:test:scan-terminal";
  const store = new RedisBrokerStore(redis as never, prefix);
  const assets = ["first", "second", "third"].map((id) => availableMediaAsset(`media-${id}`));
  for (const asset of assets) await store.createAvailableAsset(asset);
  const keys = [...redis.values.keys()];
  redis.scan = async () => ({ cursor: "0", keys });

  const first = await store.listAssets({ limit: 1 });
  assert.ok(first.cursor);
  const [continuationKey] = [...redis.values.keys()].filter((key) => !keys.includes(key));
  assert.ok(continuationKey);
  assert.equal(redis.setOptions.get(continuationKey)?.expiration?.type, "PX");
  assert.ok((redis.setOptions.get(continuationKey)?.expiration?.value ?? 0) > 0);
  const missingKey = keys[1];
  assert.ok(missingKey);
  await redis.del(missingKey);
  assert.deepEqual(await store.listAssets({ limit: 2, cursor: first.cursor }), { assets: assets.slice(2) });
  await assert.rejects(store.listAssets({ limit: 2, cursor: first.cursor.replace(/\.1$/, ".3") }), {
    code: "VALIDATION_FAILED",
  });
  const continuation = redis.values.get(continuationKey);
  assert.ok(continuation);
  redis.values.set(continuationKey, JSON.stringify({ cursor: "12", keys: [] }));
  await assert.rejects(store.listAssets({ limit: 2, cursor: first.cursor }), {
    code: "DEPENDENCY_UNAVAILABLE", retryable: false,
  });
  await redis.del(continuationKey);
  await assert.rejects(store.listAssets({ limit: 2, cursor: first.cursor }), {
    code: "DEPENDENCY_UNAVAILABLE", retryable: false,
  });
});

test("B05 Redis asset inventory validates all SCAN keys before reading or buffering an overflow", async () => {
  const redis = new FakeRedis();
  const prefix = "ltm:test:scan-overflow-boundary";
  const store = new RedisBrokerStore(redis as never, prefix);
  const asset = availableMediaAsset();
  await store.createAvailableAsset(asset);
  const key = `${prefix}:asset:${sha256(asset.mediaReference)}`;
  redis.scan = async () => ({ cursor: "0", keys: [key, `foreign:asset:${sha256("foreign")}`] });
  const reads: string[] = [];
  const get = redis.get.bind(redis);
  redis.get = async (requested) => { reads.push(requested); return get(requested); };
  await assert.rejects(store.listAssets({ limit: 1 }), {
    code: "DEPENDENCY_UNAVAILABLE", message: "Redis media asset inventory key is invalid", retryable: false,
  });
  assert.deepEqual(reads, []);
  assert.deepEqual([...redis.values.keys()], [key]);
  redis.scan = async () => ({ cursor: "0", keys: Array<string>(10_001).fill(key) });
  await assert.rejects(store.listAssets({ limit: 1 }), {
    code: "DEPENDENCY_UNAVAILABLE", message: "Redis media asset inventory response is invalid", retryable: false,
  });
  assert.deepEqual(reads, []);
});

test("B05 Redis asset inventory never acknowledges an overflow whose continuation was not stored", async () => {
  const redis = new FakeRedis();
  const prefix = "ltm:test:scan-write-failure";
  const store = new RedisBrokerStore(redis as never, prefix);
  for (const id of ["first", "second"]) await store.createAvailableAsset(availableMediaAsset(`media-${id}`));
  const keys = [...redis.values.keys()];
  redis.scan = async () => ({ cursor: "0", keys });
  const set = redis.set.bind(redis);
  redis.set = async () => null;
  await assert.rejects(store.listAssets({ limit: 1 }), {
    code: "DEPENDENCY_UNAVAILABLE", message: "Redis media asset inventory is unavailable", retryable: true,
  });
  assert.deepEqual([...redis.values.keys()], keys);
  redis.set = set;
  assert.ok((await store.listAssets({ limit: 1 })).cursor);
});

test("B05 Redis asset registry requires the exact storage key for each asset", async (context) => {
  const asset = availableMediaAsset();
  const prefix = "ltm:test:asset-binding";
  const correctKey = `${prefix}:asset:${sha256(asset.mediaReference)}`;
  const wrongReference = "media-wrong-reference";
  const wrongKey = `${prefix}:asset:${sha256(wrongReference)}`;
  const encoded = JSON.stringify(asset);
  const bindingError = { code: "DEPENDENCY_UNAVAILABLE", message: "stored media asset key binding is invalid", retryable: false };

  await context.test("direct lookup rejects a valid record under a different reference", async () => {
    const redis = new FakeRedis();
    redis.values.set(wrongKey, encoded);
    const store = new RedisBrokerStore(redis as never, prefix);
    await assert.rejects(store.getAsset(wrongReference), bindingError);
  });

  await context.test("inventory rejects a record returned under the wrong digest", async () => {
    const redis = new FakeRedis();
    redis.values.set(wrongKey, encoded);
    const store = new RedisBrokerStore(redis as never, prefix);
    await assert.rejects(store.listAssets({ limit: 4 }), bindingError);
  });

  for (const [label, key] of [
    ["foreign namespace", `ltm:other:test:asset:${sha256(asset.mediaReference)}`],
    ["malformed digest", `${prefix}:asset:not-a-hash`],
  ] as const) {
    await context.test(label, async () => {
      const redis = new FakeRedis();
      redis.values.set(key, encoded);
      const reads: string[] = [];
      const get = redis.get.bind(redis);
      redis.get = async (requested) => { reads.push(requested); return get(requested); };
      redis.scan = async () => ({ cursor: "0", keys: [key] });
      const store = new RedisBrokerStore(redis as never, prefix);
      const outcome = await store.listAssets({ limit: 4 }).catch((error: unknown) => error);
      assert.deepEqual(reads, []);
      assert.ok(outcome instanceof BrokerError);
      assert.equal(outcome.code, "DEPENDENCY_UNAVAILABLE");
      assert.equal(outcome.message, "Redis media asset inventory key is invalid");
      assert.equal(outcome.retryable, false);
    });
  }

  await context.test("valid v1 records and missing keys remain supported", async () => {
    const redis = new FakeRedis();
    redis.values.set(correctKey, encoded);
    redis.scan = async () => ({ cursor: "7", keys: [wrongKey, correctKey] });
    const store = new RedisBrokerStore(redis as never, prefix);
    assert.deepEqual(await store.getAsset(asset.mediaReference), asset);
    assert.equal(await store.getAsset(wrongReference), undefined);
    assert.deepEqual(await store.listAssets({ limit: 4 }), { assets: [asset], cursor: "7" });
  });

  await context.test("decode failures and Redis outages retain their distinct errors", async () => {
    const redis = new FakeRedis();
    redis.values.set(correctKey, "{");
    const store = new RedisBrokerStore(redis as never, prefix);
    await assert.rejects(store.getAsset(asset.mediaReference), {
      code: "DEPENDENCY_UNAVAILABLE", message: "stored media asset is invalid", retryable: false,
    });
    redis.get = async () => { throw new Error("test Redis connection unavailable"); };
    await assert.rejects(store.getAsset(asset.mediaReference), {
      code: "DEPENDENCY_UNAVAILABLE", message: "Redis media asset registry is unavailable", retryable: true,
    });
  });
});

class FakeS3 {
  readonly commands: Array<{ readonly name: string; readonly input: Record<string, unknown> }> = [];
  async send(command: { readonly constructor: { readonly name: string }; readonly input: Record<string, unknown> }): Promise<Record<string, unknown>> {
    const name = command.constructor.name;
    this.commands.push({ name, input: command.input });
    if (name === "CreateMultipartUploadCommand") return { UploadId: "provider-upload-1" };
    if (name === "UploadPartCommand") return { ETag: "etag-1", ChecksumSHA256: command.input.ChecksumSHA256 };
    if (name === "GetObjectCommand") {
      return {
        ContentLength: 4,
        Body: (async function* (): AsyncIterable<Uint8Array> { yield Buffer.from("jpeg"); })(),
      };
    }
    return {};
  }
}

test("AWS adapter binds KMS encryption, multipart checksums, and completion parts", async () => {
  const fake = new FakeS3();
  const objects = new AwsS3MultipartObjectStore(
    "ltm-production-media",
    "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000001",
    "us-east-1",
    fake as unknown as S3Client,
  );
  const uploadId = await objects.create({ objectKey: "media/v1/tenant/media.jpeg", contentType: "image/jpeg" });
  const bytes = Buffer.from("jpeg");
  const checksum = Buffer.from(sha256(bytes), "hex").toString("base64");
  const part = await objects.putPart({
    objectKey: "media/v1/tenant/media.jpeg", providerUploadId: uploadId, partNumber: 1, bytes, sha256Base64: checksum,
  });
  await objects.complete({
    objectKey: "media/v1/tenant/media.jpeg",
    providerUploadId: uploadId,
    parts: [{ partNumber: 1, etag: part.etag, sha256: sha256(bytes) }],
  });
  const body = await objects.read({ objectKey: "media/v1/tenant/media.jpeg", maximumBytes: 4 });
  const received: Buffer[] = [];
  for await (const chunk of body) received.push(Buffer.from(chunk));
  assert.equal(Buffer.concat(received).toString("utf8"), "jpeg");
  await objects.replace({
    objectKey: "media/v1/tenant/media.jpeg",
    bytes,
    sha256Base64: checksum,
  });
  await objects.delete({ objectKey: "media/v1/tenant/media.jpeg" });
  await objects.abort({ objectKey: "media/v1/tenant/media.jpeg", providerUploadId: uploadId });
  assert.equal(await objects.readiness(), true);
  const create = fake.commands.find((command) => command.name === "CreateMultipartUploadCommand");
  assert.equal(create?.input.ServerSideEncryption, "aws:kms");
  assert.equal(create?.input.ChecksumAlgorithm, "SHA256");
  assert.match(String(create?.input.SSEKMSKeyId), /^arn:aws:kms:/);
  const upload = fake.commands.find((command) => command.name === "UploadPartCommand");
  assert.equal(upload?.input.ChecksumSHA256, checksum);
  const complete = fake.commands.find((command) => command.name === "CompleteMultipartUploadCommand");
  assert.deepEqual((complete?.input.MultipartUpload as { Parts: unknown[] }).Parts, [{
    PartNumber: 1,
    ETag: "etag-1",
    ChecksumSHA256: checksum,
  }]);
  const replacement = fake.commands.find((command) => command.name === "PutObjectCommand");
  assert.equal(replacement?.input.ContentType, "image/jpeg");
  assert.equal(replacement?.input.ServerSideEncryption, "aws:kms");
  assert.equal(replacement?.input.ChecksumSHA256, checksum);
  assert.match(String(replacement?.input.SSEKMSKeyId), /^arn:aws:kms:/);
});

async function s3InventoryServer(
  context: TestContext,
  inventory: (url: URL, requestNumber: number) => string | undefined,
  onDelete?: (url: URL) => string,
): Promise<{ readonly store: AwsS3MultipartObjectStore; readonly requests: readonly URL[] }> {
  const requests: URL[] = [];
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    let body: string | undefined;
    if (request.method === "GET") body = inventory(url, requests.length + 1);
    if (request.method === "DELETE") body = onDelete?.(url);
    requests.push(url);
    response.writeHead(body === undefined ? 503 : 200, { "content-type": "application/xml" });
    response.end(body ?? "<Error><Code>ServiceUnavailable</Code></Error>");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address !== null && typeof address !== "string");
  const region = "us-east-1";
  const client = new S3Client({
    region,
    endpoint: `http://127.0.0.1:${address.port}`,
    forcePathStyle: true,
    maxAttempts: 1,
    credentials: { accessKeyId: "fixture-access-key", secretAccessKey: "fixture-signing-key" },
  });
  context.after(async () => {
    client.destroy();
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  });
  return { store: new AwsS3MultipartObjectStore("ltm-fixture-media", "fixture-kms-key", region, client, 1_000), requests };
}

function currentInventory(keys: readonly string[], token?: string): string {
  return `<ListBucketResult><IsTruncated>${token !== undefined}</IsTruncated>${
    keys.map((key) => `<Contents><Key>${key}</Key></Contents>`).join("")
  }${token === undefined ? "" : `<NextContinuationToken>${token}</NextContinuationToken>`}</ListBucketResult>`;
}

test("B05 S3 current object inventory follows an advancing continuation with the real SDK", async (context) => {
  const prefix = "media/v1/fixture/";
  const key1 = `${prefix}first.jpeg`;
  const key2 = `${prefix}second.jpeg`;
  const { store, requests } = await s3InventoryServer(context, (_url, page) =>
    page === 1 ? currentInventory([key1], "next-page") : currentInventory([key2]));
  assert.deepEqual(await store.listObjectKeys({ prefix, maximumObjects: 2 }), [key1, key2]);
  assert.deepEqual(requests.map((url) => url.searchParams.get("list-type")), ["2", "2"]);
  assert.deepEqual(requests.map((url) => url.searchParams.get("prefix")), [prefix, prefix]);
  assert.deepEqual(requests.map((url) => url.searchParams.get("continuation-token")), [null, "next-page"]);
});

test("B05 S3 current object inventory rejects a repeated continuation with the real SDK", async (context) => {
  const { store, requests } = await s3InventoryServer(context, (_url, page) =>
    page <= 2 ? currentInventory([], "unchanged-page") : currentInventory([]));
  await assert.rejects(
    store.listObjectKeys({ prefix: "media/v1/fixture/", maximumObjects: 4 }),
    (error: unknown) => error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE",
  );
  assert.deepEqual(requests.map((url) => url.searchParams.get("continuation-token")), [null, "unchanged-page"]);
});

test("B05 S3 current object inventory rejects excess empty pages with the real SDK", async (context) => {
  const { store, requests } = await s3InventoryServer(context, (_url, page) =>
    page <= 3 ? currentInventory([], `empty-page-${page}`) : currentInventory([]));
  await assert.rejects(
    store.listObjectKeys({ prefix: "media/v1/fixture/", maximumObjects: 2 }),
    (error: unknown) => error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE",
  );
  assert.deepEqual(requests.map((url) => url.searchParams.get("continuation-token")), [null, "empty-page-1", "empty-page-2"]);
});

test("B05 S3 deletion rejects the same current key on an advancing inventory page", async (context) => {
  const key = "media/v1/fixture/draft.jpeg";
  const deleteRequests: URL[] = [];
  const { store, requests } = await s3InventoryServer(context, (url, page) => {
    if (url.searchParams.has("versions")) return "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>";
    if (url.searchParams.has("list-type")) {
      if (deleteRequests.length > 0) return currentInventory([]);
      return page === 2 ? currentInventory([key], "next-current-page") : currentInventory([key]);
    }
    if (url.searchParams.has("legal-hold")) return "<LegalHold><Status>OFF</Status></LegalHold>";
    if (url.searchParams.has("retention")) return "<Retention/>";
    return undefined;
  }, (url) => {
    deleteRequests.push(url);
    return "";
  });
  const outcome = await store.deleteVerified({ objectKey: key, maximumObjects: 4 }).catch((error: unknown) => error);
  assert.equal(deleteRequests.length, 0);
  assert.deepEqual(requests.map((url) => url.searchParams.get("continuation-token")), [null, null, "next-current-page"]);
  assert.ok(outcome instanceof BrokerError);
  assert.equal(outcome.code, "DEPENDENCY_UNAVAILABLE");
  assert.equal(outcome.message, "S3 object inventory contains a duplicate key");
  assert.equal(outcome.retryable, false);
});

test("B05 S3 deletion rejects out-of-prefix version and marker inventory with the real SDK", async (context) => {
  const prefix = "media/v1/fixture/";
  for (const entryType of ["Version", "DeleteMarker"]) {
    await context.test(entryType, async (caseContext) => {
      const versions = `<ListVersionsResult><IsTruncated>false</IsTruncated><${entryType}><Key>media/v1/other-fixture/draft.jpeg</Key><VersionId>fixture-v1</VersionId></${entryType}></ListVersionsResult>`;
      const { store, requests } = await s3InventoryServer(caseContext, (url) => {
        if (url.searchParams.has("versions")) return versions;
        if (url.searchParams.has("list-type")) return currentInventory([]);
        return undefined;
      });
      await assert.rejects(store.deleteVerified({ prefix, maximumObjects: 4 }), {
        code: "DEPENDENCY_UNAVAILABLE",
        message: "S3 inventory response is outside the requested prefix",
      });
      assert.equal(requests.length, 1);
      assert.equal(requests[0]?.searchParams.has("versions"), true);
    });
  }
});

test("B05 S3 absence verification rejects current inventory entries without keys or outside the prefix", async (context) => {
  for (const [label, current] of [
    ["missing key", "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Size>5</Size></Contents></ListBucketResult>"],
    ["outside prefix", currentInventory(["media/v1/other-fixture/draft.jpeg"])],
  ] as const) {
    await context.test(label, async (caseContext) => {
      const { store, requests } = await s3InventoryServer(caseContext, (url) => {
        if (url.searchParams.has("versions")) return "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>";
        if (url.searchParams.has("list-type")) return current;
        return undefined;
      });
      await assert.rejects(store.verifyAbsent({ objectKey: "media/v1/fixture/draft.jpeg", maximumObjects: 4 }), {
        code: "DEPENDENCY_UNAVAILABLE",
        message: "S3 inventory response is outside the requested prefix",
      });
      assert.equal(requests.length, 2);
      assert.equal(requests[1]?.searchParams.get("list-type"), "2");
    });
  }
});

test("B05 S3 exact-object absence ignores in-prefix siblings with the real SDK", async (context) => {
  const key = "media/v1/fixture/draft.jpeg";
  const sibling = `${key}.preview`;
  const { store, requests } = await s3InventoryServer(context, (url) => {
    if (url.searchParams.has("versions")) {
      return `<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>${sibling}</Key><VersionId>fixture-v1</VersionId></Version></ListVersionsResult>`;
    }
    if (url.searchParams.has("list-type")) return currentInventory([sibling]);
    return undefined;
  });
  const result = await store.verifyAbsent({ objectKey: key, maximumObjects: 4 });
  assert.equal(result.absent, true);
  assert.equal(result.objectCount, 0);
  assert.deepEqual(requests.map((url) => url.searchParams.get("prefix")), [key, key]);
});

test("B05 S3 version inventory advances the key and version markers with the real SDK", async (context) => {
  const key = "media/v1/fixture/draft.jpeg";
  const { store, requests } = await s3InventoryServer(context, (url, page) => {
    if (url.searchParams.has("list-type")) return currentInventory([]);
    if (page === 1) {
      return `<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>${key}</NextKeyMarker><NextVersionIdMarker>fixture-v2</NextVersionIdMarker><Version><Key>${key}</Key><VersionId>fixture-v2</VersionId></Version></ListVersionsResult>`;
    }
    return `<ListVersionsResult><IsTruncated>false</IsTruncated><DeleteMarker><Key>${key}</Key><VersionId>fixture-d1</VersionId></DeleteMarker></ListVersionsResult>`;
  });
  const result = await store.verifyAbsent({ objectKey: key, maximumObjects: 2 });
  assert.equal(result.absent, false);
  assert.equal(result.objectCount, 2);
  assert.deepEqual(requests.map((url) => url.searchParams.get("key-marker")), [null, key, null]);
  assert.deepEqual(requests.map((url) => url.searchParams.get("version-id-marker")), [null, "fixture-v2", null]);
});

test("B05 S3 version inventory rejects excess empty pages with the real SDK", async (context) => {
  const prefix = "media/v1/fixture/";
  const { store, requests } = await s3InventoryServer(context, (url, page) => {
    if (url.searchParams.has("list-type")) return currentInventory([]);
    return page <= 3
      ? `<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>${prefix}page-${page}</NextKeyMarker></ListVersionsResult>`
      : "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>";
  });
  await assert.rejects(
    store.verifyAbsent({ prefix, maximumObjects: 2 }),
    (error: unknown) => error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE",
  );
  assert.deepEqual(requests.map((url) => url.searchParams.get("key-marker")), [null, `${prefix}page-1`, `${prefix}page-2`]);
  assert.equal(requests.every((url) => url.searchParams.has("versions")), true);
});

test("B05 S3 version inventory rejects missing or empty version IDs before deletion", async (context) => {
  const key = "media/v1/fixture/draft.jpeg";
  for (const entryType of ["Version", "DeleteMarker"]) {
    for (const [label, versionIdXml] of [["omitted", ""], ["empty", "<VersionId/>"]]) {
      await context.test(`${entryType} ${label}`, async (caseContext) => {
        const deleteRequests: URL[] = [];
        const { store, requests } = await s3InventoryServer(caseContext, (url) => {
          if (url.searchParams.has("versions")) {
            return `<ListVersionsResult><IsTruncated>false</IsTruncated><${entryType}><Key>${key}</Key>${versionIdXml}</${entryType}></ListVersionsResult>`;
          }
          if (url.searchParams.has("list-type")) return currentInventory([]);
          if (url.searchParams.has("legal-hold")) return "<LegalHold><Status>OFF</Status></LegalHold>";
          if (url.searchParams.has("retention")) return "<Retention/>";
          return undefined;
        }, (url) => {
          deleteRequests.push(url);
          return "";
        });
        const deletion = store.deleteVerified({ objectKey: key, maximumObjects: 4 });
        await assert.rejects(deletion, (error: unknown) => {
          assert.deepEqual(deleteRequests.map((url) => url.searchParams.get("versionId")), []);
          assert.equal(requests.length, 1);
          return error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE" &&
            error.message === "S3 version inventory contains an invalid version ID" && !error.retryable;
        });
      });
    }
  }
});

test("B05 S3 exact-version deletion preserves the explicit null version ID", async (context) => {
  const key = "media/v1/fixture/draft.jpeg";
  const entries = new Map([["null", "Version"], ["marker-1", "DeleteMarker"]]);
  const deleteIds: Array<string | null> = [];
  const { store, requests } = await s3InventoryServer(context, (url) => {
    if (url.searchParams.has("versions")) {
      const xml = [...entries].map(([id, tag]) => `<${tag}><Key>${key}</Key><VersionId>${id}</VersionId></${tag}>`);
      return `<ListVersionsResult><IsTruncated>false</IsTruncated>${xml.join("")}</ListVersionsResult>`;
    }
    if (url.searchParams.has("list-type")) return currentInventory([]);
    if (url.searchParams.has("legal-hold")) return "<LegalHold><Status>OFF</Status></LegalHold>";
    if (url.searchParams.has("retention")) return "<Retention/>";
    return undefined;
  }, (url) => {
    const versionId = url.searchParams.get("versionId");
    deleteIds.push(versionId);
    if (versionId !== null) entries.delete(versionId);
    return "";
  });
  const receipt = await store.deleteVerified({ objectKey: key, maximumObjects: 4 });
  assert.equal(receipt.state, "deleted");
  assert.equal(receipt.deletedVersions, 1);
  assert.equal(receipt.deletedMarkers, 1);
  assert.equal(receipt.verifiedAbsent, true);
  assert.deepEqual(deleteIds, ["null", "marker-1"]);
  assert.deepEqual(requests
    .filter((url) => url.searchParams.has("legal-hold") || url.searchParams.has("retention"))
    .map((url) => url.searchParams.get("versionId")), ["null", "null"]);
});

test("B05 S3 deletion rejects repeated version identities across advancing pages", async (context) => {
  const key = "media/v1/fixture/draft.jpeg";
  for (const [first, duplicate] of [
    ["Version", "Version"],
    ["DeleteMarker", "DeleteMarker"],
    ["Version", "DeleteMarker"],
  ] as const) {
    await context.test(`${first} then ${duplicate}`, async (caseContext) => {
      const deleteRequests: URL[] = [];
      const { store, requests } = await s3InventoryServer(caseContext, (url, page) => {
        if (url.searchParams.has("versions")) {
          if (deleteRequests.length > 0) return "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>";
          const tag = page === 1 ? first : duplicate;
          const markers = page === 1 ? `<NextKeyMarker>${key}</NextKeyMarker><NextVersionIdMarker>repeated-id</NextVersionIdMarker>` : "";
          return `<ListVersionsResult><IsTruncated>${page === 1}</IsTruncated>${markers}<${tag}><Key>${key}</Key><VersionId>repeated-id</VersionId></${tag}></ListVersionsResult>`;
        }
        if (url.searchParams.has("list-type")) return currentInventory([]);
        if (url.searchParams.has("legal-hold")) return "<LegalHold><Status>OFF</Status></LegalHold>";
        if (url.searchParams.has("retention")) return "<Retention/>";
        return undefined;
      }, (url) => {
        deleteRequests.push(url);
        return "";
      });
      const outcome = await store.deleteVerified({ objectKey: key, maximumObjects: 4 }).catch((error: unknown) => error);
      assert.deepEqual(deleteRequests.map((url) => url.searchParams.get("versionId")), []);
      assert.deepEqual(requests.map((url) => url.searchParams.get("version-id-marker")), [null, "repeated-id"]);
      assert.ok(outcome instanceof BrokerError);
      assert.equal(outcome.code, "DEPENDENCY_UNAVAILABLE");
      assert.equal(outcome.message, "S3 version inventory contains a duplicate object version");
      assert.equal(outcome.retryable, false);
    });
  }
});

test("B05 S3 version inventory keeps the null versions of distinct keys", async (context) => {
  const prefix = "media/v1/fixture/";
  const { store } = await s3InventoryServer(context, (url) => {
    if (url.searchParams.has("list-type")) return currentInventory([]);
    return `<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>${prefix}a.jpeg</Key><VersionId>null</VersionId></Version><Version><Key>${prefix}b.jpeg</Key><VersionId>null</VersionId></Version></ListVersionsResult>`;
  });
  const result = await store.verifyAbsent({ prefix, maximumObjects: 4 });
  assert.equal(result.absent, false);
  assert.equal(result.objectCount, 2);
});

test("B05 S3 mixed inventory completes every Object Lock check before deleting", async (context) => {
  const prefix = "media/v1/fixture/";
  const versioned = `${prefix}versioned.jpeg`;
  const current = `${prefix}current.jpeg`;
  for (const protection of ["held", "unknown", "clear"] as const) {
    await context.test(protection, async (caseContext) => {
      const operations: string[] = [];
      const liveVersions = new Set(["version-1", "marker-1"]);
      let currentExists = true;
      const { store } = await s3InventoryServer(caseContext, (url) => {
        if (url.searchParams.has("versions")) {
          const entries = [...liveVersions].map((id) => {
            const tag = id === "marker-1" ? "DeleteMarker" : "Version";
            return `<${tag}><Key>${versioned}</Key><VersionId>${id}</VersionId></${tag}>`;
          });
          return `<ListVersionsResult><IsTruncated>false</IsTruncated>${entries.join("")}</ListVersionsResult>`;
        }
        if (url.searchParams.has("list-type")) return currentInventory(currentExists ? [current] : []);
        const object = url.pathname.endsWith(current) ? "current" : "versioned";
        if (url.searchParams.has("legal-hold")) {
          operations.push(`legal-hold:${object}`);
          const status = object === "current" && protection === "held" ? "ON" : "OFF";
          return `<LegalHold><Status>${status}</Status></LegalHold>`;
        }
        if (url.searchParams.has("retention")) {
          operations.push(`retention:${object}`);
          return object === "current" && protection === "unknown" ? undefined : "<Retention/>";
        }
        return undefined;
      }, (url) => {
        const id = url.searchParams.get("versionId");
        operations.push(`delete:${id ?? "current"}`);
        if (id === null) currentExists = false;
        else liveVersions.delete(id);
        return "";
      });
      const deletion = store.deleteVerified({ prefix, maximumObjects: 10 });
      const ownershipChecks = ["legal-hold:versioned", "retention:versioned", "legal-hold:current"];
      if (protection === "held") {
        const receipt = await deletion;
        assert.equal(receipt.state, "held");
        assert.equal(receipt.hold?.reason, "legal-hold");
        assert.equal(receipt.deletedVersions, 0);
        assert.equal(receipt.deletedMarkers, 0);
        assert.equal(receipt.verifiedAbsent, false);
        assert.deepEqual(operations, ownershipChecks);
      } else if (protection === "unknown") {
        await assert.rejects(deletion, {
          code: "DEPENDENCY_UNAVAILABLE",
          message: "S3 Object Lock verification failed",
        });
        assert.deepEqual(operations, [...ownershipChecks, "retention:current"]);
      } else {
        const receipt = await deletion;
        assert.equal(receipt.state, "deleted");
        assert.equal(receipt.deletedVersions, 2);
        assert.equal(receipt.deletedMarkers, 1);
        assert.equal(receipt.verifiedAbsent, true);
        assert.deepEqual(operations, [
          ...ownershipChecks, "retention:current", "delete:version-1", "delete:marker-1", "delete:current",
        ]);
      }
    });
  }
});

test("B05 S3 deletion requires coherent Object Lock response fields", async (context) => {
  const key = "media/v1/fixture/draft.jpeg";
  const expiredAt = "2000-01-01T00:00:00.000Z";
  const futureAt = "2099-01-01T00:00:00.000Z";
  const cases = [
    { name: "unknown hold status", status: "UNKNOWN", retention: "", expected: "invalid" },
    { name: "retention mode without expiry", status: "OFF", retention: "<Mode>GOVERNANCE</Mode>", expected: "invalid" },
    { name: "unknown retention mode with expired date", status: "OFF", retention: `<Mode>UNKNOWN</Mode><RetainUntilDate>${expiredAt}</RetainUntilDate>`, expected: "invalid" },
    { name: "expired fixed retention", status: "OFF", retention: `<Mode>GOVERNANCE</Mode><RetainUntilDate>${expiredAt}</RetainUntilDate>`, expected: "deleted" },
    { name: "active fixed retention", status: "OFF", retention: `<Mode>COMPLIANCE</Mode><RetainUntilDate>${futureAt}</RetainUntilDate>`, expected: "held" },
  ] as const;
  for (const fixture of cases) {
    await context.test(fixture.name, async (caseContext) => {
      const deletes: Array<string | null> = [];
      const { store, requests } = await s3InventoryServer(caseContext, (url) => {
        if (url.searchParams.has("versions")) {
          const entry = deletes.length === 0 ? `<Version><Key>${key}</Key><VersionId>v1</VersionId></Version>` : "";
          return `<ListVersionsResult><IsTruncated>false</IsTruncated>${entry}</ListVersionsResult>`;
        }
        if (url.searchParams.has("list-type")) return currentInventory([]);
        if (url.searchParams.has("legal-hold")) return `<LegalHold><Status>${fixture.status}</Status></LegalHold>`;
        if (url.searchParams.has("retention")) return `<Retention>${fixture.retention}</Retention>`;
        return undefined;
      }, (url) => {
        deletes.push(url.searchParams.get("versionId"));
        return "";
      });
      const result = store.deleteVerified({ objectKey: key, maximumObjects: 4 });
      if (fixture.expected === "invalid") {
        const outcome = await result.catch((error: unknown) => error);
        assert.deepEqual(deletes, []);
        assert.ok(outcome instanceof BrokerError);
        assert.equal(outcome.code, "DEPENDENCY_UNAVAILABLE");
        assert.equal(outcome.retryable, false);
        const expected = fixture.status === "UNKNOWN" ? "S3 legal hold response status is invalid" : "S3 retention response is invalid";
        assert.equal(outcome.message, expected);
        assert.equal(requests.some((url) => url.searchParams.has("retention")), fixture.status === "OFF");
      } else if (fixture.expected === "held") {
        const receipt = await result;
        assert.equal(receipt.state, "held");
        assert.deepEqual(receipt.hold, { reason: "retention", expiresAt: futureAt });
        assert.deepEqual(deletes, []);
      } else {
        const receipt = await result;
        assert.equal(receipt.state, "deleted");
        assert.equal(receipt.verifiedAbsent, true);
        assert.deepEqual(deletes, ["v1"]);
      }
    });
  }
});

test("AWS verified deletion removes every exact version and delete marker only after Object Lock checks", async () => {
  class VersionedS3 {
    readonly commands: Array<{ readonly name: string; readonly input: Record<string, unknown> }> = [];
    versionInventories = 0;
    objectInventories = 0;
    legalHold = false;
    retentionError: Error | undefined;
    async send(command: { readonly constructor: { readonly name: string }; readonly input: Record<string, unknown> }): Promise<Record<string, unknown>> {
      const name = command.constructor.name;
      this.commands.push({ name, input: command.input });
      if (name === "ListObjectVersionsCommand") {
        this.versionInventories += 1;
        if (this.versionInventories > 1) return {};
        return {
          Versions: [
            { Key: "media/v1/tenant/media.jpeg", VersionId: "version-2" },
            { Key: "media/v1/tenant/media.jpeg", VersionId: "version-1" },
          ],
          DeleteMarkers: [{ Key: "media/v1/tenant/media.jpeg", VersionId: "marker-1" }],
        };
      }
      if (name === "ListObjectsV2Command") {
        this.objectInventories += 1;
        return this.objectInventories > 1 ? {} : { Contents: [{ Key: "media/v1/tenant/media.jpeg" }] };
      }
      if (name === "GetObjectLegalHoldCommand") return { LegalHold: { Status: this.legalHold ? "ON" : "OFF" } };
      if (name === "GetObjectRetentionCommand") {
        if (this.retentionError !== undefined) throw this.retentionError;
        return {};
      }
      return {};
    }
  }
  const fake = new VersionedS3();
  const objects = new AwsS3MultipartObjectStore(
    "ltm-production-media",
    "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000001",
    "us-east-1",
    fake as unknown as S3Client,
  );
  const receipt = await objects.deleteVerified({ objectKey: "media/v1/tenant/media.jpeg", maximumObjects: 10 });
  assert.deepEqual(receipt, {
    state: "deleted",
    deletedVersions: 2,
    deletedMarkers: 1,
    verifiedAbsent: true,
    evidenceSha256: receipt.evidenceSha256,
  });
  assert.match(receipt.evidenceSha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(
    fake.commands.filter((command) => command.name === "DeleteObjectCommand").map((command) => command.input.VersionId),
    ["version-2", "version-1", "marker-1"],
  );
  assert.equal(fake.commands.filter((command) => command.name === "GetObjectLegalHoldCommand").length, 2);
  assert.equal(fake.commands.filter((command) => command.name === "GetObjectRetentionCommand").length, 2);

  const heldFake = new VersionedS3();
  heldFake.legalHold = true;
  const heldObjects = new AwsS3MultipartObjectStore(
    "ltm-production-media",
    "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000001",
    "us-east-1",
    heldFake as unknown as S3Client,
  );
  const held = await heldObjects.deleteVerified({ objectKey: "media/v1/tenant/media.jpeg", maximumObjects: 10 });
  assert.equal(held.state, "held");
  assert.equal(held.hold?.reason, "legal-hold");
  assert.equal(heldFake.commands.some((command) => command.name === "GetObjectRetentionCommand"), false);
  assert.equal(heldFake.commands.some((command) => command.name === "DeleteObjectCommand"), false);

  const ambiguousFake = new VersionedS3();
  ambiguousFake.retentionError = Object.assign(new Error("request could not be evaluated"), { name: "InvalidRequest" });
  const ambiguousObjects = new AwsS3MultipartObjectStore(
    "ltm-production-media",
    "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000001",
    "us-east-1",
    ambiguousFake as unknown as S3Client,
  );
  await assert.rejects(
    ambiguousObjects.deleteVerified({ objectKey: "media/v1/tenant/media.jpeg", maximumObjects: 10 }),
    (error: unknown) => error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE",
  );
  assert.equal(ambiguousFake.commands.some((command) => command.name === "DeleteObjectCommand"), false);

  const unconfiguredFake = new VersionedS3();
  unconfiguredFake.retentionError = Object.assign(new Error("Bucket is missing Object Lock Configuration"), { name: "InvalidRequest" });
  const unconfiguredObjects = new AwsS3MultipartObjectStore(
    "ltm-production-media",
    "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000001",
    "us-east-1",
    unconfiguredFake as unknown as S3Client,
  );
  assert.equal(
    (await unconfiguredObjects.deleteVerified({ objectKey: "media/v1/tenant/media.jpeg", maximumObjects: 10 })).state,
    "deleted",
  );
});

test("AWS exact-object deletion bounds every enumerated prefix sibling, not only accepted versions", async () => {
  class PrefixFloodS3 {
    readonly commands: Array<{ readonly name: string }> = [];
    async send(command: { readonly constructor: { readonly name: string } }): Promise<Record<string, unknown>> {
      const name = command.constructor.name;
      this.commands.push({ name });
      if (name === "ListObjectVersionsCommand") {
        return {
          Versions: Array.from({ length: 11 }, (_, index) => ({
            Key: `media/v1/tenant/media.jpeg.derived/${index}.jpeg`,
            VersionId: `version-${index}`,
          })),
        };
      }
      return {};
    }
  }
  const fake = new PrefixFloodS3();
  const objects = new AwsS3MultipartObjectStore(
    "ltm-production-media",
    "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000001",
    "us-east-1",
    fake as unknown as S3Client,
  );
  await assert.rejects(
    objects.deleteVerified({ objectKey: "media/v1/tenant/media.jpeg", maximumObjects: 10 }),
    (error: unknown) => error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE" && error.retryable === false,
  );
  assert.equal(fake.commands.some((command) => command.name === "DeleteObjectCommand"), false);
});
