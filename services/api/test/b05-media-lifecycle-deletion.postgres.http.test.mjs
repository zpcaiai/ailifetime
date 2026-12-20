import assert from "node:assert/strict";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
} from "node:crypto";
import { once } from "node:events";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import pg from "pg";

const brokerRequire = createRequire(new URL("../../client-integration-broker/package.json", import.meta.url));
const jpeg = brokerRequire("jpeg-js");
import { createCapabilityRegistry } from "@ltm/capabilities";
import { PostgresLifeTimeMachineRuntime } from "@ltm/core";
import {
  ClientIntegrationBroker,
  DigestBearerAuthenticator,
  JpegJsNormalizer,
  MediaDownloadAuthorizer,
  BrokerError,
  createBrokerHttpServer,
  developmentMediaLifecycleRegistry,
  loadSignedMediaLifecycleRegistry,
  sha256,
} from "../../client-integration-broker/dist/index.js";
import {
  HttpResumableUploadBroker,
  StaticTokenAuthenticator,
  createApiServer,
} from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const adminConnectionString =
  process.env.LTM_IDENTITY_TEST_POSTGRES_ADMIN_URL ??
  process.env.LTM_PHOTO_TEST_POSTGRES_URL ??
  connectionString;

function canonicalJson(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value)
    .filter(([, entry]) => entry !== undefined)
    .sort(([left], [right]) => left.localeCompare(right));
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJson(entry)}`).join(",")}}`;
}

function buildExifJpeg() {
  const width = 48;
  const height = 36;
  const pixels = Buffer.alloc(width * height * 4);
  for (let offset = 0; offset < pixels.length; offset += 4) {
    pixels[offset] = 60;
    pixels[offset + 1] = 110;
    pixels[offset + 2] = 175;
    pixels[offset + 3] = 255;
  }
  const encoded = jpeg.encode({ data: pixels, width, height }, 85).data;
  const exifSegment = Buffer.from([
    0xff, 0xe1, 0x00, 0x22,
    0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
    0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x01, 0x00,
    0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ]);
  return Buffer.concat([encoded.subarray(0, 2), exifSegment, encoded.subarray(2)]);
}

/**
 * PostgreSQL 17 ACID-backed durable store for ClientIntegrationBroker upload, asset, and idempotency records.
 */
class PostgresBrokerMetadataStore {
  #pool;
  constructor(pool) {
    this.#pool = pool;
  }

  static async initialize(pool) {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS public.b05_broker_idempotency (
        scope_key text PRIMARY KEY,
        fingerprint text NOT NULL,
        state text NOT NULL CHECK (state IN ('running', 'completed')),
        response jsonb,
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      CREATE TABLE IF NOT EXISTS public.b05_broker_uploads (
        upload_id text PRIMARY KEY,
        version integer NOT NULL CHECK (version > 0),
        state jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      CREATE TABLE IF NOT EXISTS public.b05_broker_assets (
        media_reference text PRIMARY KEY,
        version integer NOT NULL CHECK (version > 0),
        record jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
    `);
    return new PostgresBrokerMetadataStore(pool);
  }

  async execute(operation, key, fingerprint, work) {
    const scopeKey = `${operation}:${key}`;
    const client = await this.#pool.connect();
    try {
      await client.query("BEGIN");
      const existing = await client.query(
        "SELECT fingerprint, state, response FROM public.b05_broker_idempotency WHERE scope_key = $1 FOR UPDATE",
        [scopeKey],
      );
      if (existing.rows[0] !== undefined) {
        const row = existing.rows[0];
        await client.query("COMMIT");
        if (row.fingerprint !== fingerprint) {
          throw new BrokerError("IDEMPOTENCY_CONFLICT", "idempotency key fingerprint mismatch", 409, false);
        }
        if (row.state === "completed") return row.response;
        throw new BrokerError("VERSION_CONFLICT", "idempotency operation is in flight", 409, false);
      }
      await client.query(
        "INSERT INTO public.b05_broker_idempotency (scope_key, fingerprint, state) VALUES ($1, $2, 'running')",
        [scopeKey, fingerprint],
      );
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }

    try {
      const response = await work();
      await this.#pool.query(
        "UPDATE public.b05_broker_idempotency SET state = 'completed', response = $2::jsonb, updated_at = clock_timestamp() WHERE scope_key = $1",
        [scopeKey, JSON.stringify(response)],
      );
      return response;
    } catch (error) {
      await this.#pool.query("DELETE FROM public.b05_broker_idempotency WHERE scope_key = $1", [scopeKey]);
      throw error;
    }
  }

  async create(state) {
    const client = await this.#pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        "INSERT INTO public.b05_broker_uploads (upload_id, version, state) VALUES ($1, $2, $3::jsonb)",
        [state.uploadId, state.version, JSON.stringify(state)],
      );
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw new BrokerError("VERSION_CONFLICT", String(error), 409, false);
    } finally {
      client.release();
    }
  }

  async get(uploadId) {
    const res = await this.#pool.query("SELECT state FROM public.b05_broker_uploads WHERE upload_id = $1", [uploadId]);
    return res.rows[0]?.state;
  }

  async compareAndSwap(uploadId, expectedVersion, state) {
    const res = await this.#pool.query(
      "UPDATE public.b05_broker_uploads SET version = $3, state = $4::jsonb, updated_at = clock_timestamp() WHERE upload_id = $1 AND version = $2",
      [uploadId, expectedVersion, state.version, JSON.stringify(state)],
    );
    return res.rowCount === 1;
  }

  async withUploadLease(_uploadId, work) {
    return work();
  }

  async createAvailableAsset(asset) {
    const client = await this.#pool.connect();
    try {
      await client.query("BEGIN");
      const existing = await client.query(
        "SELECT record FROM public.b05_broker_assets WHERE media_reference = $1 FOR UPDATE",
        [asset.mediaReference],
      );
      if (existing.rows[0] !== undefined) {
        await client.query("COMMIT");
        return existing.rows[0].record;
      }
      await client.query(
        "INSERT INTO public.b05_broker_assets (media_reference, version, record) VALUES ($1, $2, $3::jsonb)",
        [asset.mediaReference, asset.version, JSON.stringify(asset)],
      );
      await client.query("COMMIT");
      return asset;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  async getAsset(mediaReference) {
    const res = await this.#pool.query(
      "SELECT record FROM public.b05_broker_assets WHERE media_reference = $1",
      [mediaReference],
    );
    return res.rows[0]?.record;
  }

  async compareAndSwapAsset(mediaReference, expectedVersion, asset) {
    const res = await this.#pool.query(
      "UPDATE public.b05_broker_assets SET version = $3, record = $4::jsonb, updated_at = clock_timestamp() WHERE media_reference = $1 AND version = $2",
      [mediaReference, expectedVersion, asset.version, JSON.stringify(asset)],
    );
    return res.rowCount === 1;
  }

  async withAssetLease(_mediaReference, work) {
    return work();
  }

  async listAssets({ cursor, limit }) {
    const offset = cursor === undefined ? 0 : Number(cursor);
    const res = await this.#pool.query(
      "SELECT record FROM public.b05_broker_assets ORDER BY media_reference ASC LIMIT $1 OFFSET $2",
      [limit, offset],
    );
    const nextOffset = offset + res.rows.length;
    const totalRes = await this.#pool.query("SELECT COUNT(*)::int AS cnt FROM public.b05_broker_assets");
    return {
      assets: res.rows.map((r) => r.record),
      ...(nextOffset < totalRes.rows[0].cnt ? { cursor: String(nextOffset) } : {}),
    };
  }

  async readiness() {
    const res = await this.#pool.query("SELECT 1 AS ok");
    return res.rows[0]?.ok === 1;
  }

  async close() {
    // Pool lifecycle is owned by the test fixture
  }
}

/**
 * Real AES-256-GCM encrypted filesystem object store implementing MultipartObjectStore.
 * Every stored object on disk is authenticated ciphertext (IV + AuthTag + AES-256-GCM ciphertext).
 */
class EncryptedDiskMultipartObjectStore {
  #root;
  #masterKey;
  simulatePartialDeleteFailure = false;

  constructor(rootDir) {
    this.#root = rootDir;
    this.#masterKey = randomBytes(32);
    mkdirSync(this.#root, { recursive: true });
  }

  #filePath(objectKey) {
    return join(this.#root, "objects", ...objectKey.split("/"));
  }

  #partPath(providerUploadId, partNumber) {
    return join(this.#root, "staging", providerUploadId, `part-${partNumber}.enc`);
  }

  #encrypt(plaintext) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.#masterKey, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([iv, tag, encrypted]);
  }

  #decrypt(envelope) {
    const iv = envelope.subarray(0, 12);
    const tag = envelope.subarray(12, 28);
    const ciphertext = envelope.subarray(28);
    const decipher = createDecipheriv("aes-256-gcm", this.#masterKey, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }

  readRawDiskBytes(objectKey) {
    return readFileSync(this.#filePath(objectKey));
  }

  writeRawEncryptedObject(objectKey, plaintext) {
    const target = this.#filePath(objectKey);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, this.#encrypt(plaintext));
  }

  async create() {
    const providerUploadId = `mpu_${randomUUID()}`;
    mkdirSync(join(this.#root, "staging", providerUploadId), { recursive: true });
    return providerUploadId;
  }

  async putPart({ providerUploadId, partNumber, bytes, sha256Base64 }) {
    const partFile = this.#partPath(providerUploadId, partNumber);
    mkdirSync(dirname(partFile), { recursive: true });
    writeFileSync(partFile, this.#encrypt(Buffer.from(bytes)));
    return { etag: `"etag-${partNumber}-${sha256(bytes).slice(0, 16)}"`, sha256Base64 };
  }

  async complete({ objectKey, providerUploadId, parts }) {
    const buffers = parts.map((p) => this.#decrypt(readFileSync(this.#partPath(providerUploadId, p.partNumber))));
    const combined = Buffer.concat(buffers);
    this.writeRawEncryptedObject(objectKey, combined);
    rmSync(join(this.#root, "staging", providerUploadId), { recursive: true, force: true });
  }

  async abort({ providerUploadId }) {
    rmSync(join(this.#root, "staging", providerUploadId), { recursive: true, force: true });
  }

  async read({ objectKey }) {
    const target = this.#filePath(objectKey);
    if (!existsSync(target)) throw new BrokerError("RESOURCE_NOT_FOUND", "object not found", 404, false);
    const plaintext = this.#decrypt(readFileSync(target));
    return Readable.from([plaintext]);
  }

  async replace({ objectKey, bytes }) {
    this.writeRawEncryptedObject(objectKey, Buffer.from(bytes));
  }

  async delete({ objectKey }) {
    const target = this.#filePath(objectKey);
    if (existsSync(target)) unlinkSync(target);
  }

  async deleteVerified(target) {
    if (this.simulatePartialDeleteFailure) {
      return {
        state: "held",
        deletedVersions: 0,
        deletedMarkers: 0,
        verifiedAbsent: false,
        evidenceSha256: sha256(`partial-failure:${JSON.stringify(target)}`),
      };
    }
    let deletedVersions = 0;
    if ("objectKey" in target) {
      const path = this.#filePath(target.objectKey);
      if (existsSync(path)) {
        unlinkSync(path);
        deletedVersions = 1;
      }
    } else {
      const prefixKeys = await this.listObjectKeys({ prefix: target.prefix, maximumObjects: target.maximumObjects });
      for (const key of prefixKeys) {
        const path = this.#filePath(key);
        if (existsSync(path)) {
          unlinkSync(path);
          deletedVersions += 1;
        }
      }
    }
    return {
      state: "deleted",
      deletedVersions,
      deletedMarkers: 0,
      verifiedAbsent: true,
      evidenceSha256: sha256(`deleted:${JSON.stringify(target)}:${deletedVersions}`),
    };
  }

  async verifyAbsent(target) {
    if ("objectKey" in target) {
      const absent = !existsSync(this.#filePath(target.objectKey));
      return { absent, evidenceSha256: sha256(`absent:${target.objectKey}:${absent}`) };
    }
    const keys = await this.listObjectKeys({ prefix: target.prefix, maximumObjects: target.maximumObjects });
    return { absent: keys.length === 0, evidenceSha256: sha256(`absent-prefix:${target.prefix}:${keys.length}`) };
  }

  async listObjectKeys({ prefix, maximumObjects }) {
    const objectsRoot = join(this.#root, "objects");
    if (!existsSync(objectsRoot)) return [];
    const discovered = [];
    const walk = (dir) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile()) {
          const rel = relative(objectsRoot, full).split("\\").join("/");
          if (rel.startsWith(prefix)) discovered.push(rel);
        }
      }
    };
    walk(objectsRoot);
    return discovered.sort().slice(0, maximumObjects);
  }

  async readiness() {
    return true;
  }
}

test(
  "B05 PostgreSQL 17 + Broker HTTP E2E: encrypted upload, 7-tier retention & legal hold, short-lived signed URLs, cross-store deletion receipts, negative failures, and orphan/expiry maintenance",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL must be set for PostgreSQL 17 B05 verification");
    const directory = mkdtempSync(join(tmpdir(), "ltm-b05-pg17-http-"));
    const adminPool = new Pool({ connectionString: adminConnectionString, max: 4 });
    const runtime = await PostgresLifeTimeMachineRuntime.connect({
      connectionString,
      applicationName: "ltm-b05-pg17-http-test",
    });

    let currentNow = new Date();
    const clock = () => currentNow;

    const secureWrite = (name, content) => {
      const path = join(directory, name);
      writeFileSync(path, content, { mode: 0o400 });
      chmodSync(path, 0o400);
      return path;
    };

    const workloadToken = "b05-broker-workload-bearer-secret-token-20261220";
    const workloadTokenFile = secureWrite("broker-workload.token", `${workloadToken}\n`);
    const catalogKeys = generateKeyPairSync("ed25519");
    const receiptKeys = generateKeyPairSync("ed25519");
    const downloadKeys = generateKeyPairSync("ed25519");
    const catalogPubFile = secureWrite("catalog.pub", catalogKeys.publicKey.export({ type: "spki", format: "pem" }).toString());
    const receiptPubFile = secureWrite("receipt.pub", receiptKeys.publicKey.export({ type: "spki", format: "pem" }).toString());
    const targetCredFile = secureWrite("target.token", "b05-https-target-secret-token-value-20261220\n");
    const downloadPrivFile = secureWrite("download.key", downloadKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString());
    const downloadPubFile = secureWrite("download.pub", downloadKeys.publicKey.export({ type: "spki", format: "pem" }).toString());

    // Build signed 7-tier production lifecycle catalog covering primary DB/S3, derived S3, CDN cache, search index, queue, log refs, backup, and AI provider
    const unsignedCatalog = {
      schemaVersion: "ltm.media-lifecycle-policy-catalog.v1",
      catalogId: "b05-pg17-catalog-v1",
      issuer: "ltm-privacy-policy-authority",
      environment: "production",
      keyId: "b05-policy-key-1",
      issuedAt: new Date(currentNow.getTime() - 60_000).toISOString(),
      expiresAt: new Date(currentNow.getTime() + 180 * 86_400_000).toISOString(),
      policies: [
        {
          policyId: "b05-raw-policy",
          classification: "raw",
          retentionDays: 30,
          subjectDeletionAllowed: true,
          legalHoldMode: "allowed",
          deletionTargetIds: [
            "s3-primary",
            "s3-derived",
            "cdn-cache",
            "search-index",
            "task-queue",
            "log-reference-scrubber",
            "backup-vault",
            "ai-provider",
          ],
        },
        {
          policyId: "b05-intermediate-policy",
          classification: "intermediate",
          retentionDays: 3,
          subjectDeletionAllowed: true,
          legalHoldMode: "prohibited",
          deletionTargetIds: ["s3-primary", "s3-derived", "task-queue"],
        },
        {
          policyId: "b05-embedding-policy",
          classification: "embedding",
          retentionDays: 1,
          subjectDeletionAllowed: true,
          legalHoldMode: "prohibited",
          deletionTargetIds: ["s3-primary", "s3-derived", "search-index", "ai-provider"],
        },
        {
          policyId: "b05-derived-policy",
          classification: "derived",
          retentionDays: 90,
          subjectDeletionAllowed: true,
          legalHoldMode: "allowed",
          deletionTargetIds: ["s3-primary", "s3-derived", "cdn-cache"],
        },
        {
          policyId: "b05-share-policy",
          classification: "share",
          retentionDays: 7,
          subjectDeletionAllowed: true,
          legalHoldMode: "prohibited",
          deletionTargetIds: ["s3-primary", "s3-derived", "cdn-cache"],
        },
        {
          policyId: "b05-print-policy",
          classification: "print",
          retentionDays: 14,
          subjectDeletionAllowed: true,
          legalHoldMode: "allowed",
          deletionTargetIds: ["s3-primary", "s3-derived"],
        },
        {
          policyId: "b05-backup-policy",
          classification: "backup",
          retentionDays: 35,
          subjectDeletionAllowed: false,
          legalHoldMode: "allowed",
          deletionTargetIds: ["s3-primary", "s3-derived", "backup-vault"],
        },
      ],
      targets: [
        { targetId: "s3-primary", kind: "s3-object" },
        { targetId: "s3-derived", kind: "s3-prefix" },
        { targetId: "cdn-cache", kind: "https", endpoint: "https://cdn.ltm.internal/v1/purge", credentialFile: targetCredFile, receiptPublicKeyFile: receiptPubFile },
        { targetId: "search-index", kind: "https", endpoint: "https://search.ltm.internal/v1/purge", credentialFile: targetCredFile, receiptPublicKeyFile: receiptPubFile },
        { targetId: "task-queue", kind: "https", endpoint: "https://queue.ltm.internal/v1/purge", credentialFile: targetCredFile, receiptPublicKeyFile: receiptPubFile },
        { targetId: "log-reference-scrubber", kind: "https", endpoint: "https://logs.ltm.internal/v1/scrub", credentialFile: targetCredFile, receiptPublicKeyFile: receiptPubFile },
        { targetId: "backup-vault", kind: "https", endpoint: "https://backup.ltm.internal/v1/expire", credentialFile: targetCredFile, receiptPublicKeyFile: receiptPubFile },
        { targetId: "ai-provider", kind: "https", endpoint: "https://provider.ltm.internal/v1/delete", credentialFile: targetCredFile, receiptPublicKeyFile: receiptPubFile },
      ],
    };
    const catalogSignature = sign(null, Buffer.from(canonicalJson(unsignedCatalog)), catalogKeys.privateKey).toString("base64url");
    const catalogFile = secureWrite("catalog.json", JSON.stringify({ ...unsignedCatalog, signature: catalogSignature }));

    // Fault-injection controls for Negative Cases (CDN stale cache, provider timeout, provider unsigned 200)
    let cdnStaleCachePending = false;
    let providerTimeout = false;
    let providerUnsignedAckOnly = false;
    const executedRemoteDeletions = [];

    const lifecycleRegistry = loadSignedMediaLifecycleRegistry({
      catalogFile,
      trustPublicKeyFile: catalogPubFile,
      expectedKeyId: "b05-policy-key-1",
      expectedIssuer: "ltm-privacy-policy-authority",
      expectedEnvironment: "production",
      targetSecretRoot: directory,
      now: currentNow,
      timeoutMs: 600,
      fetch: async (url, init) => {
        const req = JSON.parse(String(init?.body));
        executedRemoteDeletions.push({ url: String(url), targetId: req.targetId, deletionRequestId: req.deletionRequestId });
        if (req.targetId === "cdn-cache" && cdnStaleCachePending) {
          const pendingPayload = {
            schemaVersion: "ltm.media-deletion-receipt.v1",
            receiptId: `rcpt_pending_${randomUUID()}`,
            requestNonce: req.requestNonce,
            targetId: req.targetId,
            deletionRequestId: req.deletionRequestId,
            tenantId: req.tenantId,
            mediaReference: req.mediaReference,
            canonicalSha256: req.canonicalSha256,
            policySha256: req.policySha256,
            state: "pending",
            completedAt: new Date().toISOString(),
            evidenceSha256: sha256(`cdn-stale:${req.mediaReference}`),
          };
          return new Response(
            JSON.stringify({
              ...pendingPayload,
              signature: sign(null, Buffer.from(canonicalJson(pendingPayload)), receiptKeys.privateKey).toString("base64url"),
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (req.targetId === "ai-provider" && providerTimeout) {
          return new Promise((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => reject(new DOMException("Timed out", "TimeoutError")), { once: true });
          });
        }
        if (req.targetId === "ai-provider" && providerUnsignedAckOnly) {
          return new Response(JSON.stringify({ ok: true, deleted: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        const receiptPayload = {
          schemaVersion: "ltm.media-deletion-receipt.v1",
          receiptId: `rcpt_${req.targetId.replace(/[^a-z0-9]/giu, "_")}_${randomUUID().slice(0, 8)}`,
          requestNonce: req.requestNonce,
          targetId: req.targetId,
          deletionRequestId: req.deletionRequestId,
          tenantId: req.tenantId,
          mediaReference: req.mediaReference,
          canonicalSha256: req.canonicalSha256,
          policySha256: req.policySha256,
          state: "deleted",
          completedAt: new Date().toISOString(),
          evidenceSha256: sha256(`target-verified-absent:${req.targetId}:${req.mediaReference}:${req.requestNonce}`),
        };
        return new Response(
          JSON.stringify({
            ...receiptPayload,
            signature: sign(null, Buffer.from(canonicalJson(receiptPayload)), receiptKeys.privateKey).toString("base64url"),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });

    assert.equal(lifecycleRegistry.policies().length, 7);
    assert.equal(developmentMediaLifecycleRegistry(currentNow).policies().length, 7);

    const downloadAuthorizer = new MediaDownloadAuthorizer({
      privateKeyFile: downloadPrivFile,
      publicKeyFile: downloadPubFile,
      baseUrl: "https://media-download.ltm.example",
      issuer: "ltm-b05-download-authority",
      maximumTtlSeconds: 300,
    });

    const brokerPgStore = await PostgresBrokerMetadataStore.initialize(adminPool);
    const encryptedObjectStore = new EncryptedDiskMultipartObjectStore(join(directory, "encrypted-vault"));
    let blockMalwareUpload = false;
    const safetyScanner = {
      async scan(input) {
        if (blockMalwareUpload) {
          throw new BrokerError("SAFETY_REJECTED", "malware signature detected in quarantine scan", 422, false);
        }
        return {
          version: "ltm.media-safety-evidence.v2",
          requestNonce: `scan_nonce_${randomUUID()}`,
          evidenceId: `scan_ev_${randomUUID()}`,
          provider: "ltm_quarantine_av_v2",
          tenantId: input.tenantId,
          actorId: input.actorId,
          mediaReference: input.mediaReference,
          canonicalSha256: input.canonicalSha256,
          malwareState: "clean",
          contentPolicyState: "allowed",
          faceCount: 1,
          faceSubjectReferences: ["subject_face_1"],
          assessedAt: clock().toISOString(),
        };
      },
      async approveParticipants(input) {
        return {
          version: "ltm.media-participant-mapping.v2",
          requestNonce: `map_nonce_${randomUUID()}`,
          evidenceId: `map_ev_${randomUUID()}`,
          provider: "ltm_participant_mapper_v2",
          tenantId: input.tenantId,
          actorId: input.actorId,
          mediaReference: input.mediaReference,
          canonicalSha256: input.canonicalSha256,
          scanEvidenceId: input.scanEvidence.evidenceId,
          participantIds: [...input.participantIds],
          faceSubjectReferences: [...input.scanEvidence.faceSubjectReferences],
          state: "approved",
          assessedAt: clock().toISOString(),
        };
      },
      async readiness() {
        return true;
      },
    };

    const broker = new ClientIntegrationBroker({
      wechat: { exchange: async () => { throw new Error("unused"); }, readiness: async () => true },
      identity: {
        createSession: async () => { throw new Error("unused"); },
        refreshSession: async () => { throw new Error("unused"); },
        revokeSession: async () => undefined,
        readiness: async () => true,
      },
      idempotency: brokerPgStore,
      uploads: brokerPgStore,
      assets: brokerPgStore,
      objects: encryptedObjectStore,
      jpegNormalizer: new JpegJsNormalizer(),
      safetyScanner,
      lifecycleRegistry,
      downloadAuthorizer,
      clock,
    });

    const brokerServer = createBrokerHttpServer({
      broker,
      workloadAuthenticator: new DigestBearerAuthenticator([sha256(workloadToken)]),
    });
    brokerServer.listen(0, "127.0.0.1");
    await once(brokerServer, "listening");
    const brokerPort = brokerServer.address().port;

    const resumableUploads = new HttpResumableUploadBroker({
      baseUrl: `http://127.0.0.1:${brokerPort}`,
      workloadTokenFile,
      allowInsecureLoopback: true,
    });

    const tenantA = `tenant-b05-a-${randomUUID().slice(0, 8)}`;
    const tenantB = `tenant-b05-b-${randomUUID().slice(0, 8)}`;
    const TOKENS = {
      ownerA: "b05-consumer-owner-a-token-00001",
      otherConsumerA: "b05-consumer-other-a-token-00002",
      privacyOfficerA: "b05-privacy-officer-a-token-0003",
      adminA: "b05-platform-admin-a-token-00004",
      adminB: "b05-platform-admin-b-token-00005",
    };

    const capturedLogs = [];
    const apiServer = createApiServer({
      runtime,
      capabilityRegistry: createCapabilityRegistry(),
      appEnvironment: "test",
      staticDirectory: null,
      clock,
      logger: (entry) => capturedLogs.push(JSON.stringify(entry)),
      clientIntegrations: { resumableUploads },
      authenticator: new StaticTokenAuthenticator([
        {
          token: TOKENS.ownerA,
          actorId: "consumer-owner-1",
          tenantId: tenantA,
          roles: ["consumer"],
          stepUp: true,
          allowedPurposes: ["product_operation", "age_transformation", "data_deletion"],
        },
        {
          token: TOKENS.otherConsumerA,
          actorId: "consumer-other-2",
          tenantId: tenantA,
          roles: ["consumer"],
          stepUp: true,
          allowedPurposes: ["product_operation", "age_transformation", "data_deletion"],
        },
        {
          token: TOKENS.privacyOfficerA,
          actorId: "privacy-officer-1",
          tenantId: tenantA,
          roles: ["privacy_officer"],
          stepUp: true,
          permissions: ["media.lifecycle.manage"],
          allowedPurposes: ["product_operation", "privacy_compliance", "legal_hold", "data_deletion"],
        },
        {
          token: TOKENS.adminA,
          actorId: "platform-admin-a",
          tenantId: tenantA,
          roles: ["platform_admin"],
          stepUp: true,
          permissions: ["media.lifecycle.manage"],
          allowedPurposes: ["product_operation", "privacy_compliance", "data_deletion"],
        },
        {
          token: TOKENS.adminB,
          actorId: "admin-tenant-b",
          tenantId: tenantB,
          roles: ["platform_admin"],
          stepUp: true,
          permissions: ["media.lifecycle.manage"],
          allowedPurposes: ["product_operation", "privacy_compliance", "data_deletion"],
        },
      ]),
    });
    apiServer.listen(0, "127.0.0.1");
    await once(apiServer, "listening");
    const apiBase = `http://127.0.0.1:${apiServer.address().port}`;

    t.after(async () => {
      apiServer.closeAllConnections();
      brokerServer.closeAllConnections();
      await new Promise((resolve) => apiServer.close(() => resolve()));
      await new Promise((resolve) => brokerServer.close(() => resolve()));
      await broker.close();
      await runtime.close();
      await adminPool.end();
      rmSync(directory, { recursive: true, force: true });
    });

    async function uploadFixtureJpeg(token, idempotencyPrefix) {
      const exifJpeg = buildExifJpeg();
      assert.equal(exifJpeg.includes(Buffer.from("Exif\0\0")), true, "input fixture must carry EXIF metadata");
      const digest = sha256(exifJpeg);

      const createRes = await fetch(`${apiBase}/v1/uploads`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "x-purpose": "product_operation",
          "idempotency-key": `${idempotencyPrefix}-create`,
        },
        body: JSON.stringify({
          fileSize: exifJpeg.byteLength,
          fileDigest: digest,
          digestAlgorithm: "sha256",
          contentType: "image/jpeg",
          clientRequestId: `req_${idempotencyPrefix}`,
        }),
      });
      assert.equal(createRes.status, 201);
      const { uploadId } = await createRes.json();

      const chunkRes = await fetch(`${apiBase}/v1/uploads/${uploadId}/chunks`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/octet-stream",
          "content-range": `bytes 0-${exifJpeg.byteLength - 1}/${exifJpeg.byteLength}`,
          "x-chunk-sha256": digest,
          "x-purpose": "product_operation",
          "idempotency-key": `${idempotencyPrefix}-chunk-0`,
        },
        body: exifJpeg,
      });
      assert.equal(chunkRes.status, 200);

      const completeRes = await fetch(`${apiBase}/v1/uploads/${uploadId}/complete`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "x-purpose": "product_operation",
          "idempotency-key": `${idempotencyPrefix}-complete`,
        },
        body: JSON.stringify({ fileDigest: digest, digestAlgorithm: "sha256" }),
      });
      return { completeRes, exifJpeg, uploadId };
    }

    // 1. B05-R01: Malware upload rejected in isolated staging zone
    blockMalwareUpload = true;
    const malwareAttempt = await uploadFixtureJpeg(TOKENS.ownerA, "b05-malware");
    assert.equal(malwareAttempt.completeRes.status, 503);
    blockMalwareUpload = false;

    // 2. B05-R01: Clean upload strips EXIF, encrypts at rest with AES-256-GCM, uses unguessable key, never logs raw bytes
    const uploaded = await uploadFixtureJpeg(TOKENS.ownerA, "b05-clean-1");
    assert.equal(uploaded.completeRes.status, 200);
    const { assetId } = await uploaded.completeRes.json();
    assert.match(assetId, /^media_[0-9a-f-]{36}$/);

    const storedAsset = await brokerPgStore.getAsset(assetId);
    assert.ok(storedAsset);
    assert.match(storedAsset.objectKey, /^media\/v1\/[0-9a-f]{24}\/media_[0-9a-f-]{36}\.jpeg$/);
    assert.equal(storedAsset.metadataStripped, true);
    const rawDiskCiphertext = encryptedObjectStore.readRawDiskBytes(storedAsset.objectKey);
    assert.equal(
      rawDiskCiphertext[0] === 0xff && rawDiskCiphertext[1] === 0xd8,
      false,
      "object on disk must be AES-256-GCM ciphertext, not plaintext JPEG",
    );
    assert.equal(rawDiskCiphertext.includes(Buffer.from("Exif\0\0")), false);
    // Seed a derived artifact under the asset's derived prefix to prove prefix deletion too
    encryptedObjectStore.writeRawEncryptedObject(`${storedAsset.objectKey}.derived/thumb-256.jpeg`, Buffer.from("derived-thumb"));

    // 3. B05-R03: Reject public bucket, permanent links, excessive TTL, and mismatched audience/purpose
    for (const badBody of [
      { publicBucket: true, ttlSeconds: 60 },
      { permanentUrl: true, ttlSeconds: 60 },
      { ttlSeconds: 3600 },
    ]) {
      const badUrlRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/download-urls`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${TOKENS.ownerA}`,
          "content-type": "application/json",
          "x-purpose": "product_operation",
          "idempotency-key": `b05-bad-url-${randomUUID()}`,
        },
        body: JSON.stringify(badBody),
      });
      assert.equal(badUrlRes.status, 422);
    }

    const wrongAudienceRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/download-urls`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "product_operation",
        "idempotency-key": "b05-wrong-audience",
      },
      body: JSON.stringify({ audience: "consumer-other-2", ttlSeconds: 120 }),
    });
    assert.equal(wrongAudienceRes.status, 403);

    // Issue valid short-lived audience-bound & purpose-bound signed download URL
    const signedUrlRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/download-urls`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "product_operation",
        "idempotency-key": "b05-valid-download-url",
      },
      body: JSON.stringify({ ttlSeconds: 120 }),
    });
    assert.equal(signedUrlRes.status, 201);
    const { data: signedDownload } = await signedUrlRes.json();
    assert.match(signedDownload.downloadUrl, /^https:\/\/media-download\.ltm\.example\/v1\/media\/downloads\//);

    // Cross-actor & wrong-purpose replay of signed token must fail closed (401/404)
    const crossActorDownload = await fetch(`${apiBase}${signedDownload.apiDownloadPath}`, {
      headers: { authorization: `Bearer ${TOKENS.otherConsumerA}`, "x-purpose": "product_operation" },
    });
    assert.equal(crossActorDownload.status, 404);

    const wrongPurposeDownload = await fetch(`${apiBase}${signedDownload.apiDownloadPath}`, {
      headers: { authorization: `Bearer ${TOKENS.ownerA}`, "x-purpose": "age_transformation" },
    });
    assert.equal(wrongPurposeDownload.status, 401);

    // Owner with matching purpose downloads EXIF-stripped canonical JPEG
    const okDownload = await fetch(`${apiBase}${signedDownload.apiDownloadPath}`, {
      headers: { authorization: `Bearer ${TOKENS.ownerA}`, "x-purpose": "product_operation" },
    });
    assert.equal(okDownload.status, 200);
    assert.equal(okDownload.headers.get("cache-control"), "private, no-store");
    const downloadedBytes = Buffer.from(await okDownload.arrayBuffer());
    assert.equal(downloadedBytes[0], 0xff);
    assert.equal(downloadedBytes[1], 0xd8);
    assert.equal(downloadedBytes.includes(Buffer.from("Exif\0\0")), false, "downloaded canonical JPEG must have EXIF stripped");
    assert.equal(sha256(downloadedBytes), storedAsset.canonicalSha256);

    // 4. B05-R02 & Constraint #3: Legal hold requires reason, authority, and future expiresAt; blocks deletion until released
    const missingExpiryHold = await fetch(`${apiBase}/v1/media/assets/${assetId}/legal-holds`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.privacyOfficerA}`,
        "content-type": "application/json",
        "x-purpose": "privacy_compliance",
        "idempotency-key": "b05-hold-no-expiry",
      },
      body: JSON.stringify({ reason: "litigation preservation", authority: "court-order-2026-88" }),
    });
    assert.equal(missingExpiryHold.status, 422);

    const holdExpiresAt = new Date(currentNow.getTime() + 7 * 86_400_000).toISOString();
    const placedHoldRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/legal-holds`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.privacyOfficerA}`,
        "content-type": "application/json",
        "x-purpose": "privacy_compliance",
        "idempotency-key": "b05-hold-place-1",
      },
      body: JSON.stringify({
        reason: "active dispute preservation order",
        authority: "legal-counsel-ticket-2026-901",
        expiresAt: holdExpiresAt,
      }),
    });
    assert.equal(placedHoldRes.status, 201);
    const { data: placedHoldData } = await placedHoldRes.json();
    const holdId = placedHoldData.legalHold.holdId;
    assert.match(holdId, /^hold_/);

    // Deletion while legal hold is active must fail with 409 VERSION_CONFLICT
    const blockedByHold = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "data_deletion",
        "idempotency-key": "b05-del-during-hold",
      },
      body: JSON.stringify({ reason: "user requested deletion during hold" }),
    });
    assert.equal(blockedByHold.status, 409);

    // Release legal hold with reason & authority
    const releasedHoldRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/legal-holds/${holdId}/release`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.privacyOfficerA}`,
        "content-type": "application/json",
        "x-purpose": "privacy_compliance",
        "idempotency-key": "b05-hold-release-1",
      },
      body: JSON.stringify({
        reason: "dispute resolved and preservation lifted",
        authority: "legal-counsel-release-2026-902",
      }),
    });
    assert.equal(releasedHoldRes.status, 200);
    assert.ok((await releasedHoldRes.json()).data.legalHold.releasedAt);

    // D5 check: Broker-direct legal hold (not recorded in API runtime table) also maps 409 LEGAL_HOLD_ACTIVE -> 409 VERSION_CONFLICT with 0 false alerts!
    const directBrokerHold = await broker.placeMediaLegalHold(
      { actorId: "privacy-officer-a", tenantId: tenantA, roles: ["privacy_officer"], purpose: "privacy_compliance" },
      assetId,
      {
        reason: "direct broker hold test",
        authority: "court-subpoena-2026-99",
        expiresAt: holdExpiresAt,
        idempotencyKey: "b05-direct-broker-hold-place-1",
      },
    );
    const blockedByDirectBrokerHold = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "data_deletion",
        "idempotency-key": "b05-del-during-direct-broker-hold",
      },
      body: JSON.stringify({ reason: "user requested deletion during direct broker hold" }),
    });
    assert.equal(blockedByDirectBrokerHold.status, 409);
    const alertsAfterHoldBlock = await (
      await fetch(`${apiBase}/v1/media/lifecycle/alerts`, {
        headers: { authorization: `Bearer ${TOKENS.privacyOfficerA}`, "x-purpose": "privacy_compliance" },
      })
    ).json();
    assert.equal(alertsAfterHoldBlock.data.alerts.length, 0);
    await broker.releaseMediaLegalHold(
      { actorId: "privacy-officer-a", tenantId: tenantA, roles: ["privacy_officer"], purpose: "privacy_compliance" },
      assetId,
      directBrokerHold.holdId,
      {
        reason: "direct broker hold lifted",
        authority: "court-subpoena-release-2026-100",
        idempotencyKey: "b05-direct-broker-hold-release-1",
      },
    );

    // 5. B05-R04 & B05-R05 Negative Cases:
    // (a) 对象存储删除部分失败 -> fails closed and enters manual alert queue
    encryptedObjectStore.simulatePartialDeleteFailure = true;
    const partialS3FailRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "data_deletion",
        "idempotency-key": "b05-del-partial-s3-fail",
      },
      body: JSON.stringify({ reason: "user permanent erase" }),
    });
    assert.equal(partialS3FailRes.status, 503);
    encryptedObjectStore.simulatePartialDeleteFailure = false;

    // (b) CDN 仍缓存旧文件 -> fails closed and enters manual alert queue
    cdnStaleCachePending = true;
    const cdnStaleRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "data_deletion",
        "idempotency-key": "b05-del-cdn-stale",
      },
      body: JSON.stringify({ reason: "user permanent erase" }),
    });
    assert.equal(cdnStaleRes.status, 503);
    cdnStaleCachePending = false;

    // (c) 供应商删除 API 超时 & 供应商仅返回未签名 HTTP 200 -> both fail closed and enter manual alert queue
    providerTimeout = true;
    const providerTimeoutRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "data_deletion",
        "idempotency-key": "b05-del-provider-timeout",
      },
      body: JSON.stringify({ reason: "user permanent erase" }),
    });
    assert.equal(providerTimeoutRes.status, 503);
    providerTimeout = false;

    providerUnsignedAckOnly = true;
    const providerUnsignedRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "data_deletion",
        "idempotency-key": "b05-del-provider-unsigned",
      },
      body: JSON.stringify({ reason: "user permanent erase" }),
    });
    assert.equal(providerUnsignedRes.status, 503);
    providerUnsignedAckOnly = false;

    // 6. B05-R04 Happy-Path Complete Cross-Store Deletion: S3 primary + S3 derived + CDN + Search + Queue + Logs + Backup + Provider
    const completeDeleteRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.ownerA}`,
        "content-type": "application/json",
        "x-purpose": "data_deletion",
        "idempotency-key": "b05-del-complete-success",
      },
      body: JSON.stringify({ reason: "user verified permanent erase" }),
    });
    assert.equal(completeDeleteRes.status, 200);
    const { data: deletionBundle } = await completeDeleteRes.json();
    assert.equal(deletionBundle.deletion.state, "deleted");
    assert.equal(deletionBundle.deletion.targetReceipts.length, 8);
    assert.deepEqual(deletionBundle.deletion.deletionTargets, [
      "s3-primary",
      "s3-derived",
      "cdn-cache",
      "search-index",
      "task-queue",
      "log-reference-scrubber",
      "backup-vault",
      "ai-provider",
    ]);

    // Verify GET deletion receipt API & verify deleted asset is physically absent on disk and un-downloadable
    const getReceiptRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      headers: { authorization: `Bearer ${TOKENS.ownerA}`, "x-purpose": "product_operation" },
    });
    assert.equal(getReceiptRes.status, 200);
    assert.equal((await getReceiptRes.json()).data.deletion.targetReceipts.length, 8);

    const postDeleteDownload = await fetch(`${apiBase}${signedDownload.apiDownloadPath}`, {
      headers: { authorization: `Bearer ${TOKENS.ownerA}`, "x-purpose": "product_operation" },
    });
    assert.equal(postDeleteDownload.status, 404);
    assert.equal((await encryptedObjectStore.verifyAbsent({ objectKey: storedAsset.objectKey, maximumObjects: 10 })).absent, true);
    assert.equal((await encryptedObjectStore.verifyAbsent({ prefix: `${storedAsset.objectKey}.derived/`, maximumObjects: 10 })).absent, true);

    // 7. B05-R05: Orphan scan detects unreferenced object & Maintenance expires overdue assets
    const secondUpload = await uploadFixtureJpeg(TOKENS.ownerA, "b05-expiring-2");
    assert.equal(secondUpload.completeRes.status, 200);
    const { assetId: expiringAssetId } = await secondUpload.completeRes.json();
    const expiringRecord = await brokerPgStore.getAsset(expiringAssetId);
    const tenantPrefix = expiringRecord.objectKey.slice(0, expiringRecord.objectKey.lastIndexOf("/") + 1);
    const orphanKey = `${tenantPrefix}orphan_unreferenced_${randomUUID()}.jpeg`;
    encryptedObjectStore.writeRawEncryptedObject(orphanKey, Buffer.from("orphan-ciphertext-probe"));

    const orphanScanRes = await fetch(`${apiBase}/v1/media/lifecycle/orphan-scan`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.privacyOfficerA}`,
        "content-type": "application/json",
        "x-purpose": "privacy_compliance",
        "idempotency-key": "b05-orphan-scan-1",
      },
      body: JSON.stringify({ maximumObjects: 500 }),
    });
    assert.equal(orphanScanRes.status, 200);
    const { data: orphanScanData } = await orphanScanRes.json();
    assert.deepEqual(orphanScanData.orphanObjectKeys, [orphanKey]);
    assert.match(orphanScanData.alertId, /^media-alert-/);

    // Advance clock 31 days past 30-day raw retention -> automatic expiry deletion via maintenance endpoint
    currentNow = new Date(currentNow.getTime() + 31 * 86_400_000);
    const maintenanceRes = await fetch(`${apiBase}/v1/media/lifecycle/maintenance`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.adminA}`,
        "content-type": "application/json",
        "x-purpose": "product_operation",
        "idempotency-key": "b05-maintenance-1",
      },
      body: JSON.stringify({ limit: 100 }),
    });
    assert.equal(maintenanceRes.status, 200);
    const { data: maintenanceData } = await maintenanceRes.json();
    assert.equal(maintenanceData.expiredQueued, 1);
    assert.ok(maintenanceData.reconciled >= 1);
    assert.equal((await brokerPgStore.getAsset(expiringAssetId)).state, "deleted");

    // 8. Verify PostgreSQL 17 manual alert queue & FORCE ROW LEVEL SECURITY cross-tenant isolation + zero raw media in logs
    const alertsTenantARes = await fetch(`${apiBase}/v1/media/lifecycle/alerts`, {
      headers: { authorization: `Bearer ${TOKENS.privacyOfficerA}`, "x-purpose": "privacy_compliance" },
    });
    assert.equal(alertsTenantARes.status, 200);
    const alertsA = (await alertsTenantARes.json()).data.alerts;
    assert.ok(alertsA.length >= 5, "all partial S3, stale CDN, provider timeout, unsigned provider, and orphan gaps must enter alert queue");

    const alertsTenantBRes = await fetch(`${apiBase}/v1/media/lifecycle/alerts`, {
      headers: { authorization: `Bearer ${TOKENS.adminB}`, "x-purpose": "privacy_compliance" },
    });
    assert.equal(alertsTenantBRes.status, 200);
    assert.deepEqual((await alertsTenantBRes.json()).data.alerts, []);

    const crossTenantReceiptRes = await fetch(`${apiBase}/v1/media/assets/${assetId}/deletion-receipts`, {
      headers: { authorization: `Bearer ${TOKENS.adminB}`, "x-purpose": "privacy_compliance" },
    });
    assert.equal(crossTenantReceiptRes.status, 404);

    // Deterministic Constraint #1: Ensure application logs contain zero raw JPEG base64 or Exif markers
    const joinedLogs = capturedLogs.join("\n");
    assert.equal(joinedLogs.includes("Exif"), false);
    assert.equal(joinedLogs.includes(uploaded.exifJpeg.toString("base64").slice(0, 32)), false);
  },
);
