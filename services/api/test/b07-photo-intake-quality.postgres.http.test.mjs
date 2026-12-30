import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import pg from "pg";

import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  PostgresLifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  BrokerError,
  ClientIntegrationBroker,
  DigestBearerAuthenticator,
  JpegJsNormalizer,
  createBrokerHttpServer,
  sha256,
} from "../../client-integration-broker/dist/index.js";
import {
  HttpResumableUploadBroker,
  StaticTokenAuthenticator,
  createApiServer,
} from "../dist/index.js";

const brokerRequire = createRequire(new URL("../../client-integration-broker/package.json", import.meta.url));
const jpeg = brokerRequire("jpeg-js");

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const adminConnectionString =
  process.env.LTM_IDENTITY_TEST_POSTGRES_ADMIN_URL ??
  process.env.LTM_PHOTO_TEST_POSTGRES_URL ??
  connectionString;

class PostgresBrokerStore {
  #pool;
  constructor(pool) {
    this.#pool = pool;
  }

  static async initialize(pool) {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS public.b07_broker_idempotency (
        scope_key text PRIMARY KEY,
        fingerprint text NOT NULL,
        state text NOT NULL CHECK (state IN ('running', 'completed')),
        response jsonb,
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      CREATE TABLE IF NOT EXISTS public.b07_broker_uploads (
        upload_id text PRIMARY KEY,
        version integer NOT NULL CHECK (version > 0),
        state jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      CREATE TABLE IF NOT EXISTS public.b07_broker_assets (
        media_reference text PRIMARY KEY,
        version integer NOT NULL CHECK (version > 0),
        record jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      CREATE TABLE IF NOT EXISTS public.b07_broker_objects (
        object_key text PRIMARY KEY,
        bytes bytea NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      CREATE TABLE IF NOT EXISTS public.b07_broker_multipart (
        provider_upload_id text NOT NULL,
        object_key text NOT NULL,
        part_number integer NOT NULL,
        bytes bytea NOT NULL,
        PRIMARY KEY (provider_upload_id, part_number)
      );
    `);
    return new PostgresBrokerStore(pool);
  }

  async execute(operation, key, fingerprint, work) {
    const scopeKey = `${operation}:${key}`;
    const existing = await this.#pool.query(
      "SELECT fingerprint, state, response FROM public.b07_broker_idempotency WHERE scope_key = $1",
      [scopeKey],
    );
    if (existing.rows[0] !== undefined) {
      if (existing.rows[0].fingerprint !== fingerprint) {
        throw new BrokerError("IDEMPOTENCY_CONFLICT", "idempotency fingerprint mismatch", 409, false);
      }
      if (existing.rows[0].state === "completed") return existing.rows[0].response;
    } else {
      await this.#pool.query(
        "INSERT INTO public.b07_broker_idempotency (scope_key, fingerprint, state) VALUES ($1, $2, 'running')",
        [scopeKey, fingerprint],
      );
    }
    try {
      const response = await work();
      await this.#pool.query(
        "UPDATE public.b07_broker_idempotency SET state = 'completed', response = $2::jsonb WHERE scope_key = $1",
        [scopeKey, JSON.stringify(response)],
      );
      return response;
    } catch (error) {
      await this.#pool.query("DELETE FROM public.b07_broker_idempotency WHERE scope_key = $1", [scopeKey]);
      throw error;
    }
  }

  async create(state) {
    await this.#pool.query(
      "INSERT INTO public.b07_broker_uploads (upload_id, version, state) VALUES ($1, $2, $3::jsonb)",
      [state.uploadId, state.version, JSON.stringify(state)],
    );
  }

  async get(uploadId) {
    const res = await this.#pool.query("SELECT state FROM public.b07_broker_uploads WHERE upload_id = $1", [uploadId]);
    return res.rows[0]?.state;
  }

  async compareAndSwap(uploadId, expectedVersion, state) {
    const res = await this.#pool.query(
      "UPDATE public.b07_broker_uploads SET version = $3, state = $4::jsonb WHERE upload_id = $1 AND version = $2",
      [uploadId, expectedVersion, state.version, JSON.stringify(state)],
    );
    return res.rowCount === 1;
  }

  async withUploadLease(_uploadId, work) {
    return work();
  }

  async createAvailableAsset(asset) {
    const existing = await this.getAsset(asset.mediaReference);
    if (existing !== undefined) return existing;
    await this.#pool.query(
      "INSERT INTO public.b07_broker_assets (media_reference, version, record) VALUES ($1, $2, $3::jsonb)",
      [asset.mediaReference, asset.version, JSON.stringify(asset)],
    );
    return asset;
  }

  async getAsset(mediaReference) {
    const res = await this.#pool.query(
      "SELECT record FROM public.b07_broker_assets WHERE media_reference = $1",
      [mediaReference],
    );
    return res.rows[0]?.record;
  }

  async compareAndSwapAsset(mediaReference, expectedVersion, asset) {
    const res = await this.#pool.query(
      "UPDATE public.b07_broker_assets SET version = $3, record = $4::jsonb WHERE media_reference = $1 AND version = $2",
      [mediaReference, expectedVersion, asset.version, JSON.stringify(asset)],
    );
    return res.rowCount === 1;
  }

  async withAssetLease(_mediaReference, work) {
    return work();
  }

  async listAssets({ limit }) {
    const res = await this.#pool.query(
      "SELECT record FROM public.b07_broker_assets ORDER BY media_reference ASC LIMIT $1",
      [limit],
    );
    return { assets: res.rows.map((r) => r.record) };
  }

  async readiness() {
    return true;
  }

  async close() {}
}

class PostgresObjectStore {
  #pool;
  constructor(pool) {
    this.#pool = pool;
  }
  async create({ objectKey }) {
    return `mp_${sha256(`${objectKey}:${randomUUID()}`).slice(0, 24)}`;
  }
  async putPart({ objectKey, providerUploadId, partNumber, bytes, sha256Base64 }) {
    await this.#pool.query(
      "INSERT INTO public.b07_broker_multipart (provider_upload_id, object_key, part_number, bytes) VALUES ($1, $2, $3, $4)",
      [providerUploadId, objectKey, partNumber, Buffer.from(bytes)],
    );
    return { etag: `etag-${partNumber}`, sha256Base64 };
  }
  async complete({ objectKey, providerUploadId, parts }) {
    const res = await this.#pool.query(
      "SELECT part_number, bytes FROM public.b07_broker_multipart WHERE provider_upload_id = $1 ORDER BY part_number ASC",
      [providerUploadId],
    );
    const byNum = new Map(res.rows.map((r) => [Number(r.part_number), Buffer.from(r.bytes)]));
    const combined = Buffer.concat(parts.map((p) => byNum.get(p.partNumber) ?? Buffer.alloc(0)));
    await this.#pool.query(
      "INSERT INTO public.b07_broker_objects (object_key, bytes) VALUES ($1, $2) ON CONFLICT (object_key) DO UPDATE SET bytes = EXCLUDED.bytes",
      [objectKey, combined],
    );
    await this.#pool.query("DELETE FROM public.b07_broker_multipart WHERE provider_upload_id = $1", [providerUploadId]);
  }
  async read({ objectKey }) {
    const res = await this.#pool.query("SELECT bytes FROM public.b07_broker_objects WHERE object_key = $1", [objectKey]);
    if (res.rows[0] === undefined) throw new Error("object missing");
    const buf = Buffer.from(res.rows[0].bytes);
    return (async function* () {
      yield buf;
    })();
  }
  async replace({ objectKey, bytes }) {
    await this.#pool.query(
      "INSERT INTO public.b07_broker_objects (object_key, bytes) VALUES ($1, $2) ON CONFLICT (object_key) DO UPDATE SET bytes = EXCLUDED.bytes",
      [objectKey, Buffer.from(bytes)],
    );
  }
  async abort({ providerUploadId }) {
    await this.#pool.query("DELETE FROM public.b07_broker_multipart WHERE provider_upload_id = $1", [providerUploadId]);
  }
  async delete({ objectKey }) {
    await this.#pool.query("DELETE FROM public.b07_broker_objects WHERE object_key = $1", [objectKey]);
  }
  async deleteVerified({ objectKey }) {
    await this.delete({ objectKey });
    return {
      state: "deleted",
      deletedVersions: 1,
      deletedMarkers: 0,
      verifiedAbsent: true,
      evidenceSha256: "a".repeat(64),
    };
  }
  async verifyAbsent({ objectKey }) {
    const res = await this.#pool.query("SELECT 1 FROM public.b07_broker_objects WHERE object_key = $1", [objectKey]);
    return { absent: res.rowCount === 0, objectCount: res.rowCount ?? 0, evidenceSha256: "b".repeat(64) };
  }
  async listObjectKeys({ prefix, maximumObjects }) {
    const res = await this.#pool.query(
      "SELECT object_key FROM public.b07_broker_objects WHERE object_key LIKE $1 ORDER BY object_key ASC LIMIT $2",
      [`${prefix}%`, maximumObjects],
    );
    return res.rows.map((r) => r.object_key);
  }
  async readiness() {
    return true;
  }
}

function renderTestPortraitJpeg({ width, height, mode, quality = 92, withExifGps = false }) {
  const rgba = new Uint8Array(width * height * 4);
  const cx = width * 0.5;
  const cy = height * 0.45;
  const rx = width * 0.23;
  const ry = height * 0.29;
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = (y * width + x) * 4;
      if (mode === "blurry_low_light") {
        const darkSmooth = Math.round(15 + 3 * Math.sin(x / 35));
        rgba[idx] = darkSmooth;
        rgba[idx + 1] = darkSmooth;
        rgba[idx + 2] = darkSmooth;
        rgba[idx + 3] = 255;
        continue;
      }
      if (mode === "two_person_sharp") {
        const dx1 = (x - width * 0.26) / (width * 0.16);
        const dy1 = (y - height * 0.36) / (height * 0.22);
        const dx2 = (x - width * 0.74) / (width * 0.16);
        const dy2 = (y - height * 0.58) / (height * 0.22);
        if (dx1 * dx1 + dy1 * dy1 <= 1) {
          const leftDetail = (Math.floor(x / 5) + Math.floor(y / 7)) % 2 === 0 ? 215 : 70;
          rgba[idx] = leftDetail;
          rgba[idx + 1] = Math.max(40, leftDetail - 25);
          rgba[idx + 2] = Math.min(245, leftDetail + 15);
        } else if (dx2 * dx2 + dy2 * dy2 <= 1) {
          const rightDetail = (Math.floor(x / 7) + Math.floor(y / 5)) % 2 === 0 ? 60 : 195;
          rgba[idx] = Math.max(30, rightDetail - 20);
          rgba[idx + 1] = rightDetail;
          rgba[idx + 2] = Math.min(240, rightDetail + 25);
        } else {
          const studioWall = Math.round(96 + (x / width) * 60);
          rgba[idx] = studioWall;
          rgba[idx + 1] = studioWall + 12;
          rgba[idx + 2] = studioWall;
        }
        rgba[idx + 3] = 255;
        continue;
      }
      const dx = (x - cx) / rx;
      const dy = (y - cy) / ry;
      if (dx * dx + dy * dy <= 1) {
        const detail = (Math.floor(x / 6) + Math.floor(y / 6)) % 2 === 0 ? 188 : 88;
        rgba[idx] = detail;
        rgba[idx + 1] = Math.min(240, detail + 16);
        rgba[idx + 2] = Math.max(36, detail - 16);
      } else {
        const bg = Math.round(134 + (y / height - 0.5) * 14);
        rgba[idx] = bg;
        rgba[idx + 1] = bg;
        rgba[idx + 2] = bg + 5;
      }
      rgba[idx + 3] = 255;
    }
  }
  const encoded = Buffer.from(jpeg.encode({ data: rgba, width, height }, quality).data);
  if (!withExifGps) return encoded;
  const exifPayload = Buffer.concat([
    Buffer.from("Exif\0\0", "ascii"),
    Buffer.from([
      0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,
      0x01, 0x00,
      0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00,
    ]),
    Buffer.from("GPS:39.9042N,116.4074E", "ascii"),
  ]);
  const segLen = exifPayload.byteLength + 2;
  const header = Buffer.from([0xff, 0xe1, (segLen >> 8) & 0xff, segLen & 0xff]);
  return Buffer.concat([encoded.subarray(0, 2), header, exifPayload, encoded.subarray(2)]);
}

test(
  "B07 live PostgreSQL 17 + Broker HTTP E2E: 4 capture channels, EXIF removal, per-person consent, duplicate quota guard, retake guidance, low-score override, legacy B07 capability preflight enforcement & trusted outcome refund attribution",
  async () => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B07 PostgreSQL HTTP verification");

    const adminPool = new Pool({ connectionString: adminConnectionString, max: 6 });
    const tempDir = mkdtempSync(join(tmpdir(), "ltm-b07-pg-e2e-"));
    const workloadToken = `b07-workload-secret-${randomUUID()}-token`;
    const workloadTokenFile = join(tempDir, "broker-workload-token");
    writeFileSync(workloadTokenFile, `${workloadToken}\n`, { mode: 0o400 });
    chmodSync(workloadTokenFile, 0o400);

    const { publicKey: idPubKey, privateKey: idPrivKey } = generateKeyPairSync("ed25519");
    const tenantId = `b07-tenant-${randomUUID().slice(0, 8)}`;
    const consumerId = "consumer-b07-main";
    const spouseId = "spouse-b07-2";
    const studioOpId = "studio-op-b07";
    const partnerAdminId = "partner-admin-b07";
    const generationWorkerId = "generation-worker-b07";

    let nextDetectedFaceCount = 1;
    const brokerStore = await PostgresBrokerStore.initialize(adminPool);
    const objectStore = new PostgresObjectStore(adminPool);

    const broker = new ClientIntegrationBroker({
      wechat: { exchange: async () => { throw new Error("unused"); }, readiness: async () => true },
      identity: {
        createSession: async () => { throw new Error("unused"); },
        refreshSession: async () => { throw new Error("unused"); },
        revokeSession: async () => undefined,
        readiness: async () => true,
      },
      idempotency: brokerStore,
      uploads: brokerStore,
      assets: brokerStore,
      objects: objectStore,
      jpegNormalizer: new JpegJsNormalizer(),
      safetyScanner: {
        scan: async (input) => ({
          version: "ltm.media-safety-evidence.v2",
          requestNonce: `nonce-${randomUUID().slice(0, 12)}`,
          evidenceId: `scan-ev-${randomUUID().slice(0, 12)}`,
          provider: "b07-safety-scanner",
          tenantId: input.tenantId,
          actorId: input.actorId,
          mediaReference: input.mediaReference,
          canonicalSha256: input.canonicalSha256,
          malwareState: "clean",
          contentPolicyState: "allowed",
          faceCount: nextDetectedFaceCount,
          faceSubjectReferences: Array.from({ length: nextDetectedFaceCount }, (_, i) => `face_ref_${i + 1}`),
          assessedAt: new Date().toISOString(),
        }),
        approveParticipants: async (input) => ({
          version: "ltm.media-participant-mapping.v2",
          requestNonce: `map-${randomUUID().slice(0, 12)}`,
          evidenceId: `map-ev-${randomUUID().slice(0, 12)}`,
          provider: "b07-safety-scanner",
          tenantId: input.tenantId,
          actorId: input.actorId,
          mediaReference: input.mediaReference,
          canonicalSha256: input.canonicalSha256,
          scanEvidenceId: input.scanEvidence.evidenceId,
          participantIds: input.participantIds,
          faceSubjectReferences: input.scanEvidence.faceSubjectReferences,
          state: "approved",
          assessedAt: new Date().toISOString(),
        }),
        readiness: async () => true,
      },
    });

    const brokerHttp = createBrokerHttpServer({
      broker,
      workloadAuthenticator: new DigestBearerAuthenticator([sha256(workloadToken)]),
    });
    brokerHttp.listen(0, "127.0.0.1");
    await once(brokerHttp, "listening");
    const brokerAddr = brokerHttp.address();
    const brokerBaseUrl = `http://127.0.0.1:${brokerAddr.port}`;

    const runtime = await PostgresLifeTimeMachineRuntime.connect({
      connectionString,
      allowLegacyConsentPolicy: true,
      applicationName: "ltm-b07-pg17-http-test",
      trustedEvidenceKeys: [
        {
          issuer: "identity-verifier",
          provider: "identity-registry",
          keyId: "identity-key-1",
          algorithm: "Ed25519",
          publicKeyPem: idPubKey.export({ format: "pem", type: "spki" }).toString(),
          allowedScopes: ["identity.*"],
          allowedEnvironments: ["sandbox"],
        },
      ],
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
    });

    const uploadClient = new HttpResumableUploadBroker({
      baseUrl: brokerBaseUrl,
      workloadTokenFile,
      allowInsecureLoopback: true,
    });

    const tokens = {
      consumer: "b07-consumer-bearer-token-0001",
      studio: "b07-studio-operator-token-0002",
      partner: "b07-partner-admin-token-0003",
      generationWorker: "b07-generation-worker-token-0004",
    };

    const authenticator = new StaticTokenAuthenticator([
      {
        token: tokens.consumer,
        actorId: consumerId,
        tenantId,
        roles: ["consumer"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: tokens.studio,
        actorId: studioOpId,
        tenantId,
        roles: ["studio_operator"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: tokens.partner,
        actorId: partnerAdminId,
        tenantId,
        roles: ["partner_admin"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: tokens.generationWorker,
        actorId: generationWorkerId,
        tenantId,
        roles: ["service_account"],
        allowedPurposes: ["age_transformation"],
      },
    ]);

    const apiServer = createApiServer({
      runtime,
      capabilityRegistry: createCapabilityRegistry(),
      authenticator,
      clientIntegrations: { resumableUploads: uploadClient },
    });
    apiServer.listen(0, "127.0.0.1");
    await once(apiServer, "listening");
    const apiAddr = apiServer.address();
    const apiBaseUrl = `http://127.0.0.1:${apiAddr.port}`;

    async function callApi(method, path, { token = tokens.consumer, idem, body } = {}) {
      const res = await fetch(`${apiBaseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "x-purpose": "age_transformation",
          ...(idem ? { "idempotency-key": idem } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const json = await res.json();
      return { status: res.status, json };
    }

    async function uploadPhotoForActor(principal, bytes, faces = 1) {
      nextDetectedFaceCount = faces;
      const digest = sha256(bytes);
      const created = await broker.createUpload(principal, {
        fileSize: bytes.byteLength,
        fileDigest: digest,
        digestAlgorithm: "sha256",
        contentType: "image/jpeg",
        clientRequestId: `req-${randomUUID().slice(0, 10)}`,
        idempotencyKey: `create-${randomUUID()}`,
      });
      await broker.appendUpload(principal, {
        uploadId: created.uploadId,
        bytes,
        start: 0,
        end: bytes.byteLength - 1,
        total: bytes.byteLength,
        idempotencyKey: `append-${randomUUID()}`,
      });
      const completed = await broker.completeUpload(principal, {
        uploadId: created.uploadId,
        fileDigest: digest,
        digestAlgorithm: "sha256",
        idempotencyKey: `complete-${randomUUID()}`,
      });
      return completed.mediaReference;
    }

    const future = new Date(Date.now() + 24 * 3600_000).toISOString();
    const identitySys = {
      actorId: "identity-service",
      tenantId,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      purpose: "age_transformation",
      requestId: "b07-seed-participants",
    };

    async function registerParticipantWithConsent(participantId, ownerActorId, assetIds) {
      const mutation = {
        operation: "participant.register",
        tenantId,
        participantId,
        ownerActorId,
        minorStatus: "adult",
        expiresAt: future,
        expectedVersion: null,
      };
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: `ev-${participantId}-${randomUUID().slice(0, 8)}`,
          tenantId,
          issuer: "identity-verifier",
          provider: "identity-registry",
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: "f".repeat(64),
          issuedAt: new Date(Date.now() - 30_000).toISOString(),
          expiresAt: future,
          nonce: `nonce-${randomUUID()}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: "identity-key-1",
        },
        idPrivKey.export({ format: "pem", type: "pkcs8" }).toString(),
      );
      const participantIdentitySys = {
        ...identitySys,
        operationId: `register-${participantId}`,
      };
      await runtime.registerExternalEvidence(participantIdentitySys, {
        evidence: ev,
        idempotencyKey: `reg-ev-${ev.evidenceId}`,
      });
      await runtime.registerParticipant(participantIdentitySys, {
        participantId,
        ownerActorId,
        minorStatus: "adult",
        expiresAt: future,
        expectedVersion: null,
        evidenceId: ev.evidenceId,
        idempotencyKey: `reg-part-${participantId}`,
      });

      const ownerCtx = {
        actorId: ownerActorId,
        tenantId,
        roles: ["consumer"],
        purpose: "age_transformation",
        requestId: `grant-${participantId}`,
      };
      for (const assetId of assetIds) {
        await runtime.grantConsent(ownerCtx, {
          participantId,
          grantorCapacity: "self",
          purpose: "age_transformation",
          scope: { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] },
          policyVersion: "privacy-v2",
          evidenceHash: "d".repeat(64),
          idempotencyKey: `consent-${participantId}-${assetId}`,
        });
      }
    }

    try {
      const consumerPrincipal = {
        actorId: consumerId,
        tenantId,
        roles: ["consumer"],
        purpose: "age_transformation",
      };
      const studioPrincipal = {
        actorId: studioOpId,
        tenantId,
        roles: ["studio_operator"],
        purpose: "age_transformation",
      };
      const partnerPrincipal = {
        actorId: partnerAdminId,
        tenantId,
        roles: ["partner_admin"],
        purpose: "age_transformation",
      };

      const sharpWithGps = renderTestPortraitJpeg({
        width: 768,
        height: 960,
        mode: "sharp",
        quality: 92,
        withExifGps: true,
      });
      assert.equal(sharpWithGps.includes(Buffer.from("GPS:39.9042N")), true);

      const assetAlbum = await uploadPhotoForActor(consumerPrincipal, sharpWithGps, 1);
      const reencodedDuplicate = renderTestPortraitJpeg({
        width: 768,
        height: 960,
        mode: "sharp",
        quality: 75,
        withExifGps: false,
      });
      const assetDup1 = await uploadPhotoForActor(consumerPrincipal, reencodedDuplicate, 1);
      const assetDup2 = await uploadPhotoForActor(consumerPrincipal, sharpWithGps, 1);
      const assetDupLegacyCap = await uploadPhotoForActor(consumerPrincipal, sharpWithGps, 1);

      const groupPhoto = renderTestPortraitJpeg({ width: 840, height: 960, mode: "two_person_sharp", quality: 90 });
      const assetGroup = await uploadPhotoForActor(consumerPrincipal, groupPhoto, 2);

      const deformedPhoto = renderTestPortraitJpeg({ width: 1200, height: 36, mode: "sharp", quality: 90 });
      const assetDeformed = await uploadPhotoForActor(consumerPrincipal, deformedPhoto, 1);

      const blurryDarkPhoto = renderTestPortraitJpeg({ width: 640, height: 800, mode: "blurry_low_light", quality: 85 });
      const assetLowScore = await uploadPhotoForActor(consumerPrincipal, blurryDarkPhoto, 1);
      const assetLowScoreLegacyCap = await uploadPhotoForActor(consumerPrincipal, blurryDarkPhoto, 1);

      const studioPhoto = renderTestPortraitJpeg({ width: 720, height: 960, mode: "sharp", quality: 91 });
      const assetStudio = await uploadPhotoForActor(studioPrincipal, studioPhoto, 1);
      const partnerPhoto = renderTestPortraitJpeg({ width: 720, height: 960, mode: "sharp", quality: 91 });
      const assetPartner = await uploadPhotoForActor(partnerPrincipal, partnerPhoto, 1);

      const studioCustomerId = "customer-studio-b07";
      const partnerCustomerId = "customer-partner-b07";

      await registerParticipantWithConsent(consumerId, consumerId, [
        assetAlbum,
        assetDup1,
        assetDup2,
        assetDupLegacyCap,
        assetGroup,
        assetDeformed,
        assetLowScore,
        assetLowScoreLegacyCap,
      ]);
      await registerParticipantWithConsent(spouseId, spouseId, [assetGroup]);
      await registerParticipantWithConsent(studioCustomerId, studioCustomerId, [assetStudio]);
      await registerParticipantWithConsent(partnerCustomerId, partnerCustomerId, [assetPartner]);

      // 1. Constraint #1 & B07-R04 Guard: Reject prohibited race/health/personality/insurance inference & unannounced face search
      const prohibitedRace = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-prohibited-race",
        body: {
          assetId: assetAlbum,
          channel: "album",
          participants: [{ participantId: consumerId, relationship: "self" }],
          insuranceRisk: true,
        },
      });
      assert.equal(prohibitedRace.status, 422);
      assert.match(prohibitedRace.json.error.message, /PROHIBITED_BIOMETRIC_INFERENCE/);

      const biometricSearchBlocked = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-biometric-search",
        body: {
          assetId: assetAlbum,
          channel: "camera",
          participants: [{ participantId: consumerId, relationship: "self" }],
          enableFaceSearch: true,
        },
      });
      assert.equal(biometricSearchBlocked.status, 403);
      assert.match(biometricSearchBlocked.json.error.message, /UNANNOUNCED_BIOMETRIC_SEARCH_FORBIDDEN/);

      // 2. B07-R01 Channel Role Enforcement
      const unauthorizedStudio = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-unauth-studio",
        body: {
          assetId: assetAlbum,
          channel: "studio_import",
          studioSessionId: "studio-sess-1",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(unauthorizedStudio.status, 403);

      // 3. Happy Path B07-R01..R05 + D06-B07 Request-Fingerprint Idempotency
      const acceptedAlbum = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-accept-album-1",
        body: {
          assetId: assetAlbum,
          channel: "album",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(acceptedAlbum.status, 200);
      assert.equal(acceptedAlbum.json.data.state, "accepted");
      assert.equal(acceptedAlbum.json.data.decision, "pass");
      assert.equal(acceptedAlbum.json.data.lineage.exifGpsRemoved, true);

      // Exact same Idempotency-Key + same body replays 200; mutated channel on same key fails closed with 409 IDEMPOTENCY_CONFLICT!
      const replaySameKey = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-accept-album-1",
        body: {
          assetId: assetAlbum,
          channel: "album",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(replaySameKey.status, 200);

      const mutatedSameKey = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-accept-album-1",
        body: {
          assetId: assetAlbum,
          channel: "camera",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(mutatedSameKey.status, 409);
      assert.equal(mutatedSameKey.json.error.code, "IDEMPOTENCY_CONFLICT");

      // Re-accepting already-accepted assetId under a different Idempotency-Key fails closed with 409 VERSION_CONFLICT
      const reacceptDiffKey = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-accept-album-different-key",
        body: {
          assetId: assetAlbum,
          channel: "album",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(reacceptDiffKey.status, 409);
      assert.equal(reacceptDiffKey.json.error.code, "VERSION_CONFLICT");

      // Verify stored canonical JPEG in PostgreSQL bytea has ZERO GPS bytes
      const storedObjRows = await adminPool.query("SELECT bytes FROM public.b07_broker_objects");
      for (const row of storedObjRows.rows) {
        assert.equal(Buffer.from(row.bytes).includes(Buffer.from("GPS:39.9042N")), false);
      }

      // Studio & Partner channels succeed for authorized studio_operator and partner_admin
      const acceptedStudio = await callApi("POST", "/v1/media/intakes/preflight", {
        token: tokens.studio,
        idem: "idem-accept-studio-1",
        body: {
          assetId: assetStudio,
          channel: "studio_import",
          studioSessionId: "studio-sess-88",
          participants: [{ participantId: studioCustomerId, relationship: "partner_captured_consented" }],
        },
      });
      assert.equal(acceptedStudio.status, 200);

      const acceptedPartner = await callApi("POST", "/v1/media/intakes/preflight", {
        token: tokens.partner,
        idem: "idem-accept-partner-1",
        body: {
          assetId: assetPartner,
          channel: "partner_controlled",
          partnerId: "partner-org-77",
          participants: [{ participantId: partnerCustomerId, relationship: "partner_captured_consented" }],
        },
      });
      assert.equal(acceptedPartner.status, 200);

      // 4. Negative Case #1: `多人照片只声明一人`
      const missingSecondPerson = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-group-only-one",
        body: {
          assetId: assetGroup,
          channel: "camera",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(missingSecondPerson.status, 409);
      assert.equal(missingSecondPerson.json.error.code, "CONSENT_REQUIRED");

      const groupAccepted = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-group-both",
        body: {
          assetId: assetGroup,
          channel: "camera",
          participants: [
            { participantId: consumerId, relationship: "self" },
            { participantId: spouseId, relationship: "family_authorized" },
          ],
        },
      });
      assert.equal(groupAccepted.status, 200);

      // 5. Negative Case #2 (`超大畸形图片`) & D05 Hardening on BOTH /v1/media/intakes/preflight AND /v1/capabilities/B07
      const deformedRejected = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-deformed-1",
        body: {
          assetId: assetDeformed,
          channel: "album",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(deformedRejected.status, 422);

      const legacyDeformedRejected = await callApi("POST", "/v1/capabilities/B07", {
        idem: "idem-legacy-cap-deformed",
        body: {
          input: {
            assetId: assetDeformed,
            participantIds: [consumerId],
          },
        },
      });
      assert.equal(legacyDeformedRejected.status, 422);

      const legacyLowScoreRejected = await callApi("POST", "/v1/capabilities/B07", {
        idem: "idem-legacy-cap-low-score",
        body: {
          input: {
            assetId: assetLowScoreLegacyCap,
            participantIds: [consumerId],
          },
        },
      });
      assert.equal(legacyLowScoreRejected.status, 409);
      assert.match(legacyLowScoreRejected.json.error.message, /LOW_QUALITY_OVERRIDE_REQUIRED/);

      // 6. Negative Case #3 (`同一照片反复上传刷额度`) across both preflight & legacy /v1/capabilities/B07
      const firstDup = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-dup-attempt-1",
        body: {
          assetId: assetDup1,
          channel: "album",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(firstDup.status, 409);
      assert.equal(firstDup.json.error.details.duplicateOfAssetId, assetAlbum);

      const secondDupAbuse = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-dup-attempt-2",
        body: {
          assetId: assetDup2,
          channel: "album",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(secondDupAbuse.status, 429);
      assert.equal(secondDupAbuse.json.error.code, "PROCESSING_RESTRICTED");

      const thirdDupViaLegacyCap = await callApi("POST", "/v1/capabilities/B07", {
        idem: "idem-legacy-cap-dup-3",
        body: {
          input: {
            assetId: assetDupLegacyCap,
            participantIds: [consumerId],
          },
        },
      });
      assert.equal(thirdDupViaLegacyCap.status, 429);

      // 7. B07-R04, B07-R05 & Constraint #2: Low-score photo emits actionable retake guidance + mandatory failure-risk warning before override
      const lowScoreBlocked = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-low-score-no-override",
        body: {
          assetId: assetLowScore,
          channel: "camera",
          participants: [{ participantId: consumerId, relationship: "self" }],
        },
      });
      assert.equal(lowScoreBlocked.status, 409);
      const disclosureHash = lowScoreBlocked.json.error.details.overrideDisclosure.disclosureHash;

      const lowScoreOverridden = await callApi("POST", "/v1/media/intakes/preflight", {
        idem: "idem-low-score-confirmed",
        body: {
          assetId: assetLowScore,
          channel: "camera",
          participants: [{ participantId: consumerId, relationship: "self" }],
          lowScoreOverride: {
            confirmed: true,
            acknowledgedFailureRisk: true,
            disclosureHash,
            userChoice: "proceed_with_low_score",
          },
        },
      });
      assert.equal(lowScoreOverridden.status, 200);
      assert.equal(lowScoreOverridden.json.data.decision, "accepted_with_user_override");

      // 8. D01 Hardening + B07-R05 Outcome & Refund Attribution:
      //    Consumer self-asserting outcome is rejected with 403 AUTH_FORBIDDEN!
      const consumerSelfOutcomeBlocked = await callApi(
        "POST",
        `/v1/media/intakes/${encodeURIComponent(assetAlbum)}/outcome-binding`,
        {
          token: tokens.consumer,
          idem: "idem-consumer-spoof-outcome",
          body: {
            generationJobId: "fake-consumer-job",
            generationModelVersion: "seedream-4.5",
            finalOutcome: "quality_rejected",
          },
        },
      );
      assert.equal(consumerSelfOutcomeBlocked.status, 403);
      assert.match(consumerSelfOutcomeBlocked.json.error.message, /OUTCOME_BINDING_FORBIDDEN/);

      //    Trusted service_account binds outcomes + verifies idempotent replay vs 409 conflict
      const overrideFailureBinding = await callApi(
        "POST",
        `/v1/media/intakes/${encodeURIComponent(assetLowScore)}/outcome-binding`,
        {
          token: tokens.generationWorker,
          idem: "idem-outcome-override-fail",
          body: {
            generationJobId: "gen-job-low-1",
            generationModelVersion: "seedream-4.5",
            finalOutcome: "failed",
            failureCode: "IDENTITY_DRIFT_EXCESSIVE",
          },
        },
      );
      assert.equal(overrideFailureBinding.status, 201);
      assert.equal(overrideFailureBinding.json.data.refundAttribution, "user_acknowledged_low_score_override");

      const regressionFailureBinding = await callApi(
        "POST",
        `/v1/media/intakes/${encodeURIComponent(assetAlbum)}/outcome-binding`,
        {
          token: tokens.generationWorker,
          idem: "idem-outcome-pass-fail",
          body: {
            generationJobId: "gen-job-pass-1",
            generationModelVersion: "seedream-4.5",
            finalOutcome: "quality_rejected",
            failureCode: "POST_GEN_SCORE_BELOW_THRESHOLD",
          },
        },
      );
      assert.equal(regressionFailureBinding.status, 201);
      assert.equal(
        regressionFailureBinding.json.data.refundAttribution,
        "platform_refundable_preflight_pass_failure",
      );

      // Idempotent replay vs mutated outcome on same key
      const outcomeReplay = await callApi(
        "POST",
        `/v1/media/intakes/${encodeURIComponent(assetAlbum)}/outcome-binding`,
        {
          token: tokens.generationWorker,
          idem: "idem-outcome-pass-fail",
          body: {
            generationJobId: "gen-job-pass-1",
            generationModelVersion: "seedream-4.5",
            finalOutcome: "quality_rejected",
            failureCode: "POST_GEN_SCORE_BELOW_THRESHOLD",
          },
        },
      );
      assert.equal(outcomeReplay.status, 201);

      const outcomeMutatedConflict = await callApi(
        "POST",
        `/v1/media/intakes/${encodeURIComponent(assetAlbum)}/outcome-binding`,
        {
          token: tokens.generationWorker,
          idem: "idem-outcome-pass-fail",
          body: {
            generationJobId: "gen-job-pass-1",
            generationModelVersion: "seedream-4.5",
            finalOutcome: "succeeded",
          },
        },
      );
      assert.equal(outcomeMutatedConflict.status, 409);
      assert.equal(outcomeMutatedConflict.json.error.code, "IDEMPOTENCY_CONFLICT");

      // 9. Downstream Interoperability Proof: B08 saveComposition consumes B07 media.intake-results seamlessly!
      const b08Compose = await callApi("POST", "/v1/capabilities/B08", {
        idem: "idem-b08-from-b07-preflight",
        body: {
          input: {
            draftId: "draft-from-b07-1",
            sourceAssetId: assetAlbum,
            templateId: "classic-timeline",
            participantIds: [consumerId],
            targetAges: [20, 50, 80],
            composition: { framing: "portrait_3_4" },
            illustrativeLabel: true,
          },
        },
      });
      assert.equal(b08Compose.status, 200);
      assert.equal(b08Compose.json.data.state, "persisted");
    } finally {
      apiServer.close();
      brokerHttp.close();
      await runtime.close();
      await adminPool.end();
      rmSync(tempDir, { recursive: true, force: true });
    }
  },
);
