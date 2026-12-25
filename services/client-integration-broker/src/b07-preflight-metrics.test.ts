import assert from "node:assert/strict";
import test from "node:test";
import jpeg from "jpeg-js";
import {
  BrokerError,
  ClientIntegrationBroker,
  JpegJsNormalizer,
  analyzeJpegPreflightMetrics,
  conflict,
  dependency,
  hammingDistanceDHash,
  sha256,
  type EnterpriseIdentityPort,
  type IdempotencyStore,
  type JsonValue,
  type MediaAssetRecord,
  type MediaAssetStore,
  type MediaSafetyScannerPort,
  type MultipartObjectStore,
  type Principal,
  type UploadState,
  type UploadStateStore,
  type WechatCodeExchangePort,
} from "./index.js";

class TestBrokerStateHarness implements IdempotencyStore, UploadStateStore, MediaAssetStore {
  readonly uploads = new Map<string, UploadState>();
  readonly assets = new Map<string, MediaAssetRecord>();
  readonly #idempotency = new Map<string, { fingerprint: string; response: JsonValue }>();

  async execute<T extends JsonValue>(
    operation: string,
    key: string,
    fingerprint: string,
    work: () => Promise<T>,
  ): Promise<T> {
    const mapKey = `${operation}:${key}`;
    const existing = this.#idempotency.get(mapKey);
    if (existing !== undefined) {
      if (existing.fingerprint !== fingerprint) throw conflict("idempotency key mismatch", true);
      return existing.response as T;
    }
    const response = await work();
    this.#idempotency.set(mapKey, { fingerprint, response });
    return response;
  }

  async create(state: UploadState): Promise<void> {
    if (this.uploads.has(state.uploadId)) throw conflict("upload exists");
    this.uploads.set(state.uploadId, state);
  }

  get(uploadId: string): Promise<UploadState | undefined> {
    return Promise.resolve(this.uploads.get(uploadId));
  }

  compareAndSwap(uploadId: string, expectedVersion: number, state: UploadState): Promise<boolean> {
    if (this.uploads.get(uploadId)?.version !== expectedVersion) return Promise.resolve(false);
    this.uploads.set(uploadId, state);
    return Promise.resolve(true);
  }

  async withUploadLease<T>(_uploadId: string, work: () => Promise<T>): Promise<T> {
    return work();
  }

  createAvailableAsset(asset: MediaAssetRecord): Promise<MediaAssetRecord> {
    const existing = this.assets.get(asset.mediaReference);
    if (existing !== undefined) return Promise.resolve(existing);
    this.assets.set(asset.mediaReference, asset);
    return Promise.resolve(asset);
  }

  getAsset(mediaReference: string): Promise<MediaAssetRecord | undefined> {
    return Promise.resolve(this.assets.get(mediaReference));
  }

  compareAndSwapAsset(mediaReference: string, expectedVersion: number, asset: MediaAssetRecord): Promise<boolean> {
    if (this.assets.get(mediaReference)?.version !== expectedVersion) return Promise.resolve(false);
    this.assets.set(mediaReference, asset);
    return Promise.resolve(true);
  }

  async withAssetLease<T>(_mediaReference: string, work: () => Promise<T>): Promise<T> {
    return work();
  }

  listAssets(input: { readonly cursor?: string; readonly limit: number }): Promise<{
    readonly assets: readonly MediaAssetRecord[];
    readonly cursor?: string;
  }> {
    const start = Number(input.cursor ?? "0");
    const values = [...this.assets.values()];
    const assets = values.slice(start, start + input.limit);
    const next = start + assets.length;
    return Promise.resolve({ assets, ...(next < values.length ? { cursor: String(next) } : {}) });
  }

  readiness(): Promise<boolean> {
    return Promise.resolve(true);
  }

  close(): Promise<void> {
    return Promise.resolve();
  }
}

class TestMultipartHarness implements MultipartObjectStore {
  readonly multipart = new Map<string, { objectKey: string; parts: Map<number, Buffer> }>();
  readonly objects = new Map<string, Buffer>();

  create(input: { readonly objectKey: string }): Promise<string> {
    const id = `provider-${this.multipart.size + 1}`;
    this.multipart.set(id, { objectKey: input.objectKey, parts: new Map() });
    return Promise.resolve(id);
  }

  putPart(input: Parameters<MultipartObjectStore["putPart"]>[0]): Promise<{ etag: string; sha256Base64: string }> {
    const upload = this.multipart.get(input.providerUploadId);
    if (upload === undefined || upload.objectKey !== input.objectKey) throw dependency("multipart missing");
    upload.parts.set(input.partNumber, Buffer.from(input.bytes));
    return Promise.resolve({ etag: `etag-${input.partNumber}`, sha256Base64: input.sha256Base64 });
  }

  complete(input: Parameters<MultipartObjectStore["complete"]>[0]): Promise<void> {
    const upload = this.multipart.get(input.providerUploadId);
    if (upload === undefined) throw dependency("multipart missing");
    const bytes = Buffer.concat(input.parts.map((part) => upload.parts.get(part.partNumber) ?? Buffer.alloc(0)));
    this.objects.set(input.objectKey, bytes);
    this.multipart.delete(input.providerUploadId);
    return Promise.resolve();
  }

  read(input: { readonly objectKey: string }): Promise<AsyncIterable<Uint8Array>> {
    const value = this.objects.get(input.objectKey);
    if (value === undefined) throw dependency("object missing");
    return Promise.resolve(
      (async function* (): AsyncIterable<Uint8Array> {
        yield value;
      })(),
    );
  }

  replace(input: Parameters<MultipartObjectStore["replace"]>[0]): Promise<void> {
    this.objects.set(input.objectKey, Buffer.from(input.bytes));
    return Promise.resolve();
  }

  abort(input: Parameters<MultipartObjectStore["abort"]>[0]): Promise<void> {
    this.multipart.delete(input.providerUploadId);
    return Promise.resolve();
  }

  delete(input: { readonly objectKey: string }): Promise<void> {
    this.objects.delete(input.objectKey);
    return Promise.resolve();
  }

  deleteVerified(input: Parameters<MultipartObjectStore["deleteVerified"]>[0]) {
    const keys =
      input.objectKey === undefined
        ? [...this.objects.keys()].filter((key) => key.startsWith(input.prefix ?? ""))
        : [input.objectKey];
    for (const key of keys) this.objects.delete(key);
    return Promise.resolve({
      state: "deleted" as const,
      deletedVersions: keys.length,
      deletedMarkers: 0,
      verifiedAbsent: true as const,
      evidenceSha256: sha256(JSON.stringify(keys)),
    });
  }

  verifyAbsent(input: Parameters<MultipartObjectStore["verifyAbsent"]>[0]) {
    const keys =
      input.objectKey === undefined
        ? [...this.objects.keys()].filter((key) => key.startsWith(input.prefix ?? ""))
        : [...this.objects.keys()].filter((key) => key === input.objectKey);
    return Promise.resolve({
      absent: keys.length === 0,
      objectCount: keys.length,
      evidenceSha256: sha256(JSON.stringify(keys)),
    });
  }

  listObjectKeys(input: Parameters<MultipartObjectStore["listObjectKeys"]>[0]): Promise<readonly string[]> {
    return Promise.resolve(
      [...this.objects.keys()].filter((key) => key.startsWith(input.prefix)).slice(0, input.maximumObjects),
    );
  }

  readiness(): Promise<boolean> {
    return Promise.resolve(true);
  }
}

function renderSyntheticPortraitJpeg(options: {
  readonly width: number;
  readonly height: number;
  readonly mode: "sharp_portrait" | "blurred_uniform" | "dark_clipped";
  readonly quality?: number;
}): Buffer {
  const { width, height, mode } = options;
  const rgba = new Uint8Array(width * height * 4);
  const cx = width * 0.5;
  const cy = height * 0.45;
  const rx = width * 0.22;
  const ry = height * 0.28;

  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = (y * width + x) * 4;
      if (mode === "blurred_uniform") {
        const smooth = Math.round(126 + 4 * Math.sin(x / 40) + 4 * Math.cos(y / 40));
        rgba[idx] = smooth;
        rgba[idx + 1] = smooth;
        rgba[idx + 2] = smooth;
        rgba[idx + 3] = 255;
        continue;
      }
      if (mode === "dark_clipped") {
        const dark = (x + y) % 7 === 0 ? 12 : 6;
        rgba[idx] = dark;
        rgba[idx + 1] = dark;
        rgba[idx + 2] = dark;
        rgba[idx + 3] = 255;
        continue;
      }
      const dx = (x - cx) / rx;
      const dy = (y - cy) / ry;
      const insideSubject = dx * dx + dy * dy <= 1;
      if (insideSubject) {
        const featureChecker = (Math.floor(x / 6) + Math.floor(y / 6)) % 2 === 0 ? 185 : 92;
        rgba[idx] = featureChecker;
        rgba[idx + 1] = Math.min(240, featureChecker + 14);
        rgba[idx + 2] = Math.max(40, featureChecker - 18);
      } else {
        const studioBg = Math.round(132 + (y / height - 0.5) * 16);
        rgba[idx] = studioBg;
        rgba[idx + 1] = studioBg;
        rgba[idx + 2] = studioBg + 6;
      }
      rgba[idx + 3] = 255;
    }
  }
  return Buffer.from(jpeg.encode({ data: rgba, width, height }, options.quality ?? 92).data);
}

function injectExifGpsApp1Segment(jpegBytes: Buffer): Buffer {
  assert.equal(jpegBytes[0], 0xff);
  assert.equal(jpegBytes[1], 0xd8);
  const payload = Buffer.concat([
    Buffer.from("Exif\0\0", "ascii"),
    Buffer.from([
      0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,
      0x01, 0x00,
      0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00,
    ]),
    Buffer.from("GPS:31.2304N,121.4737E", "ascii"),
  ]);
  const length = payload.byteLength + 2;
  const app1Header = Buffer.from([0xff, 0xe1, (length >> 8) & 0xff, length & 0xff]);
  return Buffer.concat([jpegBytes.subarray(0, 2), app1Header, payload, jpegBytes.subarray(2)]);
}

test("B07 preflight metrics score sharp vs blurred vs dark-clipped portraits and enforce 3:4 non-biometric auto-crop", () => {
  const sharpJpeg = renderSyntheticPortraitJpeg({ width: 768, height: 960, mode: "sharp_portrait" });
  const blurredJpeg = renderSyntheticPortraitJpeg({ width: 768, height: 960, mode: "blurred_uniform" });
  const darkJpeg = renderSyntheticPortraitJpeg({ width: 768, height: 960, mode: "dark_clipped" });

  const sharp = analyzeJpegPreflightMetrics(sharpJpeg);
  const blurred = analyzeJpegPreflightMetrics(blurredJpeg);
  const dark = analyzeJpegPreflightMetrics(darkJpeg);

  assert.equal(sharp.magicVerified, true);
  assert.equal(sharp.exifGpsRemoved, true);
  assert.equal(sharp.sensitiveAppMarkersRemaining, 0);
  assert.equal(sharp.biometricSearchPerformed, false);
  assert.equal(sharp.identityMatchingPerformed, false);
  assert.equal(sharp.resolutionScore, 1);
  assert.ok(sharp.motionBlurScore > 0.75, `expected sharp motionBlurScore > 0.75, got ${sharp.motionBlurScore}`);
  assert.ok(sharp.illuminationScore > 0.7, `expected sharp illuminationScore > 0.7, got ${sharp.illuminationScore}`);
  assert.ok(sharp.overallScore > 0.75, `expected sharp overallScore > 0.75, got ${sharp.overallScore}`);

  assert.ok(blurred.motionBlurScore < 0.2, `expected blurred motionBlurScore < 0.2, got ${blurred.motionBlurScore}`);
  assert.ok(dark.illuminationScore < 0.3, `expected dark illuminationScore < 0.3, got ${dark.illuminationScore}`);
  assert.ok(sharp.overallScore > blurred.overallScore + 0.2);
  assert.ok(sharp.overallScore > dark.overallScore + 0.25);

  assert.equal(sharp.autoCropBox.targetAspectRatio, "3:4");
  assert.ok(sharp.autoCropBox.x >= 0 && sharp.autoCropBox.y >= 0);
  assert.ok(sharp.autoCropBox.x + sharp.autoCropBox.width <= sharp.width);
  assert.ok(sharp.autoCropBox.y + sharp.autoCropBox.height <= sharp.height);
});

test("B07 preflight rejects unstripped EXIF/GPS segments, malformed magic bytes, and deformed/oversized images", async () => {
  const baseJpeg = renderSyntheticPortraitJpeg({ width: 480, height: 640, mode: "sharp_portrait" });
  const withExifGps = injectExifGpsApp1Segment(baseJpeg);

  assert.throws(
    () => analyzeJpegPreflightMetrics(withExifGps),
    (err: unknown) => err instanceof BrokerError && err.code === "INVALID_MEDIA" && /EXIF, GPS/i.test(err.message),
  );

  const normalizer = new JpegJsNormalizer();
  const normalized = await normalizer.normalize(withExifGps);
  assert.equal(Buffer.from(normalized.bytes).includes(Buffer.from("GPS:31.2304N")), false);
  const cleanMetrics = analyzeJpegPreflightMetrics(normalized.bytes);
  assert.equal(cleanMetrics.exifGpsRemoved, true);

  const deformedStrip = renderSyntheticPortraitJpeg({ width: 960, height: 40, mode: "sharp_portrait" });
  assert.throws(
    () => analyzeJpegPreflightMetrics(deformedStrip),
    (err: unknown) => err instanceof BrokerError && err.code === "INVALID_MEDIA" && /aspect ratio/i.test(err.message),
  );

  const pngSpoof = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.throws(
    () => analyzeJpegPreflightMetrics(pngSpoof),
    (err: unknown) => err instanceof BrokerError && err.code === "INVALID_MEDIA",
  );
});

test("B07 64-bit perceptual dHash catches re-encoded duplicate photos and broker enforces tenant/owner isolation", async () => {
  const q92 = renderSyntheticPortraitJpeg({ width: 512, height: 640, mode: "sharp_portrait", quality: 92 });
  const q72 = renderSyntheticPortraitJpeg({ width: 512, height: 640, mode: "sharp_portrait", quality: 72 });
  const distinct = renderSyntheticPortraitJpeg({ width: 512, height: 640, mode: "dark_clipped", quality: 90 });

  const m92 = analyzeJpegPreflightMetrics(q92);
  const m72 = analyzeJpegPreflightMetrics(q72);
  const mDistinct = analyzeJpegPreflightMetrics(distinct);

  assert.ok(
    hammingDistanceDHash(m92.perceptualDHashHex, m72.perceptualDHashHex) <= 4,
    "re-encoded identical portrait should have perceptual dHash Hamming distance <= 4",
  );
  assert.ok(
    hammingDistanceDHash(m92.perceptualDHashHex, mDistinct.perceptualDHashHex) >= 8,
    "distinct images should have large perceptual dHash Hamming distance",
  );

  const now = new Date("2026-12-20T09:00:00.000Z");
  const wechat: WechatCodeExchangePort = {
    exchange: async () => {
      throw new Error("not used");
    },
    readiness: async () => true,
  };
  const identity: EnterpriseIdentityPort = {
    createSession: async () => {
      throw new Error("not used");
    },
    refreshSession: async () => {
      throw new Error("not used");
    },
    revokeSession: async () => undefined,
    readiness: async () => true,
  };
  const safetyScanner: MediaSafetyScannerPort = {
    scan: async (input) => ({
      version: "ltm.media-safety-evidence.v2",
      requestNonce: "nonce-preflight-1",
      evidenceId: "scan-ev-preflight-1",
      provider: "scanner-v1",
      tenantId: input.tenantId,
      actorId: input.actorId,
      mediaReference: input.mediaReference,
      canonicalSha256: input.canonicalSha256,
      malwareState: "clean",
      contentPolicyState: "allowed",
      faceCount: 2,
      faceSubjectReferences: ["face_1", "face_2"],
      assessedAt: now.toISOString(),
    }),
    approveParticipants: async (input) => ({
      version: "ltm.media-participant-mapping.v2",
      requestNonce: "nonce-map-1",
      evidenceId: "map-ev-1",
      provider: "scanner-v1",
      tenantId: input.tenantId,
      actorId: input.actorId,
      mediaReference: input.mediaReference,
      canonicalSha256: input.canonicalSha256,
      scanEvidenceId: input.scanEvidence.evidenceId,
      participantIds: input.participantIds,
      faceSubjectReferences: input.scanEvidence.faceSubjectReferences,
      state: "approved",
      assessedAt: now.toISOString(),
    }),
    readiness: async () => true,
  };

  const stateStore = new TestBrokerStateHarness();
  const broker = new ClientIntegrationBroker({
    wechat,
    identity,
    idempotency: stateStore,
    uploads: stateStore,
    assets: stateStore,
    objects: new TestMultipartHarness(),
    jpegNormalizer: new JpegJsNormalizer(),
    safetyScanner,
    clock: () => now,
  });

  const owner: Principal = {
    actorId: "consumer-b07-1",
    tenantId: "tenant-b07-a",
    roles: ["consumer"],
    purpose: "age_transformation",
  };
  const rawWithGps = injectExifGpsApp1Segment(q92);
  const digest = sha256(rawWithGps);
  const created = await broker.createUpload(owner, {
    fileSize: rawWithGps.byteLength,
    fileDigest: digest,
    digestAlgorithm: "sha256",
    contentType: "image/jpeg",
    clientRequestId: "req-b07-1",
    idempotencyKey: "idem-b07-create-1",
  });
  await broker.appendUpload(owner, {
    uploadId: created.uploadId,
    bytes: rawWithGps,
    start: 0,
    end: rawWithGps.byteLength - 1,
    total: rawWithGps.byteLength,
    idempotencyKey: "idem-b07-append-1",
  });
  const completed = await broker.completeUpload(owner, {
    uploadId: created.uploadId,
    fileDigest: digest,
    digestAlgorithm: "sha256",
    idempotencyKey: "idem-b07-complete-1",
  });

  const preflight = await broker.analyzeMediaPreflight(owner, completed.mediaReference, "idem-b07-preflight-1");
  assert.equal(preflight.assetId, completed.mediaReference);
  assert.equal(preflight.faceCount, 2);
  assert.equal(preflight.malwareState, "clean");
  assert.equal(preflight.exifGpsRemoved, true);
  assert.equal(preflight.biometricSearchPerformed, false);
  assert.ok(preflight.overallScore > 0.7);

  await assert.rejects(
    () =>
      broker.analyzeMediaPreflight(
        { ...owner, tenantId: "tenant-b07-b" },
        completed.mediaReference,
        "idem-b07-cross-tenant",
      ),
    (err: unknown) => err instanceof BrokerError && err.code === "RESOURCE_NOT_FOUND",
  );
  await assert.rejects(
    () =>
      broker.analyzeMediaPreflight(
        { ...owner, actorId: "consumer-b07-other" },
        completed.mediaReference,
        "idem-b07-cross-actor",
      ),
    (err: unknown) => err instanceof BrokerError && err.code === "RESOURCE_NOT_FOUND",
  );
});
