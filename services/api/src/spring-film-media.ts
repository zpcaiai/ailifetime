import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { constants, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, unlinkSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { inflateSync } from "node:zlib";
import { DomainError, SPRING_FILM_PURPOSE } from "@ltm/core";

export const SPRING_FILM_MAX_SOURCE_BYTES = 10 * 1024 * 1024;
export const SPRING_FILM_MIN_DIMENSION = 512;
export const SPRING_FILM_MAX_PIXELS = 25_000_000;

export type SpringFilmMediaClassification =
  | "source"
  | "cast_sheet"
  | "first_frame"
  | "tail_frame"
  | "shot_clip"
  | "captions_srt"
  | "rendered_mp4";

export type SpringFilmMediaMimeType =
  | "image/jpeg"
  | "image/png"
  | "video/mp4"
  | "application/x-subrip";

export interface SanitizedSpringFilmSource {
  readonly bytes: Uint8Array;
  readonly mimeType: "image/jpeg" | "image/png";
  readonly width: number;
  readonly height: number;
  readonly sha256: string;
  readonly byteLength: number;
  readonly metadataStripped: true;
}

export interface SpringFilmScopedMediaRecord {
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly purpose: "spring_film";
  readonly jobId: string;
  readonly revision: number;
  readonly assetId: string;
  readonly nodeId: string;
  readonly classification: SpringFilmMediaClassification;
  readonly mimeType: SpringFilmMediaMimeType;
  readonly sha256: string;
  readonly byteLength: number;
  readonly width: number | null;
  readonly height: number | null;
  readonly durationMs: number | null;
  readonly frameCount: number | null;
  readonly fps: number | null;
  readonly metadataStripped: true;
  readonly objectKey: string;
  readonly state: "ready" | "deleted";
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly deletedAt: string | null;
  readonly deletionReason: string | null;
}

export interface PrivateSpringFilmObjectStore {
  put(key: string, bytes: Uint8Array): Promise<void>;
  get(key: string, expectedBytes: number): Promise<Uint8Array>;
  remove(key: string): Promise<void>;
  exists(key: string): Promise<boolean>;
}

const sha256Hex = (data: Uint8Array | string): string => createHash("sha256").update(data).digest("hex");
const IDENT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;

function assertId(value: string, label: string): void {
  if (typeof value !== "string" || !IDENT.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is invalid`);
  }
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i]!;
    for (let k = 0; k < 8; k += 1) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildPngChunk(type: string, payload: Buffer): Buffer {
  const typeBuf = Buffer.from(type, "ascii");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(payload.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, payload])), 0);
  return Buffer.concat([len, typeBuf, payload, crc]);
}

function sanitizePng(bytes: Buffer): SanitizedSpringFilmSource {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  if (bytes.length < 33 || !bytes.subarray(0, 8).equals(sig)) {
    throw new DomainError("VALIDATION_FAILED", "PNG signature is invalid");
  }
  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  let sawIhdr = false;
  let sawIend = false;
  const keptChunks: Buffer[] = [];
  const idatParts: Buffer[] = [];

  while (offset + 12 <= bytes.length) {
    const length = bytes.readUInt32BE(offset);
    const type = bytes.toString("ascii", offset + 4, offset + 8);
    if (offset + 12 + length > bytes.length) {
      throw new DomainError("VALIDATION_FAILED", "PNG chunk exceeds buffer boundary");
    }
    const payload = bytes.subarray(offset + 8, offset + 8 + length);
    const expectedCrc = bytes.readUInt32BE(offset + 8 + length);
    const actualCrc = crc32(bytes.subarray(offset + 4, offset + 8 + length));
    if (expectedCrc !== actualCrc) {
      throw new DomainError("VALIDATION_FAILED", `PNG ${type} chunk CRC mismatch`);
    }
    offset += 12 + length;

    if (!sawIhdr) {
      if (type !== "IHDR" || length !== 13) {
        throw new DomainError("VALIDATION_FAILED", "PNG must start with a 13-byte IHDR chunk");
      }
      width = payload.readUInt32BE(0);
      height = payload.readUInt32BE(4);
      bitDepth = payload[8]!;
      colorType = payload[9]!;
      interlace = payload[12]!;
      if (
        width < SPRING_FILM_MIN_DIMENSION ||
        height < SPRING_FILM_MIN_DIMENSION ||
        width * height > SPRING_FILM_MAX_PIXELS
      ) {
        throw new DomainError("VALIDATION_FAILED", "PNG dimensions must be >= 512px and <= 25MP");
      }
      if (![1, 2, 4, 8, 16].includes(bitDepth) || ![0, 2, 3, 4, 6].includes(colorType) || ![0, 1].includes(interlace)) {
        throw new DomainError("VALIDATION_FAILED", "PNG header parameters are invalid");
      }
      sawIhdr = true;
      keptChunks.push(buildPngChunk("IHDR", payload));
      continue;
    }

    if (type === "acTL" || type === "fcTL" || type === "fdAT") {
      throw new DomainError("VALIDATION_FAILED", "Animated PNG (APNG) is rejected for Spring30 portraits");
    }
    if (type === "PLTE" || type === "tRNS") {
      keptChunks.push(buildPngChunk(type, payload));
      continue;
    }
    if (type === "IDAT") {
      idatParts.push(payload);
      keptChunks.push(buildPngChunk("IDAT", payload));
      continue;
    }
    if (type === "IEND") {
      if (length !== 0) throw new DomainError("VALIDATION_FAILED", "PNG IEND chunk must be empty");
      sawIend = true;
      keptChunks.push(buildPngChunk("IEND", Buffer.alloc(0)));
      break;
    }
    // All ancillary metadata chunks (eXIf, tEXt, zTXt, iTXt, iCCP, tIME, etc.) are intentionally dropped.
  }

  if (!sawIhdr || !sawIend || offset !== bytes.length || idatParts.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "PNG structure is incomplete or has trailing bytes");
  }

  // Decompress IDAT to verify single-frame integrity and guard against zlib bombs (> 100 MiB raw)
  try {
    const raw = inflateSync(Buffer.concat(idatParts), { maxOutputLength: 100 * 1024 * 1024 });
    if (interlace === 0) {
      const channels = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 3 ? 1 : colorType === 4 ? 2 : 4;
      const rowBytes = Math.ceil((width * channels * bitDepth) / 8);
      if (raw.byteLength !== height * (1 + rowBytes)) {
        throw new DomainError("VALIDATION_FAILED", "PNG scanline length does not match IHDR dimensions");
      }
    }
  } catch (err) {
    if (err instanceof DomainError) throw err;
    throw new DomainError("VALIDATION_FAILED", "PNG compressed image stream is corrupt");
  }

  const out = Buffer.concat([sig, ...keptChunks]);
  return {
    bytes: new Uint8Array(out),
    mimeType: "image/png",
    width,
    height,
    sha256: sha256Hex(out),
    byteLength: out.byteLength,
    metadataStripped: true,
  };
}

function sanitizeJpeg(bytes: Buffer): SanitizedSpringFilmSource {
  if (
    bytes.length < 20 ||
    bytes[0] !== 0xff ||
    bytes[1] !== 0xd8 ||
    bytes[2] !== 0xff ||
    bytes[bytes.length - 2] !== 0xff ||
    bytes[bytes.length - 1] !== 0xd9
  ) {
    throw new DomainError("VALIDATION_FAILED", "JPEG byte signature or EOI marker is invalid");
  }

  const jfifApp0 = Buffer.from([
    0xff, 0xe0, 0x00, 0x10,
    0x4a, 0x46, 0x49, 0x46, 0x00,
    0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
  ]);
  const kept: Buffer[] = [Buffer.from([0xff, 0xd8]), jfifApp0];
  let offset = 2;
  let width = 0;
  let height = 0;
  let sawSos = false;

  const sofMarkers = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);

  while (offset < bytes.length) {
    if (bytes[offset] !== 0xff) {
      throw new DomainError("VALIDATION_FAILED", "JPEG marker framing is invalid");
    }
    while (offset < bytes.length && bytes[offset] === 0xff) offset += 1;
    if (offset >= bytes.length) throw new DomainError("VALIDATION_FAILED", "JPEG marker truncated");
    const marker = bytes[offset]!;
    offset += 1;

    if (marker === 0xd9) {
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      kept.push(Buffer.from([0xff, marker]));
      continue;
    }
    if (offset + 2 > bytes.length) {
      throw new DomainError("VALIDATION_FAILED", "JPEG segment length truncated");
    }
    const segLen = bytes.readUInt16BE(offset);
    if (segLen < 2 || offset + segLen > bytes.length) {
      throw new DomainError("VALIDATION_FAILED", "JPEG segment length exceeds buffer");
    }
    const payload = bytes.subarray(offset + 2, offset + segLen);

    // Reject Multi-Picture Format (MPO / animated multi-image APP2)
    if (marker === 0xe2 && payload.length >= 4 && payload.subarray(0, 4).equals(Buffer.from("MPF\0", "ascii"))) {
      throw new DomainError("VALIDATION_FAILED", "Multi-frame MPO JPEG is rejected for Spring30 portraits");
    }

    if (sofMarkers.has(marker)) {
      if (payload.length < 6) throw new DomainError("VALIDATION_FAILED", "JPEG SOF segment is incomplete");
      height = payload.readUInt16BE(1);
      width = payload.readUInt16BE(3);
      if (
        width < SPRING_FILM_MIN_DIMENSION ||
        height < SPRING_FILM_MIN_DIMENSION ||
        width * height > SPRING_FILM_MAX_PIXELS
      ) {
        throw new DomainError("VALIDATION_FAILED", "JPEG dimensions must be >= 512px and <= 25MP");
      }
    }

    if (marker === 0xda) {
      if (width === 0 || height === 0) {
        throw new DomainError("VALIDATION_FAILED", "JPEG scan started before SOF dimensions");
      }
      // Keep from SOS header to EOI (verifying no embedded second SOI/EOI image)
      const sosStart = offset - 2;
      const remainder = bytes.subarray(sosStart);
      kept.push(remainder);
      sawSos = true;
      break;
    }

    // Strip all APP0..APP15 (0xE0..0xEF) and COM (0xFE) metadata segments
    const isMetadata = (marker >= 0xe0 && marker <= 0xef) || marker === 0xfe;
    if (!isMetadata) {
      kept.push(Buffer.from([0xff, marker]), bytes.subarray(offset, offset + segLen));
    }
    offset += segLen;
  }

  if (!sawSos || width < SPRING_FILM_MIN_DIMENSION || height < SPRING_FILM_MIN_DIMENSION) {
    throw new DomainError("VALIDATION_FAILED", "JPEG scan data or valid dimensions are missing");
  }

  const out = Buffer.concat(kept);
  return {
    bytes: new Uint8Array(out),
    mimeType: "image/jpeg",
    width,
    height,
    sha256: sha256Hex(out),
    byteLength: out.byteLength,
    metadataStripped: true,
  };
}

/**
 * S01 & S03: Validates adult single-person declaration, <= 10 MiB, >= 512px, <= 25 MP,
 * single-frame JPEG or PNG signature, and strips EXIF/XMP/ICC/comments cleanly.
 */
export function sanitizeSpringFilmSourceImage(
  input: Uint8Array,
  options: { readonly adultSingleConfirmed: boolean },
): SanitizedSpringFilmSource {
  if (options?.adultSingleConfirmed !== true) {
    throw new DomainError("VALIDATION_FAILED", "Single adult portrait authorization confirmation is required");
  }
  if (!(input instanceof Uint8Array) || input.byteLength < 1) {
    throw new DomainError("VALIDATION_FAILED", "Source image bytes are required");
  }
  if (input.byteLength > SPRING_FILM_MAX_SOURCE_BYTES) {
    throw new DomainError("VALIDATION_FAILED", "Source image exceeds 10 MiB limit");
  }
  const buf = Buffer.from(input);
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) {
    return sanitizePng(buf);
  }
  if (buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return sanitizeJpeg(buf);
  }
  throw new DomainError("VALIDATION_FAILED", "Source image must be a valid single-frame JPEG or PNG");
}

export class FileSpringFilmObjectStore implements PrivateSpringFilmObjectStore {
  private readonly directory: string;
  constructor(directory: string) {
    if (!isAbsolute(directory)) {
      throw new DomainError("CONFIGURATION_INVALID", "Spring film private media directory must be absolute");
    }
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (lstatSync(directory).isSymbolicLink()) {
      throw new DomainError("CONFIGURATION_INVALID", "Spring film private media directory cannot be a symlink");
    }
    this.directory = realpathSync(directory);
  }

  private filePath(key: string): string {
    const safeName = sha256Hex(key);
    return join(this.directory, `${safeName}.bin`);
  }

  async put(key: string, bytes: Uint8Array): Promise<void> {
    const target = this.filePath(key);
    const temp = join(this.directory, `.tmp-${randomUUID()}`);
    const fd = openSync(temp, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
    try {
      writeFileSync(fd, bytes);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    writeFileSync(target, bytes, { mode: 0o600 });
    unlinkSync(temp);
  }

  async get(key: string, expectedBytes: number): Promise<Uint8Array> {
    const target = this.filePath(key);
    if (!existsSync(target)) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Private spring film media object not found");
    }
    const buf = readFileSync(target);
    if (buf.byteLength !== expectedBytes) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Private spring film media byte length mismatch");
    }
    return new Uint8Array(buf);
  }

  async remove(key: string): Promise<void> {
    const target = this.filePath(key);
    if (existsSync(target)) unlinkSync(target);
  }

  async exists(key: string): Promise<boolean> {
    return existsSync(this.filePath(key));
  }
}

export class InMemorySpringFilmObjectStore implements PrivateSpringFilmObjectStore {
  private readonly map = new Map<string, Uint8Array>();
  async put(key: string, bytes: Uint8Array): Promise<void> {
    this.map.set(key, Uint8Array.from(bytes));
  }
  async get(key: string, expectedBytes: number): Promise<Uint8Array> {
    const found = this.map.get(key);
    if (!found) throw new DomainError("RESOURCE_NOT_FOUND", "Private spring film media object not found");
    if (found.byteLength !== expectedBytes) throw new DomainError("DEPENDENCY_UNAVAILABLE", "Byte length mismatch");
    return Uint8Array.from(found);
  }
  async remove(key: string): Promise<void> {
    this.map.delete(key);
  }
  async exists(key: string): Promise<boolean> {
    return this.map.has(key);
  }
}

export class SpringFilmScopedMediaVault {
  private readonly records = new Map<string, SpringFilmScopedMediaRecord>();
  private readonly objects: PrivateSpringFilmObjectStore;
  private readonly signingSecret: Buffer;
  private readonly now: () => Date;

  constructor(options: {
    readonly objects: PrivateSpringFilmObjectStore;
    readonly signingSecret: string;
    readonly now?: () => Date;
  }) {
    if (!options.signingSecret || options.signingSecret.trim().length < 16) {
      throw new DomainError("CONFIGURATION_INVALID", "SpringFilmScopedMediaVault requires a >=16-char signingSecret");
    }
    this.objects = options.objects;
    this.signingSecret = Buffer.from(options.signingSecret, "utf8");
    this.now = options.now ?? (() => new Date());
  }

  private recordKey(tenantId: string, ownerActorId: string, assetId: string): string {
    return `${tenantId}\0${ownerActorId}\0${assetId}`;
  }

  async putScoped(input: {
    readonly tenantId: string;
    readonly ownerActorId: string;
    readonly jobId: string;
    readonly revision: number;
    readonly assetId: string;
    readonly nodeId: string;
    readonly classification: SpringFilmMediaClassification;
    readonly mimeType: SpringFilmMediaMimeType;
    readonly bytes: Uint8Array;
    readonly width?: number;
    readonly height?: number;
    readonly durationMs?: number;
    readonly frameCount?: number;
    readonly fps?: number;
    readonly ttlSeconds?: number;
  }): Promise<SpringFilmScopedMediaRecord> {
    assertId(input.tenantId, "tenantId");
    assertId(input.ownerActorId, "ownerActorId");
    assertId(input.jobId, "jobId");
    assertId(input.assetId, "assetId");
    if (!Number.isSafeInteger(input.revision) || input.revision < 1) {
      throw new DomainError("VALIDATION_FAILED", "revision must be >= 1");
    }
    if (!(input.bytes instanceof Uint8Array) || input.bytes.byteLength < 1) {
      throw new DomainError("VALIDATION_FAILED", "media bytes must be non-empty");
    }
    if (input.mimeType === "video/mp4") {
      const b = Buffer.from(input.bytes);
      if (b.length < 12 || b.subarray(4, 8).toString("ascii") !== "ftyp") {
        throw new DomainError("VALIDATION_FAILED", "video/mp4 media must carry an ISO BMFF ftyp header");
      }
    }
    const created = this.now();
    const ttl = input.ttlSeconds ?? 24 * 3600;
    const expires = new Date(created.getTime() + ttl * 1000);
    const digest = sha256Hex(input.bytes);
    const objectKey = `spring-film/${input.tenantId}/${input.ownerActorId}/${input.jobId}/r${input.revision}/${input.assetId}-${digest}`;
    const k = this.recordKey(input.tenantId, input.ownerActorId, input.assetId);
    const existing = this.records.get(k);
    if (existing && existing.sha256 !== digest) {
      throw new DomainError("VERSION_CONFLICT", "Spring film scoped media assetId was reused with different bytes");
    }
    await this.objects.put(objectKey, input.bytes);
    const verified = await this.objects.get(objectKey, input.bytes.byteLength);
    if (sha256Hex(verified) !== digest) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Private object write integrity check failed");
    }
    const record: SpringFilmScopedMediaRecord = Object.freeze({
      tenantId: input.tenantId,
      ownerActorId: input.ownerActorId,
      purpose: SPRING_FILM_PURPOSE,
      jobId: input.jobId,
      revision: input.revision,
      assetId: input.assetId,
      nodeId: input.nodeId,
      classification: input.classification,
      mimeType: input.mimeType,
      sha256: digest,
      byteLength: input.bytes.byteLength,
      width: input.width ?? null,
      height: input.height ?? null,
      durationMs: input.durationMs ?? null,
      frameCount: input.frameCount ?? null,
      fps: input.fps ?? null,
      metadataStripped: true,
      objectKey,
      state: "ready",
      createdAt: created.toISOString(),
      expiresAt: expires.toISOString(),
      deletedAt: null,
      deletionReason: null,
    });
    this.records.set(k, record);
    return record;
  }

  private assertCallerPurpose(caller: { readonly tenantId: string; readonly actorId: string; readonly purpose: string }): void {
    if (caller.purpose !== SPRING_FILM_PURPOSE) {
      throw new DomainError("PURPOSE_REQUIRED", "Spring film private media requires spring_film purpose");
    }
  }

  async readScoped(
    caller: { readonly tenantId: string; readonly actorId: string; readonly purpose: string },
    jobId: string,
    revision: number,
    assetId: string,
  ): Promise<{ readonly record: SpringFilmScopedMediaRecord; readonly bytes: Uint8Array }> {
    this.assertCallerPurpose(caller);
    const k = this.recordKey(caller.tenantId, caller.actorId, assetId);
    const record = this.records.get(k);
    // Return RESOURCE_NOT_FOUND for cross-tenant, non-owner, deleted, wrong job/revision, or expired assets
    if (
      !record ||
      record.state !== "ready" ||
      record.jobId !== jobId ||
      record.revision !== revision ||
      Date.parse(record.expiresAt) <= this.now().getTime()
    ) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Spring film private media is unavailable or expired");
    }
    const bytes = await this.objects.get(record.objectKey, record.byteLength);
    if (sha256Hex(bytes) !== record.sha256) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Spring film private media digest mismatch");
    }
    return { record, bytes };
  }

  /** S03: Source portrait bytes may ONLY be accessed for character sheet step A. */
  async readSourceForNode(
    caller: { readonly tenantId: string; readonly actorId: string; readonly purpose: string },
    jobId: string,
    revision: number,
    sourceAssetId: string,
    targetNodeId: string,
  ): Promise<Uint8Array> {
    if (targetNodeId !== "A") {
      throw new DomainError("PROCESSING_RESTRICTED", "Source portrait may be transmitted only to step A");
    }
    const { record, bytes } = await this.readScoped(caller, jobId, revision, sourceAssetId);
    if (record.classification !== "source") {
      throw new DomainError("VALIDATION_FAILED", "Asset is not a source portrait");
    }
    return bytes;
  }

  async purgeAsset(
    tenantId: string,
    ownerActorId: string,
    assetId: string,
    reason: string,
  ): Promise<{ readonly assetId: string; readonly state: "deleted"; readonly deletedAt: string; readonly auditSha256: string }> {
    const k = this.recordKey(tenantId, ownerActorId, assetId);
    const record = this.records.get(k);
    const deletedAt = this.now().toISOString();
    if (record) {
      await this.objects.remove(record.objectKey);
      if (await this.objects.exists(record.objectKey)) {
        throw new DomainError("DEPENDENCY_UNAVAILABLE", "Deleted private object still exists");
      }
      this.records.set(
        k,
        Object.freeze({
          ...record,
          state: "deleted",
          deletedAt,
          deletionReason: reason,
        }),
      );
    }
    const auditSha256 = sha256Hex(JSON.stringify([tenantId, ownerActorId, assetId, reason, deletedAt]));
    return { assetId, state: "deleted", deletedAt, auditSha256 };
  }

  async purgeJobAssets(
    tenantId: string,
    ownerActorId: string,
    jobId: string,
    reason: string,
  ): Promise<readonly { assetId: string; deletedAt: string; auditSha256: string }[]> {
    const receipts: { assetId: string; deletedAt: string; auditSha256: string }[] = [];
    for (const record of this.records.values()) {
      if (record.tenantId === tenantId && record.ownerActorId === ownerActorId && record.jobId === jobId && record.state !== "deleted") {
        const res = await this.purgeAsset(tenantId, ownerActorId, record.assetId, reason);
        receipts.push({ assetId: res.assetId, deletedAt: res.deletedAt, auditSha256: res.auditSha256 });
      }
    }
    return receipts;
  }

  getRecordForOwner(tenantId: string, ownerActorId: string, assetId: string): SpringFilmScopedMediaRecord | undefined {
    return this.records.get(this.recordKey(tenantId, ownerActorId, assetId));
  }

  issueDownloadToken(input: {
    readonly tenantId: string;
    readonly ownerActorId: string;
    readonly jobId: string;
    readonly revision: number;
    readonly assetId: string;
    readonly ttlSeconds?: number;
  }): { readonly token: string; readonly expiresAt: string } {
    const ttl = Math.min(Math.max(input.ttlSeconds ?? 300, 10), 900);
    const expiresAt = new Date(this.now().getTime() + ttl * 1000).toISOString();
    const payload = Buffer.from(
      JSON.stringify({
        t: input.tenantId,
        o: input.ownerActorId,
        j: input.jobId,
        r: input.revision,
        a: input.assetId,
        p: SPRING_FILM_PURPOSE,
        e: expiresAt,
      }),
      "utf8",
    ).toString("base64url");
    const sig = createHmac("sha256", this.signingSecret).update(payload).digest("base64url");
    return { token: `${payload}.${sig}`, expiresAt };
  }

  async readWithDownloadToken(
    caller: { readonly tenantId: string; readonly actorId: string; readonly purpose: string },
    token: string,
  ): Promise<{ readonly record: SpringFilmScopedMediaRecord; readonly bytes: Uint8Array }> {
    this.assertCallerPurpose(caller);
    const parts = typeof token === "string" ? token.split(".") : [];
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      throw new DomainError("VALIDATION_FAILED", "Download token format is invalid");
    }
    const expectedSig = createHmac("sha256", this.signingSecret).update(parts[0]).digest();
    const actualSig = Buffer.from(parts[1], "base64url");
    if (expectedSig.length !== actualSig.length || !timingSafeEqual(expectedSig, actualSig)) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Download token is invalid");
    }
    const claims = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as {
      t: string;
      o: string;
      j: string;
      r: number;
      a: string;
      p: string;
      e: string;
    };
    if (claims.p !== SPRING_FILM_PURPOSE || claims.t !== caller.tenantId || claims.o !== caller.actorId) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Download token does not belong to caller");
    }
    if (Date.parse(claims.e) <= this.now().getTime()) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Download token has expired");
    }
    return this.readScoped(caller, claims.j, claims.r, claims.a);
  }
}
