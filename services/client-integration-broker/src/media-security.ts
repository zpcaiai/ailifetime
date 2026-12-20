import jpeg from "jpeg-js";
import { createPublicKey, randomUUID, verify, type KeyObject } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import {
  BrokerError,
  RotatingSecretFile,
  configuration,
  dependency,
  exactKeys,
  identifier,
  object,
  safeInteger,
  sha256,
  timestamp,
  validation,
  type JpegNormalizerPort,
  type MediaSafetyEvidence,
  type MediaSafetyScannerPort,
  type ParticipantMappingEvidence,
} from "./contracts.js";

const MAX_MEDIA_BYTES = 25 * 1024 * 1024;
const MAX_PIXELS = 64 * 1024 * 1024;
const MAX_SCANNER_RESPONSE_BYTES = 64 * 1024;

/** Decodes the entire JPEG and re-encodes pixels without EXIF, XMP, ICC or comments. */
export class JpegJsNormalizer implements JpegNormalizerPort {
  async normalize(value: Uint8Array) {
    const bytes = Buffer.from(value);
    if (bytes.byteLength < 4 || bytes.byteLength > MAX_MEDIA_BYTES ||
        bytes[0] !== 0xff || bytes[1] !== 0xd8 || bytes[2] !== 0xff ||
        bytes.at(-2) !== 0xff || bytes.at(-1) !== 0xd9) {
      throw invalidMedia("media does not have a complete JPEG byte signature");
    }
    try {
      const orientation = jpegOrientation(bytes);
      const decoded = jpeg.decode(bytes, {
        useTArray: true,
        formatAsRGBA: true,
        tolerantDecoding: false,
        maxResolutionInMP: MAX_PIXELS / 1_000_000,
        maxMemoryUsageInMB: 384,
      });
      try {
        if (!Number.isSafeInteger(decoded.width) || !Number.isSafeInteger(decoded.height) ||
            decoded.width < 1 || decoded.height < 1 || decoded.width > 8_192 || decoded.height > 8_192 ||
            decoded.width * decoded.height > MAX_PIXELS || decoded.data.byteLength !== decoded.width * decoded.height * 4) {
          throw invalidMedia("media is not a supported single-frame JPEG");
        }
        const normalized = orientRgba(decoded.data, decoded.width, decoded.height, orientation);
        try {
          const output = jpeg.encode(normalized, 92);
          if (output.data.byteLength < 4 || output.data.byteLength > MAX_MEDIA_BYTES ||
              output.data[0] !== 0xff || output.data[1] !== 0xd8 || output.data.at(-2) !== 0xff || output.data.at(-1) !== 0xd9 ||
              output.width < 1 || output.height < 1) {
            throw invalidMedia("canonical JPEG output is invalid");
          }
          return {
            bytes: output.data,
            width: output.width,
            height: output.height,
            metadataStripped: true as const,
          };
        } finally {
          normalized.data.fill(0);
        }
      } finally {
        decoded.data.fill(0);
      }
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      throw invalidMedia("JPEG structure cannot be fully decoded");
    } finally {
      bytes.fill(0);
    }
  }
}

function jpegOrientation(bytes: Buffer): number {
  let offset = 2;
  while (offset + 4 <= bytes.length) {
    if (bytes[offset] !== 0xff) throw invalidMedia("JPEG marker framing is invalid");
    while (bytes[offset] === 0xff) offset += 1;
    const marker = bytes[offset];
    offset += 1;
    if (marker === undefined || marker === 0x00) throw invalidMedia("JPEG marker is invalid");
    if (marker === 0xd9 || marker === 0xda) return 1;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
    if (offset + 2 > bytes.length) throw invalidMedia("JPEG segment length is missing");
    const length = bytes.readUInt16BE(offset);
    if (length < 2 || offset + length > bytes.length) throw invalidMedia("JPEG segment exceeds the input");
    if (marker === 0xe1 && length >= 16 && bytes.subarray(offset + 2, offset + 8).equals(Buffer.from("Exif\0\0"))) {
      return exifOrientation(bytes.subarray(offset + 8, offset + length));
    }
    offset += length;
  }
  throw invalidMedia("JPEG scan data is missing");
}

function exifOrientation(tiff: Buffer): number {
  if (tiff.length < 8) throw invalidMedia("EXIF TIFF header is incomplete");
  const littleEndian = tiff.subarray(0, 2).equals(Buffer.from("II"));
  const bigEndian = tiff.subarray(0, 2).equals(Buffer.from("MM"));
  if (!littleEndian && !bigEndian) throw invalidMedia("EXIF byte order is invalid");
  const uint16 = (offset: number) => littleEndian ? tiff.readUInt16LE(offset) : tiff.readUInt16BE(offset);
  const uint32 = (offset: number) => littleEndian ? tiff.readUInt32LE(offset) : tiff.readUInt32BE(offset);
  if (uint16(2) !== 42) throw invalidMedia("EXIF TIFF marker is invalid");
  const directoryOffset = uint32(4);
  if (directoryOffset > tiff.length - 2) throw invalidMedia("EXIF directory offset is invalid");
  const entries = uint16(directoryOffset);
  if (entries > 512 || directoryOffset + 2 + entries * 12 > tiff.length) {
    throw invalidMedia("EXIF directory is invalid");
  }
  for (let index = 0; index < entries; index += 1) {
    const entry = directoryOffset + 2 + index * 12;
    if (uint16(entry) !== 0x0112) continue;
    if (uint16(entry + 2) !== 3 || uint32(entry + 4) !== 1) throw invalidMedia("EXIF orientation type is invalid");
    const orientation = uint16(entry + 8);
    if (orientation < 1 || orientation > 8) throw invalidMedia("EXIF orientation value is invalid");
    return orientation;
  }
  return 1;
}

function orientRgba(data: Uint8Array, width: number, height: number, orientation: number) {
  const swapsAxes = orientation >= 5;
  const outputWidth = swapsAxes ? height : width;
  const outputHeight = swapsAxes ? width : height;
  if (orientation === 1) return { data: Uint8Array.from(data), width, height };
  const output = new Uint8Array(data.length);
  for (let y = 0; y < outputHeight; y += 1) {
    for (let x = 0; x < outputWidth; x += 1) {
      const [sourceX, sourceY] = sourcePixel(x, y, width, height, orientation);
      const source = (sourceY * width + sourceX) * 4;
      const destination = (y * outputWidth + x) * 4;
      output.set(data.subarray(source, source + 4), destination);
    }
  }
  return { data: output, width: outputWidth, height: outputHeight };
}

function sourcePixel(x: number, y: number, width: number, height: number, orientation: number): [number, number] {
  switch (orientation) {
    case 2: return [width - 1 - x, y];
    case 3: return [width - 1 - x, height - 1 - y];
    case 4: return [x, height - 1 - y];
    case 5: return [y, x];
    case 6: return [y, height - 1 - x];
    case 7: return [width - 1 - y, height - 1 - x];
    case 8: return [width - 1 - y, x];
    default: return [x, y];
  }
}

/** Explicit deployment boundary used until a real malware/face scanner is configured. */
export class FailClosedMediaSafetyScanner implements MediaSafetyScannerPort {
  scan(): Promise<MediaSafetyEvidence> {
    return Promise.reject(new BrokerError(
      "NOT_CONFIGURED",
      "media safety scanner is not configured",
      503,
      false,
    ));
  }
  approveParticipants(): Promise<ParticipantMappingEvidence> {
    return Promise.reject(new BrokerError(
      "NOT_CONFIGURED",
      "media participant identity-review authority is not configured",
      503,
      false,
    ));
  }
  readiness(): Promise<boolean> { return Promise.resolve(false); }
}

export interface HttpsMediaSafetyScannerOptions {
  readonly baseUrl: string;
  readonly tokenFile: RotatingSecretFile;
  readonly timeoutMs?: number;
  readonly fetch?: typeof fetch;
  readonly clock?: () => Date;
  readonly receiptAuthority?: {
    readonly publicKeyFile: string;
    readonly provider: string;
    readonly policyId: string;
    readonly policySha256: string;
    readonly modelVersion: string;
    readonly keyId: string;
    readonly environment: "test" | "development" | "staging" | "production";
  };
}

/**
 * Sends the canonical, metadata-free JPEG to a separately operated scanner.
 * Its closed response is bound to the exact canonical digest and supplies the
 * malware/content/face evidence consumed by B07.
 */
export class HttpsMediaSafetyScanner implements MediaSafetyScannerPort {
  readonly #origin: string;
  readonly #timeoutMs: number;
  readonly #fetch: typeof fetch;
  readonly #clock: () => Date;
  readonly #receiptPublicKey?: KeyObject;

  constructor(private readonly options: HttpsMediaSafetyScannerOptions) {
    let url: URL;
    try { url = new URL(options.baseUrl); } catch { throw validation("media scanner URL is invalid"); }
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || !["", "/"].includes(url.pathname)) {
      throw validation("media scanner must be a credential-free HTTPS origin");
    }
    const timeout = options.timeoutMs ?? 15_000;
    if (!Number.isSafeInteger(timeout) || timeout < 500 || timeout > 60_000) throw validation("media scanner timeout is invalid");
    this.#origin = url.origin;
    this.#timeoutMs = timeout;
    this.#fetch = options.fetch ?? fetch;
    this.#clock = options.clock ?? (() => new Date());
    if (options.receiptAuthority !== undefined) {
      const authority = options.receiptAuthority;
      identifier(authority.provider, "media scanner expected provider");
      identifier(authority.policyId, "media scanner expected policyId");
      identifier(authority.modelVersion, "media scanner expected modelVersion");
      identifier(authority.keyId, "media scanner expected keyId");
      if (!/^[a-f0-9]{64}$/.test(authority.policySha256) ||
          !["test", "development", "staging", "production"].includes(authority.environment)) {
        throw configuration("media scanner receipt authority is invalid");
      }
      this.#receiptPublicKey = scannerPublicKey(authority.publicKeyFile);
    }
  }

  authority(): ReturnType<NonNullable<MediaSafetyScannerPort["authority"]>> {
    const authority = this.options.receiptAuthority;
    if (authority === undefined) return undefined;
    return {
      mediaSafetyPolicySha256: authority.policySha256,
      provider: authority.provider,
      policyId: authority.policyId,
      modelVersion: authority.modelVersion,
      keyId: authority.keyId,
      environment: authority.environment,
    };
  }

  verifyEvidence(evidence: MediaSafetyEvidence): void {
    const authority = this.options.receiptAuthority;
    if (authority === undefined) {
      if (evidence.version !== "ltm.media-safety-evidence.v2") throw dependency("persisted media safety evidence authority is invalid", false);
      return;
    }
    if (evidence.version !== "ltm.media-safety-evidence.v3" || evidence.provider !== authority.provider ||
        evidence.environment !== authority.environment || evidence.policyId !== authority.policyId ||
        evidence.policySha256 !== authority.policySha256 || evidence.modelVersion !== authority.modelVersion ||
        evidence.keyId !== authority.keyId || evidence.signature === undefined || this.#receiptPublicKey === undefined) {
      throw dependency("persisted media safety evidence authority is invalid", false);
    }
    const signed: Record<string, unknown> = { ...evidence };
    delete signed.signature;
    if (!verify(null, Buffer.from(canonicalJson(signed)), this.#receiptPublicKey, Buffer.from(evidence.signature, "base64url"))) {
      throw dependency("persisted media safety evidence signature is invalid", false);
    }
  }

  async scan(input: Parameters<MediaSafetyScannerPort["scan"]>[0]): Promise<MediaSafetyEvidence> {
    if (input.bytes.byteLength < 1 || input.bytes.byteLength > MAX_MEDIA_BYTES || sha256(input.bytes) !== input.canonicalSha256) {
      throw validation("media scanner input digest is invalid");
    }
    const tenantId = identifier(input.tenantId, "tenantId");
    const actorId = identifier(input.actorId, "actorId");
    const mediaReference = identifier(input.mediaReference, "mediaReference");
    const requestNonce = `scan_${randomUUID()}`;
    const requestBytes = Buffer.from(input.bytes);
    let response: Response;
    try {
      response = await this.#fetch(`${this.#origin}/v1/media/scan`, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(this.#timeoutMs),
        headers: {
          accept: "application/json",
          authorization: `Bearer ${this.options.tokenFile.read()}`,
          "content-type": "image/jpeg",
          "x-ltm-tenant-id": tenantId,
          "x-ltm-actor-id": actorId,
          "x-ltm-media-reference": mediaReference,
          "x-ltm-content-sha256": input.canonicalSha256,
          "x-ltm-request-nonce": requestNonce,
        },
        body: requestBytes,
      });
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      throw dependency("media safety scanner is unavailable");
    } finally { requestBytes.fill(0); }
    await assertScannerResponse(response, "media safety scanner");
    try {
      const payload = object(await boundedJson(response), "media safety response");
      const authority = this.options.receiptAuthority;
      exactKeys(payload, authority === undefined ? [
        "version", "requestNonce", "evidenceId", "provider", "tenantId", "actorId", "mediaReference",
        "canonicalSha256", "malwareState", "contentPolicyState", "faceCount", "faceSubjectReferences", "assessedAt",
      ] : [
        "version", "requestNonce", "evidenceId", "provider", "environment", "policyId", "policySha256", "modelVersion",
        "keyId", "tenantId", "actorId", "mediaReference", "canonicalSha256", "malwareState", "contentPolicyState",
        "faceCount", "faceSubjectReferences", "assessedAt", "signature",
      ], "media safety response");
      if (payload.version !== (authority === undefined ? "ltm.media-safety-evidence.v2" : "ltm.media-safety-evidence.v3") ||
          payload.requestNonce !== requestNonce ||
          payload.tenantId !== tenantId || payload.actorId !== actorId || payload.mediaReference !== mediaReference ||
          payload.canonicalSha256 !== input.canonicalSha256 || payload.malwareState !== "clean" ||
          payload.contentPolicyState !== "allowed") {
        throw new Error("media safety response binding mismatch");
      }
      if (authority !== undefined) {
        const signatureValue = payload.signature;
        if (payload.provider !== authority.provider || payload.environment !== authority.environment ||
            payload.policyId !== authority.policyId || payload.policySha256 !== authority.policySha256 ||
            payload.modelVersion !== authority.modelVersion || payload.keyId !== authority.keyId ||
            typeof signatureValue !== "string" || !/^[A-Za-z0-9_-]{80,256}$/.test(signatureValue) ||
            this.#receiptPublicKey === undefined) throw new Error("media safety receipt authority mismatch");
        const signed = { ...payload };
        delete signed.signature;
        if (!verify(null, Buffer.from(canonicalJson(signed)), this.#receiptPublicKey, Buffer.from(signatureValue, "base64url"))) {
          throw new Error("media safety receipt signature mismatch");
        }
      }
      const assessedAt = timestamp(payload.assessedAt, "media safety assessedAt");
      const age = this.#clock().getTime() - Date.parse(assessedAt);
      if (age < -5 * 60_000 || age > 15 * 60_000) throw new Error("media safety evidence time window invalid");
      const faceCount = safeInteger(payload.faceCount, "media safety faceCount", 1, 20);
      const faceSubjectReferences = responseIdentifiers(payload.faceSubjectReferences, "faceSubjectReferences", faceCount);
      return {
        version: authority === undefined ? "ltm.media-safety-evidence.v2" : "ltm.media-safety-evidence.v3",
        requestNonce,
        evidenceId: identifier(payload.evidenceId, "media safety evidenceId"),
        provider: identifier(payload.provider, "media safety provider"),
        tenantId,
        actorId,
        mediaReference,
        canonicalSha256: input.canonicalSha256,
        malwareState: "clean",
        contentPolicyState: "allowed",
        faceCount,
        faceSubjectReferences,
        assessedAt,
        ...(authority === undefined ? {} : {
          environment: authority.environment,
          policyId: authority.policyId,
          policySha256: authority.policySha256,
          modelVersion: authority.modelVersion,
          keyId: authority.keyId,
          signature: payload.signature as string,
        }),
      };
    } catch (error) {
      if (error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE") throw error;
      throw dependency("media safety scanner returned an invalid closed response", false);
    }
  }

  async approveParticipants(
    input: Parameters<MediaSafetyScannerPort["approveParticipants"]>[0],
  ): Promise<ParticipantMappingEvidence> {
    const participantIds = requestIdentifiers(input.participantIds, "participantIds", input.scanEvidence.faceCount);
    const faceSubjectReferences = requestIdentifiers(
      input.scanEvidence.faceSubjectReferences,
      "faceSubjectReferences",
      input.scanEvidence.faceCount,
    );
    const tenantId = identifier(input.tenantId, "tenantId");
    const actorId = identifier(input.actorId, "actorId");
    const mediaReference = identifier(input.mediaReference, "mediaReference");
    if (input.scanEvidence.canonicalSha256 !== input.canonicalSha256 ||
        input.scanEvidence.tenantId !== tenantId || input.scanEvidence.actorId !== actorId ||
        input.scanEvidence.mediaReference !== mediaReference) {
      throw validation("participant review scan binding is invalid");
    }
    const requestNonce = `mapping_${randomUUID()}`;
    let response: Response;
    try {
      response = await this.#fetch(`${this.#origin}/v1/media/participant-mappings`, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(this.#timeoutMs),
        headers: {
          accept: "application/json",
          authorization: `Bearer ${this.options.tokenFile.read()}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          version: "ltm.media-participant-mapping-request.v2",
          requestNonce,
          tenantId,
          actorId,
          mediaReference,
          canonicalSha256: input.canonicalSha256,
          scanEvidenceId: input.scanEvidence.evidenceId,
          participantIds,
          faceSubjectReferences,
        }),
      });
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      throw dependency("media participant identity-review authority is unavailable");
    }
    await assertScannerResponse(response, "media participant identity-review authority");
    try {
      const payload = object(await boundedJson(response), "participant mapping response");
      exactKeys(payload, [
        "version", "requestNonce", "evidenceId", "provider", "tenantId", "actorId", "mediaReference",
        "canonicalSha256", "scanEvidenceId", "participantIds", "faceSubjectReferences", "state", "assessedAt",
      ], "participant mapping response");
      const returnedParticipants = responseIdentifiers(payload.participantIds, "participantIds", participantIds.length);
      const returnedFaces = responseIdentifiers(payload.faceSubjectReferences, "faceSubjectReferences", faceSubjectReferences.length);
      if (payload.version !== "ltm.media-participant-mapping.v2" || payload.requestNonce !== requestNonce ||
          payload.tenantId !== tenantId || payload.actorId !== actorId || payload.mediaReference !== mediaReference ||
          payload.state !== "approved" || payload.canonicalSha256 !== input.canonicalSha256 ||
          payload.scanEvidenceId !== input.scanEvidence.evidenceId || !sameStrings(returnedParticipants, participantIds) ||
          !sameStrings(returnedFaces, faceSubjectReferences)) {
        throw new Error("participant mapping response binding mismatch");
      }
      const assessedAt = timestamp(payload.assessedAt, "participant mapping assessedAt");
      const age = this.#clock().getTime() - Date.parse(assessedAt);
      if (age < -5 * 60_000 || age > 15 * 60_000) throw new Error("participant mapping time window invalid");
      return {
        version: "ltm.media-participant-mapping.v2",
        requestNonce,
        evidenceId: identifier(payload.evidenceId, "participant mapping evidenceId"),
        provider: identifier(payload.provider, "participant mapping provider"),
        tenantId,
        actorId,
        mediaReference,
        canonicalSha256: input.canonicalSha256,
        scanEvidenceId: input.scanEvidence.evidenceId,
        participantIds,
        faceSubjectReferences,
        state: "approved",
        assessedAt,
      };
    } catch (error) {
      if (error instanceof BrokerError && error.code === "DEPENDENCY_UNAVAILABLE") throw error;
      throw dependency("participant identity-review authority returned an invalid closed response", false);
    }
  }

  async readiness(): Promise<boolean> {
    if (!this.options.tokenFile.ready()) return false;
    try {
      const response = await this.#fetch(`${this.#origin}/health/ready`, {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(this.#timeoutMs),
        headers: { accept: "application/json", authorization: `Bearer ${this.options.tokenFile.read()}` },
      });
      if (!response.ok) {
        await cancelResponseBody(response);
        return false;
      }
      const payload = object(await boundedJson(response), "media scanner readiness");
      exactKeys(payload, ["ready"], "media scanner readiness");
      return payload.ready === true;
    } catch { return false; }
  }
}

async function boundedJson(response: Response): Promise<unknown> {
  const contentType = response.headers.get("content-type")?.trim() ?? "";
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(contentType)) {
    await cancelResponseBody(response);
    throw dependency("media scanner response content-type must be application/json", false);
  }
  const declared = response.headers.get("content-length");
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > MAX_SCANNER_RESPONSE_BYTES)) {
    await cancelResponseBody(response);
    throw dependency("media scanner response is too large", false);
  }
  const reader = response.body?.getReader();
  if (reader === undefined) throw dependency("media scanner response body is unavailable", false);
  const chunks: Buffer[] = [];
  let total = 0;
  let completed = false;
  let cancelled = false;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) { completed = true; break; }
      const bytes = Buffer.from(next.value);
      total += bytes.byteLength;
      if (total > MAX_SCANNER_RESPONSE_BYTES) {
        bytes.fill(0);
        await reader.cancel("media scanner response exceeded the bounded contract").catch(() => undefined);
        cancelled = true;
        throw dependency("media scanner response is too large", false);
      }
      chunks.push(bytes);
    }
    if (total < 2) throw dependency("media scanner response size is invalid", false);
    const bytes = Buffer.concat(chunks, total);
    try { return JSON.parse(bytes.toString("utf8")) as unknown; }
    catch { throw dependency("media scanner returned invalid JSON", false); }
    finally { bytes.fill(0); }
  } finally {
    if (!completed && !cancelled) await reader.cancel().catch(() => undefined);
    for (const chunk of chunks) chunk.fill(0);
    reader.releaseLock();
  }
}

export interface JpegPreflightAutoCropBox {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
  readonly targetAspectRatio: "3:4";
}

export interface JpegPreflightMetrics {
  readonly width: number;
  readonly height: number;
  readonly byteLength: number;
  readonly magicVerified: true;
  readonly exifGpsRemoved: true;
  readonly sensitiveAppMarkersRemaining: 0;
  readonly perceptualDHashHex: string;
  readonly resolutionScore: number;
  readonly illuminationScore: number;
  readonly motionBlurScore: number;
  readonly occlusionScore: number;
  readonly poseAngleScore: number;
  readonly framingCropScore: number;
  readonly backgroundClutterScore: number;
  readonly overallScore: number;
  readonly autoCropBox: JpegPreflightAutoCropBox;
  readonly biometricSearchPerformed: false;
  readonly identityMatchingPerformed: false;
}

export interface JpegPreflightOptions {
  readonly minDimensionPx?: number;
  readonly maxAspectRatio?: number;
}

function roundScore(value: number): number {
  const clamped = Math.max(0, Math.min(1, Number.isFinite(value) ? value : 0));
  return Math.round(clamped * 10_000) / 10_000;
}

export function assertZeroMetadataMarkers(bytes: Buffer): 0 {
  if (
    bytes.byteLength < 4 ||
    bytes.byteLength > MAX_MEDIA_BYTES ||
    bytes[0] !== 0xff ||
    bytes[1] !== 0xd8 ||
    bytes[2] !== 0xff ||
    bytes.at(-2) !== 0xff ||
    bytes.at(-1) !== 0xd9
  ) {
    throw invalidMedia("media does not have a complete JPEG byte signature");
  }
  let offset = 2;
  let sawScanData = false;
  while (offset + 4 <= bytes.length) {
    if (bytes[offset] !== 0xff) throw invalidMedia("JPEG marker framing is invalid");
    while (bytes[offset] === 0xff) offset += 1;
    const marker = bytes[offset];
    offset += 1;
    if (marker === undefined || marker === 0x00) throw invalidMedia("JPEG marker is invalid");
    if (marker === 0xd9) break;
    if (marker === 0xda) {
      sawScanData = true;
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
    if (offset + 2 > bytes.length) throw invalidMedia("JPEG segment length is missing");
    const length = bytes.readUInt16BE(offset);
    if (length < 2 || offset + length > bytes.length) throw invalidMedia("JPEG segment exceeds the input");
    if ((marker >= 0xe1 && marker <= 0xef) || marker === 0xfe) {
      throw invalidMedia("EXIF, GPS, XMP, ICC, or comment metadata segment survived normalization");
    }
    offset += length;
  }
  if (!sawScanData) throw invalidMedia("JPEG scan data is missing");
  return 0;
}

export function hammingDistanceDHash(leftHex: string, rightHex: string): number {
  if (!/^[a-f0-9]{16}$/.test(leftHex) || !/^[a-f0-9]{16}$/.test(rightHex)) {
    throw validation("perceptual dHash must be a 16-hex-character 64-bit digest");
  }
  let xor = BigInt(`0x${leftHex}`) ^ BigInt(`0x${rightHex}`);
  let distance = 0;
  while (xor > 0n) {
    distance += Number(xor & 1n);
    xor >>= 1n;
  }
  return distance;
}

/**
 * Decodes canonical JPEG RGBA pixels and computes deterministic, non-biometric
 * preflight quality metrics, 64-bit perceptual difference hash, and salience-based
 * 3:4 portrait auto-crop geometry. Zero race/health/personality/risk inference.
 */
export function analyzeJpegPreflightMetrics(
  value: Uint8Array,
  options: JpegPreflightOptions = {},
): JpegPreflightMetrics {
  const minDimensionPx = options.minDimensionPx ?? 32;
  const maxAspectRatio = options.maxAspectRatio ?? 4;
  const bytes = Buffer.from(value);
  try {
    const sensitiveAppMarkersRemaining = assertZeroMetadataMarkers(bytes);
    let decoded: { width: number; height: number; data: Uint8Array };
    try {
      decoded = jpeg.decode(bytes, {
        useTArray: true,
        formatAsRGBA: true,
        tolerantDecoding: false,
        maxResolutionInMP: MAX_PIXELS / 1_000_000,
        maxMemoryUsageInMB: 384,
      });
    } catch {
      throw invalidMedia("JPEG structure cannot be decoded for preflight");
    }
    try {
      const { width, height, data } = decoded;
      if (
        !Number.isSafeInteger(width) ||
        !Number.isSafeInteger(height) ||
        width < minDimensionPx ||
        height < minDimensionPx ||
        width > 8_192 ||
        height > 8_192 ||
        width * height > MAX_PIXELS ||
        data.byteLength !== width * height * 4
      ) {
        throw invalidMedia("JPEG pixel dimensions are outside allowed preflight bounds");
      }
      const aspectRatio = Math.max(width / height, height / width);
      if (!Number.isFinite(aspectRatio) || aspectRatio > maxAspectRatio) {
        throw invalidMedia("JPEG aspect ratio is deformed beyond supported portrait/landscape bounds");
      }

      const pixelCount = width * height;
      const lum = new Float32Array(pixelCount);
      try {
        let sumY = 0;
        let sumY2 = 0;
        let darkClipped = 0;
        let brightClipped = 0;
        for (let i = 0; i < pixelCount; i += 1) {
          const base = i * 4;
          const y = 0.299 * (data[base] ?? 0) + 0.587 * (data[base + 1] ?? 0) + 0.114 * (data[base + 2] ?? 0);
          lum[i] = y;
          sumY += y;
          sumY2 += y * y;
          if (y < 18) darkClipped += 1;
          if (y > 242) brightClipped += 1;
        }
        const meanY = sumY / pixelCount;
        const stdY = Math.sqrt(Math.max(0, sumY2 / pixelCount - meanY * meanY));
        const clippedRatio = (darkClipped + brightClipped) / pixelCount;

        // Illumination score: balanced mid-tone luminance (~115-145), healthy contrast, low clipping
        const exposureBalance = Math.max(0, 1 - Math.abs(meanY - 128) / 118);
        const contrastFactor = Math.min(1, stdY / 34);
        const clippingPenalty = Math.min(0.65, clippedRatio * 0.85);
        const illuminationScore = roundScore(
          Math.max(0, 0.65 * exposureBalance + 0.35 * contrastFactor - clippingPenalty),
        );

        // 2D Laplacian & Sobel gradient energy for motion-blur / sharpness, pose balance, framing & background clutter
        let laplacianSum = 0;
        let laplacianCount = 0;
        let centerSalience = 0;
        let centerPixels = 0;
        let borderHighFreq = 0;
        let borderPixels = 0;
        let gxTotal = 0;
        let gyTotal = 0;
        let weightedX = 0;
        let weightedY = 0;
        let weightSum = 0;
        let centerExtremeClipped = 0;

        const minXCenter = Math.floor(width * 0.2);
        const maxXCenter = Math.ceil(width * 0.8);
        const minYCenter = Math.floor(height * 0.15);
        const maxYCenter = Math.ceil(height * 0.85);

        for (let py = 1; py < height - 1; py += 1) {
          const rowOffset = py * width;
          for (let px = 1; px < width - 1; px += 1) {
            const idx = rowOffset + px;
            const c = lum[idx] ?? 0;
            const left = lum[idx - 1] ?? 0;
            const right = lum[idx + 1] ?? 0;
            const up = lum[idx - width] ?? 0;
            const down = lum[idx + width] ?? 0;

            const lap = Math.abs(4 * c - left - right - up - down);
            const gx = Math.abs(right - left);
            const gy = Math.abs(down - up);
            const grad = gx + gy;

            laplacianSum += lap;
            laplacianCount += 1;
            gxTotal += gx;
            gyTotal += gy;

            const inCenter = px >= minXCenter && px < maxXCenter && py >= minYCenter && py < maxYCenter;
            if (inCenter) {
              centerSalience += grad;
              centerPixels += 1;
              if (c < 14 || c > 246) centerExtremeClipped += 1;
            } else {
              borderPixels += 1;
              if (lap > 36) borderHighFreq += 1;
            }

            const centerBias = inCenter ? 1.35 : 0.45;
            const w = grad * centerBias;
            if (w > 2) {
              weightedX += px * w;
              weightedY += py * w;
              weightSum += w;
            }
          }
        }

        const meanLaplacian = laplacianCount > 0 ? laplacianSum / laplacianCount : 0;
        const motionBlurScore = roundScore(Math.min(1, meanLaplacian / 14));

        const minSide = Math.min(width, height);
        const resolutionScore = roundScore(
          minSide >= 720 ? 1 : minSide >= 480 ? 0.8 + ((minSide - 480) / 240) * 0.2 : Math.max(0.15, (minSide / 480) * 0.8),
        );

        const meanCenterGrad = centerPixels > 0 ? centerSalience / centerPixels : 0;
        const borderClutterRatio = borderPixels > 0 ? borderHighFreq / borderPixels : 0;
        const backgroundClutterScore = roundScore(1 - Math.min(0.85, borderClutterRatio * 1.4));

        const centroidX = weightSum > 0 ? weightedX / weightSum : width / 2;
        const centroidY = weightSum > 0 ? weightedY / weightSum : height / 2;
        const normOffsetX = Math.abs(centroidX - width / 2) / (width / 2);
        const normOffsetY = Math.abs(centroidY - height * 0.46) / (height / 2);
        const centeringScore = Math.max(0, 1 - 0.55 * normOffsetX - 0.45 * normOffsetY);
        const subjectPresence = Math.min(1, meanCenterGrad / 10);
        const framingCropScore = roundScore(0.6 * centeringScore + 0.4 * subjectPresence);

        // Pose / angle balance: symmetric horizontal vs vertical structural gradient balance without extreme tilt/profile cutoff
        const gradSum = gxTotal + gyTotal;
        const directionalBalance = gradSum > 0 ? 1 - Math.min(0.8, Math.abs(gxTotal - gyTotal) / gradSum) : 0.4;
        const poseAngleScore = roundScore(0.55 * directionalBalance + 0.45 * centeringScore);

        // Occlusion score: penalize heavy dark/bright blockages or dead flat occluded center region
        const centerClippedRatio = centerPixels > 0 ? centerExtremeClipped / centerPixels : 1;
        const occlusionScore = roundScore(
          Math.max(0, (1 - Math.min(0.85, centerClippedRatio * 1.15)) * (0.4 + 0.6 * subjectPresence)),
        );

        const overallScore = roundScore(
          0.2 * resolutionScore +
            0.22 * motionBlurScore +
            0.18 * illuminationScore +
            0.15 * occlusionScore +
            0.13 * framingCropScore +
            0.12 * poseAngleScore,
        );

        // Salience-centered 3:4 portrait auto-crop box bounded cleanly within [0..width, 0..height]
        let cropWidth = width;
        let cropHeight = Math.floor((cropWidth * 4) / 3);
        if (cropHeight > height) {
          cropHeight = height;
          cropWidth = Math.max(1, Math.min(width, Math.floor((cropHeight * 3) / 4)));
        }
        const rawX = Math.round(centroidX - cropWidth / 2);
        const rawY = Math.round(centroidY - cropHeight * 0.46);
        const cropX = Math.max(0, Math.min(width - cropWidth, rawX));
        const cropY = Math.max(0, Math.min(height - cropHeight, rawY));

        // 64-bit perceptual difference hash (9x8 area-averaged luminance grid)
        const gridCols = 9;
        const gridRows = 8;
        const grid = new Float64Array(gridCols * gridRows);
        for (let gyIdx = 0; gyIdx < gridRows; gyIdx += 1) {
          const y0 = Math.floor((gyIdx * height) / gridRows);
          const y1 = Math.max(y0 + 1, Math.floor(((gyIdx + 1) * height) / gridRows));
          for (let gxIdx = 0; gxIdx < gridCols; gxIdx += 1) {
            const x0 = Math.floor((gxIdx * width) / gridCols);
            const x1 = Math.max(x0 + 1, Math.floor(((gxIdx + 1) * width) / gridCols));
            let cellSum = 0;
            let cellCount = 0;
            for (let sy = y0; sy < y1; sy += 1) {
              const rOff = sy * width;
              for (let sx = x0; sx < x1; sx += 1) {
                cellSum += lum[rOff + sx] ?? 0;
                cellCount += 1;
              }
            }
            grid[gyIdx * gridCols + gxIdx] = cellCount > 0 ? cellSum / cellCount : 0;
          }
        }
        let dHashBits = 0n;
        for (let r = 0; r < 8; r += 1) {
          for (let c = 0; c < 8; c += 1) {
            dHashBits <<= 1n;
            if ((grid[r * gridCols + c] ?? 0) < (grid[r * gridCols + c + 1] ?? 0)) {
              dHashBits |= 1n;
            }
          }
        }
        const perceptualDHashHex = dHashBits.toString(16).padStart(16, "0");

        return {
          width,
          height,
          byteLength: bytes.byteLength,
          magicVerified: true,
          exifGpsRemoved: true,
          sensitiveAppMarkersRemaining,
          perceptualDHashHex,
          resolutionScore,
          illuminationScore,
          motionBlurScore,
          occlusionScore,
          poseAngleScore,
          framingCropScore,
          backgroundClutterScore,
          overallScore,
          autoCropBox: {
            x: cropX,
            y: cropY,
            width: cropWidth,
            height: cropHeight,
            targetAspectRatio: "3:4",
          },
          biometricSearchPerformed: false,
          identityMatchingPerformed: false,
        };
      } finally {
        lum.fill(0);
      }
    } finally {
      decoded.data.fill(0);
    }
  } finally {
    bytes.fill(0);
  }
}

function invalidMedia(message: string): BrokerError {
  return new BrokerError("INVALID_MEDIA", message, 422, false);
}

function safetyRejected(message: string): BrokerError {
  return new BrokerError("SAFETY_REJECTED", message, 422, false);
}

function requestIdentifiers(value: unknown, label: string, exactLength: number): readonly string[] {
  if (!Array.isArray(value) || value.length !== exactLength || value.length < 1 || value.length > 20 ||
      value.some((entry) => typeof entry !== "string") || new Set(value).size !== value.length) {
    throw validation(`${label} must contain exactly ${exactLength} unique identifiers`);
  }
  return value.map((entry) => identifier(entry, label));
}

function responseIdentifiers(value: unknown, label: string, exactLength: number): readonly string[] {
  return requestIdentifiers(value, label, exactLength);
}

async function cancelResponseBody(response: Response): Promise<void> {
  try { await response.body?.cancel(); }
  catch { /* releasing an unread upstream response stream must not mask the primary failure */ }
}

async function assertScannerResponse(response: Response, dependencyName: string): Promise<void> {
  if (response.ok) return;
  await cancelResponseBody(response);
  if (response.status === 422) throw safetyRejected(`${dependencyName} explicitly rejected the media`);
  if ([401, 403, 404].includes(response.status)) {
    throw configuration(`${dependencyName} authentication or endpoint configuration was rejected`);
  }
  if ([408, 409, 425, 429].includes(response.status) || response.status >= 500) {
    throw dependency(`${dependencyName} is temporarily unavailable`, true);
  }
  throw dependency(`${dependencyName} rejected the request without safety evidence`, false);
}

function sameStrings(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function scannerPublicKey(path: string): KeyObject {
  if (!path.startsWith("/")) throw configuration("media scanner receipt public key path must be absolute");
  try {
    const metadata = statSync(path);
    if (!metadata.isFile() || metadata.size < 64 || metadata.size > 32 * 1024 || (metadata.mode & 0o022) !== 0) {
      throw new Error("unsafe public key");
    }
    return createPublicKey(readFileSync(path));
  } catch { throw configuration("media scanner receipt public key is unavailable or invalid"); }
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean" || typeof value === "number") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value !== "object") throw configuration("media scanner signed receipt contains an unsupported value");
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entry]) => entry !== undefined)
    .sort(([left], [right]) => left.localeCompare(right));
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJson(entry)}`).join(",")}}`;
}
