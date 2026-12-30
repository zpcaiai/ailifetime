import { isAbsolute } from "node:path";
import { readFileSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { DomainError, type ActorContext, type Role } from "@ltm/core";
import type { WechatPlatformPort } from "./wechat-platform.js";

const MAX_BROKER_RESPONSE_BYTES = 512 * 1024;
const CLIENT_ROLES = new Set<Role>([
  "consumer", "household_admin", "guardian", "partner_employee", "partner_admin", "studio_operator",
  "support_agent", "moderator", "privacy_officer", "finance_operator", "platform_admin", "auditor", "service_account",
]);

export interface ClientSessionProjection {
  readonly accessToken: string;
  readonly expiresAt: string;
  readonly tenantId: string;
  readonly actorId: string;
  readonly roles: readonly Role[];
  readonly purpose: string;
}

export interface WechatIdentityPort {
  createSession(input: {
    readonly code: string;
    readonly consentVersion: string;
    readonly clientRequestId: string;
    readonly idempotencyKey: string;
    readonly requestId: string;
  }): Promise<{ readonly session: ClientSessionProjection }>;
  refreshSession(input: {
    readonly accessToken: string;
    readonly idempotencyKey: string;
    readonly requestId: string;
  }): Promise<{ readonly session: ClientSessionProjection }>;
  revokeSession(input: {
    readonly accessToken: string;
    readonly idempotencyKey: string;
    readonly requestId: string;
  }): Promise<void>;
  readiness(): Promise<{ readonly ready: boolean; readonly dependency: string }>;
}

export interface ResumableUploadPort {
  create(context: ActorContext, input: {
    readonly fileSize: number;
    readonly fileDigest: string;
    readonly digestAlgorithm: "sha256";
    readonly contentType: "image/jpeg";
    readonly clientRequestId: string;
    readonly idempotencyKey: string;
  }): Promise<{ readonly uploadId: string; readonly nextOffset: number; readonly expiresAt: string }>;
  append(context: ActorContext, input: {
    readonly uploadId: string;
    readonly bytes: Uint8Array;
    readonly start: number;
    readonly end: number;
    readonly total: number;
    readonly idempotencyKey: string;
  }): Promise<{ readonly nextOffset: number }>;
  complete(context: ActorContext, input: {
    readonly uploadId: string;
    readonly fileDigest: string;
    readonly digestAlgorithm: "sha256";
    readonly idempotencyKey: string;
  }): Promise<{ readonly uploadId: string; readonly assetId: string; readonly state: "available" }>;
  cancel(context: ActorContext, input: {
    readonly uploadId: string;
    readonly idempotencyKey: string;
  }): Promise<void>;
  resolveIntake(context: ActorContext, input: {
    readonly assetId: string;
    readonly participantIds: readonly string[];
    readonly idempotencyKey: string;
  }): Promise<MediaIntakeProjection>;
  analyzePreflightMetrics?(context: ActorContext, input: {
    readonly assetId: string;
    readonly idempotencyKey: string;
  }): Promise<MediaPreflightMetricsProjection>;
  deleteAsset(context: ActorContext, input: {
    readonly assetId: string;
    readonly reason: string;
    readonly idempotencyKey: string;
  }): Promise<MediaDeletionProjection>;
  issueDownloadAuthorization?(context: ActorContext, input: {
    readonly assetId: string;
    readonly audience: string;
    readonly purpose: string;
    readonly ttlSeconds: number;
    readonly idempotencyKey: string;
  }): Promise<MediaDownloadAuthorizationProjection>;
  readAuthorizedMedia?(context: ActorContext, input: {
    readonly token: string;
  }): Promise<AuthorizedMediaStreamProjection>;
  placeLegalHold?(context: ActorContext, input: {
    readonly assetId: string;
    readonly reason: string;
    readonly authority: string;
    readonly expiresAt: string;
    readonly idempotencyKey: string;
  }): Promise<MediaLegalHoldProjection>;
  releaseLegalHold?(context: ActorContext, input: {
    readonly assetId: string;
    readonly holdId: string;
    readonly reason: string;
    readonly authority: string;
    readonly idempotencyKey: string;
  }): Promise<MediaLegalHoldProjection>;
  runLifecycleMaintenance?(context: ActorContext, input: {
    readonly limit: number;
    readonly cursor?: string;
    readonly idempotencyKey: string;
  }): Promise<MediaLifecycleMaintenanceProjection>;
  scanOrphans?(context: ActorContext, input: {
    readonly maximumObjects: number;
    readonly idempotencyKey: string;
  }): Promise<MediaOrphanScanProjection>;
  readiness(): Promise<{ readonly ready: boolean; readonly dependency: string }>;
}

export interface MediaDownloadAuthorizationProjection {
  readonly downloadUrl: string;
  readonly token: string;
  readonly expiresAt: string;
}

export interface AuthorizedMediaStreamProjection {
  readonly bytes: Uint8Array;
  readonly canonicalSha256: string;
  readonly mediaReference: string;
  readonly expiresAt: string;
}

export interface MediaLegalHoldProjection {
  readonly holdId: string;
  readonly reason: string;
  readonly authority: string;
  readonly placedByActorId: string;
  readonly placedAt: string;
  readonly expiresAt?: string;
  readonly releasedAt?: string;
  readonly releasedByActorId?: string;
  readonly releaseReason?: string;
  readonly releaseAuthority?: string;
}

export interface MediaLifecycleMaintenanceProjection {
  readonly inspected: number;
  readonly expiredQueued: number;
  readonly reconciled: number;
  readonly pending: number;
  readonly resurrectionDetected: number;
  readonly cursor?: string;
}

export interface MediaOrphanScanProjection {
  readonly inspectedObjects: number;
  readonly orphanObjectKeys: readonly string[];
  readonly evidenceSha256: string;
}

export interface MediaDeletionProjection {
  readonly mediaReference: string;
  readonly state: "deleted";
  readonly auditId: string;
  readonly deletionRequestId: string;
  readonly requestedAt: string;
  readonly deletedAt: string;
  readonly policyId: string;
  readonly policySha256: string;
  readonly classification: "raw" | "intermediate" | "embedding" | "derived" | "share" | "print" | "backup";
  readonly retentionDays: number;
  readonly retentionExpiresAt: string;
  readonly encrypted: true;
  readonly deletionTargets: readonly string[];
  readonly targetReceipts: readonly MediaDeletionTargetReceiptProjection[];
}

export interface MediaDeletionTargetReceiptProjection {
  readonly schemaVersion: "ltm.media-deletion-target-receipt.v1";
  readonly targetId: string;
  readonly targetKind: "s3-object" | "s3-prefix" | "https";
  readonly deletionRequestId: string;
  readonly tenantId: string;
  readonly mediaReference: string;
  readonly canonicalSha256: string;
  readonly policySha256: string;
  readonly state: "deleted";
  readonly completedAt: string;
  readonly evidenceSha256: string;
  readonly providerReceiptId?: string;
  readonly deletedVersions?: number;
  readonly deletedMarkers?: number;
  readonly verifiedAbsent?: true;
}

export interface MediaPreflightAutoCropBox {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
  readonly targetAspectRatio: "3:4";
}

export interface MediaPreflightMetricsProjection {
  readonly assetId: string;
  readonly sourceSha256: string;
  readonly canonicalSha256: string;
  readonly lineageSha256: string;
  readonly byteLength: number;
  readonly width: number;
  readonly height: number;
  readonly faceCount: number;
  readonly malwareState: "clean";
  readonly contentPolicyState: "allowed";
  readonly scanEvidenceId: string;
  readonly scannerProvider: string;
  readonly scanAssessedAt: string;
  readonly mimeType: "image/jpeg";
  readonly metadataStripped: true;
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
  readonly autoCropBox: MediaPreflightAutoCropBox;
  readonly biometricSearchPerformed: false;
  readonly identityMatchingPerformed: false;
}

export interface MediaIntakeProjection {
  readonly assetId: string;
  readonly sourceSha256: string;
  readonly canonicalSha256: string;
  readonly lineageSha256: string;
  readonly byteLength: number;
  readonly width: number;
  readonly height: number;
  readonly faceCount: number;
  readonly scanEvidenceId: string;
  readonly scannerProvider: string;
  readonly scanAssessedAt: string;
  readonly participantIds: readonly string[];
  readonly participantMappingEvidenceId: string;
  readonly participantMappingProvider: string;
  readonly participantMappingAssessedAt: string;
  readonly participantMapComplete: true;
  readonly mimeType: "image/jpeg";
  readonly metadataStripped: true;
}

export interface ClientIntegrationPorts {
  readonly wechatIdentity?: WechatIdentityPort;
  readonly wechatPlatform?: WechatPlatformPort;
  readonly resumableUploads?: ResumableUploadPort;
}

export interface BrokerClientOptions {
  readonly baseUrl: string;
  readonly workloadTokenFile: string;
  readonly allowInsecureLoopback?: boolean;
  readonly timeoutMs?: number;
  readonly fetch?: typeof fetch;
}

export class HttpWechatIdentityBroker implements WechatIdentityPort {
  readonly #broker: BrokerClient;

  constructor(options: BrokerClientOptions) { this.#broker = new BrokerClient(options); }

  async createSession(input: Parameters<WechatIdentityPort["createSession"]>[0]): Promise<{ session: ClientSessionProjection }> {
    const value = await this.#broker.json("POST", "/v1/wechat/sessions", {
      code: bounded(input.code, "code", 512),
      consentVersion: bounded(input.consentVersion, "consentVersion", 128),
      clientRequestId: identifier(input.clientRequestId, "clientRequestId"),
    }, input.idempotencyKey, input.requestId);
    const response = record(value, "WeChat identity response");
    exactUpstreamKeys(response, ["session"], "WeChat identity response");
    return { session: sessionProjection(response.session) };
  }

  async refreshSession(input: Parameters<WechatIdentityPort["refreshSession"]>[0]): Promise<{ session: ClientSessionProjection }> {
    const value = await this.#broker.json("POST", "/v1/wechat/sessions/refresh", {}, input.idempotencyKey, input.requestId, input.accessToken);
    const response = record(value, "WeChat refresh response");
    exactUpstreamKeys(response, ["session"], "WeChat refresh response");
    return { session: sessionProjection(response.session) };
  }

  async revokeSession(input: Parameters<WechatIdentityPort["revokeSession"]>[0]): Promise<void> {
    await this.#broker.empty("POST", "/v1/wechat/sessions/revoke", {}, input.idempotencyKey, input.requestId, input.accessToken);
  }

  readiness(): Promise<{ ready: boolean; dependency: string }> { return this.#broker.readiness("wechat-identity"); }
}

export class HttpResumableUploadBroker implements ResumableUploadPort {
  readonly #broker: BrokerClient;

  constructor(options: BrokerClientOptions) { this.#broker = new BrokerClient(options); }

  async create(context: ActorContext, input: Parameters<ResumableUploadPort["create"]>[1]) {
    const value = await this.#broker.json("POST", "/v1/media/uploads", {
      principal: principal(context),
      fileSize: input.fileSize,
      fileDigest: input.fileDigest,
      digestAlgorithm: input.digestAlgorithm,
      contentType: input.contentType,
      clientRequestId: input.clientRequestId,
    }, input.idempotencyKey, context.requestId);
    const response = record(value, "upload create response");
    return {
      uploadId: identifier(response.uploadId, "uploadId"),
      nextOffset: safeInteger(response.nextOffset, "nextOffset", 0, input.fileSize),
      expiresAt: futureTimestamp(response.expiresAt, "expiresAt"),
    };
  }

  async append(context: ActorContext, input: Parameters<ResumableUploadPort["append"]>[1]) {
    const value = await this.#broker.bytes(
      "PUT", `/v1/media/uploads/${encodeURIComponent(identifier(input.uploadId, "uploadId"))}/chunks`,
      input.bytes, input.idempotencyKey, context.requestId, principalHeaders(context),
      { "content-range": `bytes ${input.start}-${input.end}/${input.total}` },
    );
    const response = record(value, "upload chunk response");
    return { nextOffset: safeInteger(response.nextOffset, "nextOffset", input.end + 1, input.total) };
  }

  async complete(context: ActorContext, input: Parameters<ResumableUploadPort["complete"]>[1]) {
    const uploadId = identifier(input.uploadId, "uploadId");
    const value = await this.#broker.json(
      "POST", `/v1/media/uploads/${encodeURIComponent(uploadId)}/complete`,
      { principal: principal(context), fileDigest: input.fileDigest, digestAlgorithm: input.digestAlgorithm },
      input.idempotencyKey, context.requestId,
    );
    const response = record(value, "upload completion response");
    if (response.state !== "available") unavailable("upload broker returned a non-terminal completion state");
    const returnedUploadId = identifier(response.uploadId, "uploadId");
    if (returnedUploadId !== uploadId) unavailable("upload broker changed the upload binding");
    return { uploadId, assetId: identifier(response.mediaReference, "mediaReference"), state: "available" as const };
  }

  async cancel(context: ActorContext, input: Parameters<ResumableUploadPort["cancel"]>[1]): Promise<void> {
    const uploadId = identifier(input.uploadId, "uploadId");
    await this.#broker.empty(
      "POST", `/v1/media/uploads/${encodeURIComponent(uploadId)}/cancel`, { principal: principal(context) },
      input.idempotencyKey, context.requestId,
    );
  }

  async resolveIntake(context: ActorContext, input: Parameters<ResumableUploadPort["resolveIntake"]>[1]): Promise<MediaIntakeProjection> {
    const assetId = identifier(input.assetId, "assetId");
    const value = await this.#broker.json(
      "POST",
      "/v1/media/intakes/resolve",
      { principal: principal(context), mediaReference: assetId, participantIds: input.participantIds },
      input.idempotencyKey,
      context.requestId,
    );
    const response = record(value, "media intake response");
    upstreamExactKeys(response, [
      "assetId", "sourceSha256", "canonicalSha256", "lineageSha256", "byteLength", "width", "height",
      "faceCount", "scanEvidenceId", "scannerProvider", "scanAssessedAt", "participantIds",
      "participantMappingEvidenceId", "participantMappingProvider", "participantMappingAssessedAt",
      "participantMapComplete", "mimeType", "metadataStripped",
    ], "media intake response");
    const returnedAssetId = identifier(response.assetId, "assetId");
    const participantIds = upstreamIdentifiers(response.participantIds, "participantIds");
    if (returnedAssetId !== assetId || response.mimeType !== "image/jpeg" || response.metadataStripped !== true ||
        response.participantMapComplete !== true || !sameStrings(participantIds, input.participantIds)) {
      unavailable("media broker changed or weakened the intake binding");
    }
    const sourceSha256 = upstreamDigest(response.sourceSha256, "sourceSha256");
    const canonicalSha256 = upstreamDigest(response.canonicalSha256, "canonicalSha256");
    const lineageSha256 = upstreamDigest(response.lineageSha256, "lineageSha256");
    const expectedLineageSha256 = createHash("sha256")
      .update(`ltm-media-lineage-v1\n${sourceSha256}\n${canonicalSha256}\n`)
      .digest("hex");
    const faceCount = safeInteger(response.faceCount, "faceCount", 1, 20);
    if (lineageSha256 !== expectedLineageSha256 || faceCount !== participantIds.length) {
      unavailable("media broker returned an invalid canonical lineage or participant mapping");
    }
    return {
      assetId,
      sourceSha256,
      canonicalSha256,
      lineageSha256,
      byteLength: safeInteger(response.byteLength, "byteLength", 1, 25 * 1024 * 1024),
      width: safeInteger(response.width, "width", 1, 8_192),
      height: safeInteger(response.height, "height", 1, 8_192),
      faceCount,
      scanEvidenceId: identifier(response.scanEvidenceId, "scanEvidenceId"),
      scannerProvider: identifier(response.scannerProvider, "scannerProvider"),
      scanAssessedAt: pastTimestamp(response.scanAssessedAt, "scanAssessedAt"),
      participantIds,
      participantMappingEvidenceId: identifier(response.participantMappingEvidenceId, "participantMappingEvidenceId"),
      participantMappingProvider: identifier(response.participantMappingProvider, "participantMappingProvider"),
      participantMappingAssessedAt: pastTimestamp(response.participantMappingAssessedAt, "participantMappingAssessedAt"),
      participantMapComplete: true,
      mimeType: "image/jpeg",
      metadataStripped: true,
    };
  }

  async analyzePreflightMetrics(
    context: ActorContext,
    input: Parameters<NonNullable<ResumableUploadPort["analyzePreflightMetrics"]>>[1],
  ): Promise<MediaPreflightMetricsProjection> {
    const assetId = identifier(input.assetId, "assetId");
    const value = await this.#broker.jsonMapped(
      "POST",
      "/v1/media/intakes/preflight-metrics",
      { principal: principal(context), mediaReference: assetId },
      input.idempotencyKey,
      context.requestId,
    );
    const response = record(value, "media preflight metrics response");
    upstreamExactKeys(
      response,
      [
        "assetId",
        "sourceSha256",
        "canonicalSha256",
        "lineageSha256",
        "byteLength",
        "width",
        "height",
        "faceCount",
        "malwareState",
        "contentPolicyState",
        "scanEvidenceId",
        "scannerProvider",
        "scanAssessedAt",
        "mimeType",
        "metadataStripped",
        "magicVerified",
        "exifGpsRemoved",
        "sensitiveAppMarkersRemaining",
        "perceptualDHashHex",
        "resolutionScore",
        "illuminationScore",
        "motionBlurScore",
        "occlusionScore",
        "poseAngleScore",
        "framingCropScore",
        "backgroundClutterScore",
        "overallScore",
        "autoCropBox",
        "biometricSearchPerformed",
        "identityMatchingPerformed",
      ],
      "media preflight metrics response",
    );
    const returnedAssetId = identifier(response.assetId, "assetId");
    const sourceSha256 = upstreamDigest(response.sourceSha256, "sourceSha256");
    const canonicalSha256 = upstreamDigest(response.canonicalSha256, "canonicalSha256");
    const lineageSha256 = upstreamDigest(response.lineageSha256, "lineageSha256");
    const expectedLineageSha256 = createHash("sha256")
      .update(`ltm-media-lineage-v1\n${sourceSha256}\n${canonicalSha256}\n`)
      .digest("hex");
    if (
      returnedAssetId !== assetId ||
      lineageSha256 !== expectedLineageSha256 ||
      response.mimeType !== "image/jpeg" ||
      response.metadataStripped !== true ||
      response.magicVerified !== true ||
      response.exifGpsRemoved !== true ||
      response.sensitiveAppMarkersRemaining !== 0 ||
      response.malwareState !== "clean" ||
      response.contentPolicyState !== "allowed" ||
      response.biometricSearchPerformed !== false ||
      response.identityMatchingPerformed !== false ||
      typeof response.perceptualDHashHex !== "string" ||
      !/^[a-f0-9]{16}$/.test(response.perceptualDHashHex)
    ) {
      unavailable("media broker returned invalid or unsafe preflight metrics");
    }
    const width = safeInteger(response.width, "width", 1, 8_192);
    const height = safeInteger(response.height, "height", 1, 8_192);
    const crop = record(response.autoCropBox, "autoCropBox");
    upstreamExactKeys(crop, ["x", "y", "width", "height", "targetAspectRatio"], "autoCropBox");
    const cropX = safeInteger(crop.x, "autoCropBox.x", 0, width - 1);
    const cropY = safeInteger(crop.y, "autoCropBox.y", 0, height - 1);
    const cropWidth = safeInteger(crop.width, "autoCropBox.width", 1, width);
    const cropHeight = safeInteger(crop.height, "autoCropBox.height", 1, height);
    if (crop.targetAspectRatio !== "3:4" || cropX + cropWidth > width || cropY + cropHeight > height) {
      unavailable("media broker returned an out-of-bounds autoCropBox");
    }
    return {
      assetId,
      sourceSha256,
      canonicalSha256,
      lineageSha256,
      byteLength: safeInteger(response.byteLength, "byteLength", 1, 25 * 1024 * 1024),
      width,
      height,
      faceCount: safeInteger(response.faceCount, "faceCount", 1, 20),
      malwareState: "clean",
      contentPolicyState: "allowed",
      scanEvidenceId: identifier(response.scanEvidenceId, "scanEvidenceId"),
      scannerProvider: identifier(response.scannerProvider, "scannerProvider"),
      scanAssessedAt: pastTimestamp(response.scanAssessedAt, "scanAssessedAt"),
      mimeType: "image/jpeg",
      metadataStripped: true,
      magicVerified: true,
      exifGpsRemoved: true,
      sensitiveAppMarkersRemaining: 0,
      perceptualDHashHex: response.perceptualDHashHex,
      resolutionScore: upstreamUnitScore(response.resolutionScore, "resolutionScore"),
      illuminationScore: upstreamUnitScore(response.illuminationScore, "illuminationScore"),
      motionBlurScore: upstreamUnitScore(response.motionBlurScore, "motionBlurScore"),
      occlusionScore: upstreamUnitScore(response.occlusionScore, "occlusionScore"),
      poseAngleScore: upstreamUnitScore(response.poseAngleScore, "poseAngleScore"),
      framingCropScore: upstreamUnitScore(response.framingCropScore, "framingCropScore"),
      backgroundClutterScore: upstreamUnitScore(response.backgroundClutterScore, "backgroundClutterScore"),
      overallScore: upstreamUnitScore(response.overallScore, "overallScore"),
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
  }

  async deleteAsset(context: ActorContext, input: Parameters<ResumableUploadPort["deleteAsset"]>[1]): Promise<MediaDeletionProjection> {
    const assetId = identifier(input.assetId, "assetId");
    const value = await this.#broker.json(
      "POST",
      `/v1/media/assets/${encodeURIComponent(assetId)}/delete`,
      { principal: principal(context), reason: bounded(input.reason, "reason", 500) },
      input.idempotencyKey,
      context.requestId,
    );
    const response = record(value, "media deletion response");
    upstreamExactKeys(response, [
      "mediaReference", "state", "auditId", "deletionRequestId", "requestedAt", "deletedAt", "policyId",
      "policySha256", "classification", "retentionDays", "retentionExpiresAt", "encrypted", "deletionTargets", "targetReceipts",
    ], "media deletion response");
    const mediaReference = identifier(response.mediaReference, "mediaReference");
    const deletionRequestId = identifier(response.deletionRequestId, "deletionRequestId");
    const policySha256 = upstreamDigest(response.policySha256, "policySha256");
    const classification = response.classification;
    if (mediaReference !== assetId || response.state !== "deleted" || response.encrypted !== true ||
        !["raw", "intermediate", "embedding", "derived", "share", "print", "backup"].includes(String(classification))) {
      unavailable("media broker changed the deletion binding");
    }
    const deletionTargets = upstreamIdentifiersBounded(response.deletionTargets, "deletionTargets", 64);
    if (!Array.isArray(response.targetReceipts) || response.targetReceipts.length !== deletionTargets.length) {
      unavailable("media broker returned an incomplete target receipt set");
    }
    let boundCanonicalSha256: string | undefined;
    const targetReceipts = response.targetReceipts.map((entry, index): MediaDeletionTargetReceiptProjection => {
      const receipt = record(entry, "media deletion target receipt");
      const optional = ["providerReceiptId", "deletedVersions", "deletedMarkers", "verifiedAbsent"]
        .filter((key) => receipt[key] !== undefined);
      upstreamExactKeys(receipt, [
        "schemaVersion", "targetId", "targetKind", "deletionRequestId", "tenantId", "mediaReference",
        "canonicalSha256", "policySha256", "state", "completedAt", "evidenceSha256", ...optional,
      ], "media deletion target receipt");
      const targetId = identifier(receipt.targetId, "target receipt targetId");
      const targetKind = receipt.targetKind;
      if (receipt.schemaVersion !== "ltm.media-deletion-target-receipt.v1" || targetId !== deletionTargets[index] ||
          !["s3-object", "s3-prefix", "https"].includes(String(targetKind)) || receipt.deletionRequestId !== deletionRequestId ||
          receipt.tenantId !== context.tenantId || receipt.mediaReference !== mediaReference ||
          receipt.policySha256 !== policySha256 || receipt.state !== "deleted") {
        unavailable("media deletion target receipt binding is invalid");
      }
      const canonicalSha256 = upstreamDigest(receipt.canonicalSha256, "target receipt canonicalSha256");
      if (boundCanonicalSha256 !== undefined && canonicalSha256 !== boundCanonicalSha256) {
        unavailable("media deletion target receipts disagree on the canonical media digest");
      }
      boundCanonicalSha256 = canonicalSha256;
      const evidenceSha256 = upstreamDigest(receipt.evidenceSha256, "target receipt evidenceSha256");
      const providerReceiptId = receipt.providerReceiptId === undefined ? undefined : identifier(receipt.providerReceiptId, "providerReceiptId");
      const deletedVersions = receipt.deletedVersions === undefined ? undefined : safeInteger(receipt.deletedVersions, "deletedVersions", 0, 100_000);
      const deletedMarkers = receipt.deletedMarkers === undefined ? undefined : safeInteger(receipt.deletedMarkers, "deletedMarkers", 0, 100_000);
      if (receipt.verifiedAbsent !== undefined && receipt.verifiedAbsent !== true) unavailable("target receipt verifiedAbsent must be true");
      const s3Target = targetKind === "s3-object" || targetKind === "s3-prefix";
      if (s3Target
        ? providerReceiptId !== undefined || deletedVersions === undefined || deletedMarkers === undefined || receipt.verifiedAbsent !== true
        : providerReceiptId === undefined || deletedVersions !== undefined || deletedMarkers !== undefined || receipt.verifiedAbsent !== undefined) {
        unavailable("media deletion target receipt proof does not match its target kind");
      }
      return {
        schemaVersion: "ltm.media-deletion-target-receipt.v1",
        targetId,
        targetKind: targetKind as MediaDeletionTargetReceiptProjection["targetKind"],
        deletionRequestId,
        tenantId: context.tenantId,
        mediaReference,
        canonicalSha256,
        policySha256,
        state: "deleted",
        completedAt: pastTimestamp(receipt.completedAt, "target receipt completedAt"),
        evidenceSha256,
        ...(providerReceiptId === undefined ? {} : { providerReceiptId }),
        ...(deletedVersions === undefined ? {} : { deletedVersions }),
        ...(deletedMarkers === undefined ? {} : { deletedMarkers }),
        ...(receipt.verifiedAbsent === undefined ? {} : { verifiedAbsent: true }),
      };
    });
    return {
      mediaReference,
      state: "deleted",
      auditId: identifier(response.auditId, "auditId"),
      deletionRequestId,
      requestedAt: pastTimestamp(response.requestedAt, "requestedAt"),
      deletedAt: pastTimestamp(response.deletedAt, "deletedAt"),
      policyId: identifier(response.policyId, "policyId"),
      policySha256,
      classification: classification as MediaDeletionProjection["classification"],
      retentionDays: safeInteger(response.retentionDays, "retentionDays", 0, 36_500),
      retentionExpiresAt: anyTimestamp(response.retentionExpiresAt, "retentionExpiresAt"),
      encrypted: true,
      deletionTargets,
      targetReceipts,
    };
  }

  async issueDownloadAuthorization(
    context: ActorContext,
    input: Parameters<NonNullable<ResumableUploadPort["issueDownloadAuthorization"]>>[1],
  ): Promise<MediaDownloadAuthorizationProjection> {
    const assetId = identifier(input.assetId, "assetId");
    const value = await this.#broker.jsonMapped(
      "POST",
      `/v1/media/assets/${encodeURIComponent(assetId)}/download-authorizations`,
      {
        principal: principal(context),
        audience: identifier(input.audience, "audience"),
        purpose: bounded(input.purpose, "purpose", 120),
        ttlSeconds: safeInteger(input.ttlSeconds, "ttlSeconds", 1, 900),
      },
      input.idempotencyKey,
      context.requestId,
    );
    const response = record(value, "media download authorization response");
    upstreamExactKeys(response, ["downloadUrl", "token", "expiresAt"], "media download authorization response");
    const token = upstreamBounded(response.token, "download token", 8_192, 64);
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) unavailable("media broker returned an invalid download token");
    return {
      downloadUrl: upstreamBounded(response.downloadUrl, "downloadUrl", 8_192, 20),
      token,
      expiresAt: futureTimestamp(response.expiresAt, "expiresAt"),
    };
  }

  async readAuthorizedMedia(
    context: ActorContext,
    input: Parameters<NonNullable<ResumableUploadPort["readAuthorizedMedia"]>>[1],
  ): Promise<AuthorizedMediaStreamProjection> {
    return this.#broker.downloadAuthorizedMedia(input.token, context);
  }

  async placeLegalHold(
    context: ActorContext,
    input: Parameters<NonNullable<ResumableUploadPort["placeLegalHold"]>>[1],
  ): Promise<MediaLegalHoldProjection> {
    const assetId = identifier(input.assetId, "assetId");
    const value = await this.#broker.jsonMapped(
      "POST",
      `/v1/media/assets/${encodeURIComponent(assetId)}/legal-holds`,
      {
        principal: principal(context),
        reason: bounded(input.reason, "reason", 500),
        authority: bounded(input.authority, "authority", 500),
        expiresAt: bounded(input.expiresAt, "expiresAt", 64),
      },
      input.idempotencyKey,
      context.requestId,
    );
    const response = record(value, "media legal hold response");
    upstreamExactKeys(response, ["legalHold"], "media legal hold response");
    return parseLegalHoldProjection(response.legalHold);
  }

  async releaseLegalHold(
    context: ActorContext,
    input: Parameters<NonNullable<ResumableUploadPort["releaseLegalHold"]>>[1],
  ): Promise<MediaLegalHoldProjection> {
    const assetId = identifier(input.assetId, "assetId");
    const holdId = identifier(input.holdId, "holdId");
    const value = await this.#broker.jsonMapped(
      "POST",
      `/v1/media/assets/${encodeURIComponent(assetId)}/legal-holds/${encodeURIComponent(holdId)}/release`,
      {
        principal: principal(context),
        reason: bounded(input.reason, "reason", 500),
        authority: bounded(input.authority, "authority", 500),
      },
      input.idempotencyKey,
      context.requestId,
    );
    const response = record(value, "media legal hold release response");
    upstreamExactKeys(response, ["legalHold"], "media legal hold release response");
    const hold = parseLegalHoldProjection(response.legalHold);
    if (hold.holdId !== holdId || hold.releasedAt === undefined) unavailable("media broker returned an unreleased legal hold");
    return hold;
  }

  async runLifecycleMaintenance(
    context: ActorContext,
    input: Parameters<NonNullable<ResumableUploadPort["runLifecycleMaintenance"]>>[1],
  ): Promise<MediaLifecycleMaintenanceProjection> {
    const value = await this.#broker.jsonMapped(
      "POST",
      "/v1/media/lifecycle/maintenance",
      {
        principal: principal(context),
        limit: safeInteger(input.limit, "limit", 1, 1_000),
        ...(input.cursor === undefined ? {} : { cursor: bounded(input.cursor, "cursor", 32) }),
      },
      input.idempotencyKey,
      context.requestId,
    );
    const response = record(value, "media lifecycle maintenance response");
    const optional = response.cursor === undefined ? [] : ["cursor"];
    upstreamExactKeys(response, [
      "inspected", "expiredQueued", "reconciled", "pending", "resurrectionDetected", ...optional,
    ], "media lifecycle maintenance response");
    return {
      inspected: safeInteger(response.inspected, "inspected", 0, 1_000),
      expiredQueued: safeInteger(response.expiredQueued, "expiredQueued", 0, 1_000),
      reconciled: safeInteger(response.reconciled, "reconciled", 0, 1_000),
      pending: safeInteger(response.pending, "pending", 0, 1_000),
      resurrectionDetected: safeInteger(response.resurrectionDetected, "resurrectionDetected", 0, 1_000),
      ...(response.cursor === undefined ? {} : { cursor: upstreamBounded(response.cursor, "cursor", 32) }),
    };
  }

  async scanOrphans(
    context: ActorContext,
    input: Parameters<NonNullable<ResumableUploadPort["scanOrphans"]>>[1],
  ): Promise<MediaOrphanScanProjection> {
    const value = await this.#broker.jsonMapped(
      "POST",
      "/v1/media/lifecycle/orphan-scan",
      {
        principal: principal(context),
        maximumObjects: safeInteger(input.maximumObjects, "maximumObjects", 1, 10_000),
      },
      input.idempotencyKey,
      context.requestId,
    );
    const response = record(value, "media orphan scan response");
    upstreamExactKeys(response, ["inspectedObjects", "orphanObjectKeys", "evidenceSha256"], "media orphan scan response");
    if (!Array.isArray(response.orphanObjectKeys) || response.orphanObjectKeys.length > 10_000 ||
        response.orphanObjectKeys.some((entry) => typeof entry !== "string" || entry.length < 1 || entry.length > 1_024)) {
      unavailable("media broker returned invalid orphan object keys");
    }
    return {
      inspectedObjects: safeInteger(response.inspectedObjects, "inspectedObjects", 0, 10_000),
      orphanObjectKeys: response.orphanObjectKeys as readonly string[],
      evidenceSha256: upstreamDigest(response.evidenceSha256, "evidenceSha256"),
    };
  }

  readiness(): Promise<{ ready: boolean; dependency: string }> { return this.#broker.readiness("resumable-upload"); }
}

export class BrokerClient {
  readonly #baseUrl: string;
  readonly #tokenFile: string;
  readonly #timeoutMs: number;
  readonly #fetch: typeof fetch;

  constructor(options: BrokerClientOptions) {
    let url: URL;
    try { url = new URL(options.baseUrl); } catch { throw configuration("broker baseUrl must be an absolute URL"); }
    const loopback = ["localhost", "127.0.0.1", "::1"].includes(url.hostname);
    if (url.username || url.password || url.search || url.hash || !["", "/"].includes(url.pathname) ||
        (url.protocol !== "https:" && !(options.allowInsecureLoopback === true && url.protocol === "http:" && loopback))) {
      throw configuration("broker baseUrl must be an HTTPS origin without credentials, path, query, or fragment");
    }
    if (!isAbsolute(options.workloadTokenFile)) throw configuration("broker workloadTokenFile must be absolute");
    const timeout = options.timeoutMs ?? 10_000;
    if (!Number.isSafeInteger(timeout) || timeout < 500 || timeout > 30_000) throw configuration("broker timeout is invalid");
    this.#baseUrl = url.origin;
    this.#tokenFile = options.workloadTokenFile;
    this.#timeoutMs = timeout;
    this.#fetch = options.fetch ?? fetch;
  }

  async json(method: "POST", path: string, value: object, idempotencyKey: string, requestId: string, subjectToken?: string): Promise<unknown> {
    return this.#request(method, path, JSON.stringify(value), {
      "content-type": "application/json",
      "idempotency-key": header(idempotencyKey, "idempotencyKey", 200),
      "x-request-id": header(requestId, "requestId", 128),
      ...(subjectToken === undefined ? {} : { "x-ltm-subject-token": header(subjectToken, "subject token", 8_192) }),
    }, true, false);
  }

  async jsonMapped(method: "POST", path: string, value: object, idempotencyKey: string, requestId: string): Promise<unknown> {
    return this.#request(method, path, JSON.stringify(value), {
      "content-type": "application/json",
      "idempotency-key": header(idempotencyKey, "idempotencyKey", 200),
      "x-request-id": header(requestId, "requestId", 128),
    }, true, true);
  }

  async bytes(method: "PUT", path: string, value: Uint8Array, idempotencyKey: string, requestId: string,
    identityHeaders: Readonly<Record<string, string>>, extraHeaders: Readonly<Record<string, string>>): Promise<unknown> {
    if (value.byteLength < 1 || value.byteLength > 6 * 1024 * 1024) throw validation("upload chunk size is invalid");
    return this.#request(method, path, value, {
      "content-type": "application/octet-stream",
      "idempotency-key": header(idempotencyKey, "idempotencyKey", 200),
      "x-request-id": header(requestId, "requestId", 128),
      ...identityHeaders,
      ...extraHeaders,
    }, true);
  }

  async empty(method: "POST", path: string, value: object, idempotencyKey: string, requestId: string, subjectToken?: string): Promise<void> {
    await this.#request(method, path, JSON.stringify(value), {
      "content-type": "application/json",
      "idempotency-key": header(idempotencyKey, "idempotencyKey", 200),
      "x-request-id": header(requestId, "requestId", 128),
      ...(subjectToken === undefined ? {} : { "x-ltm-subject-token": header(subjectToken, "subject token", 8_192) }),
    }, false);
  }

  async readiness(dependency: string): Promise<{ ready: boolean; dependency: string }> {
    try {
      const value = await this.#request("GET", "/health/ready", undefined, {}, true);
      return { ready: record(value, "broker readiness").ready === true, dependency };
    } catch { return { ready: false, dependency }; }
  }

  /** The broker token never leaves its configured origin. No upstream URL is followed. */
  async authorizedImage(token: string, context: ActorContext, expected: { id: string; byteLength: number; sha256: string }): Promise<Uint8Array> {
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token) || token.length > 8192 ||
        !Number.isSafeInteger(expected.byteLength) || expected.byteLength < 1 || expected.byteLength > 25*1024*1024) {
      throw validation("invalid source download binding");
    }
    const response = await this.#fetch(`${this.#baseUrl}/v1/media/downloads/${token}`, {
      redirect: "error", signal: AbortSignal.timeout(this.#timeoutMs),
      headers: { authorization: `Bearer ${this.#workloadToken()}`, ...principalHeaders(context) },
    }).catch(() => unavailable("source broker is unreachable"));
    const expires = Date.parse(response.headers.get("x-ltm-authorization-expires-at") ?? "");
    if (!response.ok || response.headers.get("content-type") !== "image/jpeg" ||
        response.headers.get("x-ltm-media-reference") !== expected.id || !Number.isFinite(expires) || expires <= Date.now()) {
      await cancelResponseBody(response); unavailable("source broker binding is invalid");
    }
    const reader = response.body?.getReader();
    if (!reader) unavailable("source broker returned no image");
    const chunks: Buffer[] = []; let size = 0; let completed = false; let cancelled = false;
    let bytes: Buffer;
    try {
      try {
        for (;;) {
          const next = await reader.read(); if (next.done) { completed = true; break; }
          const chunk = Buffer.from(next.value);
          size += chunk.byteLength;
          if (size > expected.byteLength) {
            chunk.fill(0);
            await reader.cancel().catch(() => undefined);
            cancelled = true;
            unavailable("source image is too large");
          }
          chunks.push(chunk);
        }
      } catch (error) {
        if (error instanceof DomainError) throw error;
        unavailable("source image stream failed");
      }
      bytes = Buffer.concat(chunks, size);
    } finally {
      if (!completed && !cancelled) await reader.cancel().catch(() => undefined);
      for (const chunk of chunks) chunk.fill(0);
      reader.releaseLock();
    }
    if (size !== expected.byteLength || createHash("sha256").update(bytes).digest("hex") !== expected.sha256 ||
        bytes[0] !== 255 || bytes[1] !== 216 || bytes.at(-2) !== 255 || bytes.at(-1) !== 217 || expires <= Date.now()) {
      bytes.fill(0); unavailable("source image bytes or authorization changed");
    }
    return bytes;
  }

  async downloadAuthorizedMedia(token: string, context: ActorContext): Promise<AuthorizedMediaStreamProjection> {
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token) || token.length < 64 || token.length > 8_192) {
      throw validation("invalid media download token");
    }
    const response = await this.#fetch(`${this.#baseUrl}/v1/media/downloads/${token}`, {
      redirect: "error",
      signal: AbortSignal.timeout(this.#timeoutMs),
      headers: { authorization: `Bearer ${this.#workloadToken()}`, ...principalHeaders(context) },
    }).catch(() => unavailable("media broker is unreachable"));
    if (!response.ok) {
      await cancelResponseBody(response);
      if (response.status === 401) throw new DomainError("AUTH_UNAUTHENTICATED", "signed media download token is invalid or expired");
      if (response.status === 404) throw new DomainError("RESOURCE_NOT_FOUND", "media asset is not available for download");
      unavailable("media broker rejected download");
    }
    const expiresAt = response.headers.get("x-ltm-authorization-expires-at") ?? "";
    const expiresMs = Date.parse(expiresAt);
    const mediaReference = identifier(response.headers.get("x-ltm-media-reference"), "mediaReference");
    const digestHeader = response.headers.get("digest") ?? "";
    const digestMatch = /^sha-256=:([A-Za-z0-9+/=]+):$/.exec(digestHeader);
    if (response.headers.get("content-type") !== "image/jpeg" || !Number.isFinite(expiresMs) || expiresMs <= Date.now() ||
        digestMatch?.[1] === undefined) {
      await cancelResponseBody(response);
      unavailable("media broker download headers are invalid");
    }
    const expectedSha256 = Buffer.from(digestMatch[1], "base64").toString("hex");
    if (!/^[a-f0-9]{64}$/.test(expectedSha256)) {
      await cancelResponseBody(response);
      unavailable("media broker digest header is invalid");
    }
    const reader = response.body?.getReader();
    if (!reader) unavailable("media broker returned empty download body");
    const chunks: Buffer[] = [];
    let size = 0;
    let completed = false;
    let cancelled = false;
    let bytes: Buffer;
    try {
      for (;;) {
        const next = await reader.read();
        if (next.done) { completed = true; break; }
        const chunk = Buffer.from(next.value);
        size += chunk.byteLength;
        if (size > 25 * 1024 * 1024) {
          chunk.fill(0);
          await reader.cancel().catch(() => undefined);
          cancelled = true;
          unavailable("downloaded media exceeded 25 MiB");
        }
        chunks.push(chunk);
      }
      bytes = Buffer.concat(chunks, size);
    } finally {
      if (!completed && !cancelled) await reader.cancel().catch(() => undefined);
      for (const chunk of chunks) chunk.fill(0);
      reader.releaseLock();
    }
    if (size < 4 || createHash("sha256").update(bytes).digest("hex") !== expectedSha256) {
      bytes.fill(0);
      unavailable("downloaded media digest verification failed");
    }
    return {
      bytes,
      canonicalSha256: expectedSha256,
      mediaReference,
      expiresAt: new Date(expiresMs).toISOString(),
    };
  }

  async #request(method: "GET" | "POST" | "PUT", path: string, body: string | Uint8Array | undefined,
    headers: Readonly<Record<string, string>>, expectsJson: boolean, mapStatusErrors = false): Promise<unknown> {
    if (!/^\/[A-Za-z0-9/._:-]+$/.test(path) || path.includes("..") || path.includes("//")) throw configuration("broker path is invalid");
    const workloadToken = this.#workloadToken();
    let response: Response;
    try {
      response = await this.#fetch(`${this.#baseUrl}${path}`, {
        method,
        redirect: "error",
        signal: AbortSignal.timeout(this.#timeoutMs),
        headers: { accept: "application/json", authorization: `Bearer ${workloadToken}`, ...headers },
        ...(body === undefined ? {} : { body }),
      });
    } catch { unavailable("client integration broker is unreachable"); }
    if (!response.ok) {
      if (response.status === 409 && !mapStatusErrors) {
        let isAdministrativeLegalHold = false;
        try {
          const text = await response.text();
          if (text.length <= 4_096) {
            const parsed = JSON.parse(text) as { error?: { code?: unknown; retryable?: unknown } };
            isAdministrativeLegalHold =
              parsed?.error?.code === "LEGAL_HOLD_ACTIVE" && parsed?.error?.retryable === false;
          }
        } catch {
          await cancelResponseBody(response);
        }
        if (isAdministrativeLegalHold) {
          throw new DomainError("VERSION_CONFLICT", "LEGAL_HOLD_ACTIVE: media deletion is blocked by an active legal hold");
        }
        unavailable("client integration broker rejected the request");
      }
      await cancelResponseBody(response);
      if (mapStatusErrors) {
        if (response.status === 401) throw new DomainError("AUTH_UNAUTHENTICATED", "media broker authentication or token validation failed");
        if (response.status === 404) throw new DomainError("RESOURCE_NOT_FOUND", "requested media asset or hold was not found");
        if (response.status === 409) throw new DomainError("VERSION_CONFLICT", "media lifecycle conflict or active legal hold");
        if (response.status === 400 || response.status === 422) throw new DomainError("VALIDATION_FAILED", "media lifecycle request failed validation");
      }
      unavailable("client integration broker rejected the request");
    }
    if (!expectsJson && response.status === 204) {
      await cancelResponseBody(response);
      return undefined;
    }
    const contentLength = response.headers.get("content-length");
    if (contentLength !== null && (!/^\d+$/.test(contentLength) || Number(contentLength) > MAX_BROKER_RESPONSE_BYTES)) {
      await cancelResponseBody(response);
      unavailable("client integration broker response is too large");
    }
    const reader = response.body?.getReader();
    const chunks: Buffer[] = [];
    let size = 0;
    let completed = false;
    let cancelled = false;
    let raw = "";
    try {
      if (reader !== undefined) {
        try {
          for (;;) {
            const next = await reader.read();
            if (next.done) { completed = true; break; }
            const chunk = Buffer.from(next.value);
            size += chunk.byteLength;
            if (size > MAX_BROKER_RESPONSE_BYTES) {
              chunk.fill(0);
              await reader.cancel().catch(() => undefined);
              cancelled = true;
              unavailable("client integration broker response is too large");
            }
            chunks.push(chunk);
          }
        } catch (error) {
          if (error instanceof DomainError) throw error;
          unavailable("client integration broker response stream failed");
        }
      } else {
        completed = true;
      }
      const rawBytes = Buffer.concat(chunks, size);
      try {
        raw = rawBytes.toString("utf8");
      } finally {
        rawBytes.fill(0);
      }
    } finally {
      if (reader !== undefined) {
        if (!completed && !cancelled) await reader.cancel().catch(() => undefined);
        reader.releaseLock();
      }
      for (const chunk of chunks) chunk.fill(0);
    }
    if (raw.length === 0 && !expectsJson) return undefined;
    if (Buffer.byteLength(raw, "utf8") > MAX_BROKER_RESPONSE_BYTES) unavailable("client integration broker response is too large");
    try { return JSON.parse(raw) as unknown; } catch { unavailable("client integration broker returned invalid JSON"); }
  }

  #workloadToken(): string {
    try {
      const metadata = statSync(this.#tokenFile);
      if (!metadata.isFile() || metadata.size < 20 || metadata.size > 8_192 || (metadata.mode & 0o022) !== 0) {
        throw new Error("unsafe token file");
      }
      return header(readFileSync(this.#tokenFile, "utf8").trim(), "workload token", 8_192);
    } catch { unavailable("client integration workload token is unavailable"); }
  }
}

function principal(context: ActorContext): object {
  return { actorId: context.actorId, tenantId: context.tenantId, roles: context.roles, purpose: context.purpose };
}
function principalHeaders(context: ActorContext): Readonly<Record<string, string>> {
  return {
    "x-ltm-actor-id": header(context.actorId, "actorId", 128),
    "x-ltm-tenant-id": header(context.tenantId, "tenantId", 128),
    "x-ltm-purpose": header(context.purpose, "purpose", 120),
    "x-ltm-roles": header(context.roles.join(","), "roles", 1_024),
  };
}
function sessionProjection(value: unknown): ClientSessionProjection {
  const session = record(value, "session");
  exactUpstreamKeys(session, ["accessToken", "expiresAt", "tenantId", "actorId", "roles", "purpose"], "session");
  const roles = session.roles;
  if (!Array.isArray(roles) || roles.length < 1 || roles.length > 20 ||
      new Set(roles).size !== roles.length ||
      roles.some((role) => typeof role !== "string" || !CLIENT_ROLES.has(role as Role))) unavailable("identity broker returned invalid roles");
  const expiresAt = futureTimestamp(session.expiresAt, "expiresAt");
  if (Date.parse(expiresAt) > Date.now() + 24 * 60 * 60_000) unavailable("identity broker session lifetime exceeds 24 hours");
  return {
    accessToken: upstreamBounded(session.accessToken, "accessToken", 8_192, 20),
    expiresAt,
    tenantId: identifier(session.tenantId, "tenantId"),
    actorId: identifier(session.actorId, "actorId"),
    roles: [...roles] as Role[],
    purpose: upstreamBounded(session.purpose, "purpose", 120),
  };
}
function record(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) unavailable(`${label} must be an object`);
  return value as Record<string, unknown>;
}
function exactUpstreamKeys(value: Record<string, unknown>, keys: readonly string[], label: string): void {
  const actual = Object.keys(value);
  if (actual.length !== keys.length || actual.some((key) => !keys.includes(key))) {
    unavailable(`identity broker returned an invalid ${label}`);
  }
}
function identifier(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/.test(value)) unavailable(`${label} is invalid`);
  return value;
}
function bounded(value: unknown, label: string, maximum: number, minimum = 1): string {
  if (typeof value !== "string" || value.length < minimum || value.length > maximum || /[\u0000-\u001f\u007f]/.test(value)) validation(`${label} is invalid`);
  return value;
}
function upstreamBounded(value: unknown, label: string, maximum: number, minimum = 1): string {
  if (typeof value !== "string" || value.length < minimum || value.length > maximum || /[\u0000-\u001f\u007f]/.test(value)) {
    unavailable(`identity broker returned an invalid ${label}`);
  }
  return value;
}
function header(value: string, label: string, maximum: number): string {
  return bounded(value, label, maximum);
}
function safeInteger(value: unknown, label: string, minimum: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) unavailable(`${label} is invalid`);
  return value as number;
}
function upstreamUnitScore(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) {
    unavailable(`${label} must be a finite unit score in [0, 1]`);
  }
  return value;
}
function futureTimestamp(value: unknown, label: string): string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || Date.parse(value) <= Date.now()) unavailable(`${label} is invalid`);
  return value;
}
function pastTimestamp(value: unknown, label: string): string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || Date.parse(value) > Date.now() + 5 * 60_000) {
    unavailable(`${label} is invalid`);
  }
  return new Date(Date.parse(value)).toISOString();
}
function anyTimestamp(value: unknown, label: string): string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) unavailable(`${label} is invalid`);
  return new Date(Date.parse(value)).toISOString();
}
function upstreamDigest(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) unavailable(`${label} is invalid`);
  return value;
}
function upstreamIdentifiers(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 20 ||
      value.some((entry) => typeof entry !== "string") || new Set(value).size !== value.length) unavailable(`${label} is invalid`);
  return value.map((entry) => identifier(entry, label));
}
function upstreamIdentifiersBounded(value: unknown, label: string, maximum: number): readonly string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > maximum ||
      value.some((entry) => typeof entry !== "string") || new Set(value).size !== value.length) unavailable(`${label} is invalid`);
  return value.map((entry) => identifier(entry, label));
}
function sameStrings(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}
function upstreamExactKeys(value: Record<string, unknown>, keys: readonly string[], label: string): void {
  const actual = Object.keys(value);
  if (actual.length !== keys.length || actual.some((key) => !keys.includes(key))) unavailable(`${label} is not a closed response`);
}
async function cancelResponseBody(response: Response): Promise<void> {
  try { await response.body?.cancel(); }
  catch { /* releasing an unread upstream response stream must not mask the primary failure */ }
}
function parseLegalHoldProjection(value: unknown): MediaLegalHoldProjection {
  const hold = record(value, "legalHold");
  const optional = ["expiresAt", "releasedAt", "releasedByActorId", "releaseReason", "releaseAuthority"]
    .filter((key) => hold[key] !== undefined);
  upstreamExactKeys(hold, ["holdId", "reason", "authority", "placedByActorId", "placedAt", ...optional], "legalHold");
  return {
    holdId: identifier(hold.holdId, "holdId"),
    reason: upstreamBounded(hold.reason, "reason", 500),
    authority: upstreamBounded(hold.authority, "authority", 500),
    placedByActorId: identifier(hold.placedByActorId, "placedByActorId"),
    placedAt: pastTimestamp(hold.placedAt, "placedAt"),
    ...(hold.expiresAt === undefined ? {} : { expiresAt: anyTimestamp(hold.expiresAt, "expiresAt") }),
    ...(hold.releasedAt === undefined ? {} : { releasedAt: pastTimestamp(hold.releasedAt, "releasedAt") }),
    ...(hold.releasedByActorId === undefined ? {} : { releasedByActorId: identifier(hold.releasedByActorId, "releasedByActorId") }),
    ...(hold.releaseReason === undefined ? {} : { releaseReason: upstreamBounded(hold.releaseReason, "releaseReason", 500) }),
    ...(hold.releaseAuthority === undefined ? {} : { releaseAuthority: upstreamBounded(hold.releaseAuthority, "releaseAuthority", 500) }),
  };
}
function configuration(message: string): DomainError { return new DomainError("CONFIGURATION_INVALID", message); }
function validation(message: string): never { throw new DomainError("VALIDATION_FAILED", message); }
function unavailable(message: string): never { throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", message); }
