import { createHash } from "node:crypto";
import type { CapabilityRegistry } from "@ltm/capabilities";
import {
  DomainError,
  canonicalJson,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import type { MediaPreflightMetricsProjection, ResumableUploadPort } from "./client-integrations.js";

export const MEDIA_INTAKE_DOSSIERS_COLLECTION = "media.intake-preflight-dossiers";
export const MEDIA_INTAKE_FINGERPRINTS_COLLECTION = "media.intake-fingerprints";
export const MEDIA_INTAKE_QUOTA_ABUSE_COLLECTION = "media.intake-quota-abuse";
export const MEDIA_INTAKE_OUTCOME_BINDINGS_COLLECTION = "media.intake-outcome-bindings";
export const MEDIA_INTAKE_IDEMPOTENCY_COLLECTION = "media.intake-idempotency";
const IDENTITY_PARTICIPANTS_COLLECTION = "identity.participants";

export const B07_QUALITY_MODEL_VERSION = "ltm-preflight-rgba-v2.0.0";

export const DEFAULT_B07_QUALITY_THRESHOLDS = Object.freeze({
  overall: 0.68,
  resolution: 0.55,
  illumination: 0.55,
  motionBlur: 0.5,
  occlusion: 0.5,
  poseAngle: 0.5,
  framingCrop: 0.5,
});

export type PhotoCaptureChannel = "album" | "camera" | "studio_import" | "partner_controlled";
export type ParticipantAuthorizationRelationship =
  | "self"
  | "family_authorized"
  | "guardian_for_minor"
  | "partner_captured_consented";

export interface DeclaredParticipantInput {
  readonly participantId: string;
  readonly relationship: ParticipantAuthorizationRelationship;
  readonly declaredMinor?: boolean;
}

export interface LowScoreOverrideInput {
  readonly confirmed: boolean;
  readonly acknowledgedFailureRisk: boolean;
  readonly disclosureHash: string;
  readonly userChoice: "proceed_with_low_score";
}

export interface RetakeGuidanceItem {
  readonly dimension: string;
  readonly score: number;
  readonly threshold: number;
  readonly severity: "recommended" | "required";
  readonly actionableTip: string;
}

const PROHIBITED_INFERENCE_FIELDS = new Set([
  "race",
  "ethnicity",
  "health",
  "healthScore",
  "disease",
  "longevity",
  "personality",
  "creditRisk",
  "insuranceRisk",
  "underwriting",
  "biometricProfile",
  "requestedInferences",
]);

const FORBIDDEN_CLIENT_ASSERTION_FIELDS = new Set([
  "consentVerified",
  "qualityPassed",
  "safetyApproved",
  "malwareState",
  "magicVerified",
  "exifGpsRemoved",
  "canonicalSha256",
  "sourceSha256",
  "lineageSha256",
]);

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hammingDistance64(leftHex: string, rightHex: string): number {
  let xor = BigInt(`0x${leftHex}`) ^ BigInt(`0x${rightHex}`);
  let distance = 0;
  while (xor > 0n) {
    distance += Number(xor & 1n);
    xor >>= 1n;
  }
  return distance;
}

function preflightSystemActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "b07-preflight-service",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    purpose: "product_operation",
    requestId,
  };
}

function plainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function identifier(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

export function assertNoProhibitedFields(payload: Record<string, unknown>): void {
  for (const key of Object.keys(payload)) {
    if (PROHIBITED_INFERENCE_FIELDS.has(key)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `PROHIBITED_BIOMETRIC_INFERENCE: preflight quality scoring cannot accept or infer '${key}' (race, health, personality, or insurance risk)`,
      );
    }
    if (FORBIDDEN_CLIENT_ASSERTION_FIELDS.has(key)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `CLIENT_TRUST_ASSERTION_FORBIDDEN: '${key}' is server-verified and cannot be supplied by the client`,
      );
    }
  }
  if (
    payload.enableFaceSearch === true ||
    payload.biometricSearch === true ||
    payload.matchIdentityDatabase === true
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "UNANNOUNCED_BIOMETRIC_SEARCH_FORBIDDEN: facial recognition search and identity database matching are prohibited",
    );
  }
}

export function authorizeCaptureChannel(
  context: ActorContext,
  channelValue: unknown,
  body: Record<string, unknown>,
): {
  readonly channel: PhotoCaptureChannel;
  readonly studioSessionId?: string;
  readonly partnerId?: string;
} {
  if (
    typeof channelValue !== "string" ||
    !["album", "camera", "studio_import", "partner_controlled"].includes(channelValue)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "channel must be one of album, camera, studio_import, or partner_controlled",
    );
  }
  const channel = channelValue as PhotoCaptureChannel;
  const roles = new Set(context.roles);

  if (channel === "studio_import") {
    if (
      !roles.has("studio_operator") &&
      !roles.has("partner_employee") &&
      !roles.has("partner_admin") &&
      !roles.has("platform_admin")
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "STUDIO_CHANNEL_FORBIDDEN: studio_import requires an authenticated studio or partner operator",
      );
    }
    return {
      channel,
      studioSessionId: identifier(body.studioSessionId, "studioSessionId"),
    };
  }

  if (channel === "partner_controlled") {
    if (
      !roles.has("partner_admin") &&
      !roles.has("partner_employee") &&
      !roles.has("service_account") &&
      !roles.has("platform_admin")
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "PARTNER_CHANNEL_FORBIDDEN: partner_controlled upload requires partner or workload authority",
      );
    }
    return {
      channel,
      partnerId: identifier(body.partnerId, "partnerId"),
    };
  }

  const consumerOrOperator =
    roles.has("consumer") ||
    roles.has("household_admin") ||
    roles.has("guardian") ||
    roles.has("studio_operator") ||
    roles.has("partner_employee") ||
    roles.has("partner_admin") ||
    roles.has("platform_admin");
  if (!consumerOrOperator) {
    throw new DomainError("AUTH_FORBIDDEN", `Capture channel '${channel}' is not permitted for this principal`);
  }
  return { channel };
}

export function parseParticipantDeclarations(
  context: ActorContext,
  rawParticipants: unknown,
): readonly DeclaredParticipantInput[] {
  if (!Array.isArray(rawParticipants) || rawParticipants.length < 1 || rawParticipants.length > 20) {
    throw new DomainError("VALIDATION_FAILED", "participants must contain 1 to 20 per-person declarations");
  }
  const seen = new Set<string>();
  const parsed: DeclaredParticipantInput[] = [];
  for (const item of rawParticipants) {
    const obj = plainObject(item, "participant declaration");
    const allowedKeys =
      obj.declaredMinor === undefined
        ? ["participantId", "relationship"]
        : ["participantId", "relationship", "declaredMinor"];
    const actualKeys = Object.keys(obj);
    if (actualKeys.length !== allowedKeys.length || actualKeys.some((k) => !allowedKeys.includes(k))) {
      throw new DomainError("VALIDATION_FAILED", "participant declaration contains unexpected or missing fields");
    }
    const participantId = identifier(obj.participantId, "participantId");
    if (seen.has(participantId)) {
      throw new DomainError("VALIDATION_FAILED", `Duplicate participant declaration for '${participantId}'`);
    }
    seen.add(participantId);
    const rel = obj.relationship;
    if (
      typeof rel !== "string" ||
      !["self", "family_authorized", "guardian_for_minor", "partner_captured_consented"].includes(rel)
    ) {
      throw new DomainError("VALIDATION_FAILED", "participant relationship is invalid");
    }
    if (obj.declaredMinor !== undefined && typeof obj.declaredMinor !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "declaredMinor must be a boolean when provided");
    }
    if (rel === "self" && context.roles.includes("consumer") && participantId !== context.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "SELF_DECLARATION_MISMATCH: 'self' relationship can only be declared for the authenticated actor",
      );
    }
    parsed.push({
      participantId,
      relationship: rel as ParticipantAuthorizationRelationship,
      ...(typeof obj.declaredMinor === "boolean" ? { declaredMinor: obj.declaredMinor } : {}),
    });
  }
  return parsed;
}

export function buildRetakeGuidance(
  metrics: MediaPreflightMetricsProjection,
  thresholds: typeof DEFAULT_B07_QUALITY_THRESHOLDS,
): {
  readonly failedDimensions: readonly string[];
  readonly retakeGuidance: readonly RetakeGuidanceItem[];
  readonly backgroundAdvice: Readonly<{ status: "clean" | "cluttered_background"; recommendation: string }>;
} {
  const checks: ReadonlyArray<readonly [string, number, number, string]> = [
    [
      "resolution",
      metrics.resolutionScore,
      thresholds.resolution,
      "Use an original uncropped photo with at least 720px on the shorter edge instead of a compressed thumbnail.",
    ],
    [
      "illumination",
      metrics.illuminationScore,
      thresholds.illumination,
      "Face soft, even front lighting and avoid harsh backlighting or dark shadows across facial features.",
    ],
    [
      "motionBlur",
      metrics.motionBlurScore,
      thresholds.motionBlur,
      "Hold the camera steady or tap to focus on the eyes so facial contours are crisp without motion blur.",
    ],
    [
      "occlusion",
      metrics.occlusionScore,
      thresholds.occlusion,
      "Remove sunglasses, masks, hands, or heavy shadows covering the eyes, nose, or mouth.",
    ],
    [
      "poseAngle",
      metrics.poseAngleScore,
      thresholds.poseAngle,
      "Keep the head upright and facing within ~25 degrees of the camera rather than an extreme side profile.",
    ],
    [
      "framingCrop",
      metrics.framingCropScore,
      thresholds.framingCrop,
      "Step back slightly so the full head and shoulders sit near the center of the frame with breathing room.",
    ],
  ];

  const failedDimensions: string[] = [];
  const retakeGuidance: RetakeGuidanceItem[] = [];
  for (const [dimension, score, threshold, actionableTip] of checks) {
    if (score < threshold) {
      failedDimensions.push(dimension);
      retakeGuidance.push({
        dimension,
        score,
        threshold,
        severity: score < threshold * 0.75 ? "required" : "recommended",
        actionableTip,
      });
    }
  }
  if (metrics.overallScore < thresholds.overall && !failedDimensions.includes("overall")) {
    failedDimensions.push("overall");
  }

  const backgroundAdvice =
    metrics.backgroundClutterScore >= 0.72
      ? ({
          status: "clean",
          recommendation: "Background contrast is clean and ready for illustrative age transformation.",
        } as const)
      : ({
          status: "cluttered_background",
          recommendation:
            "A simpler wall or plain backdrop reduces edge artifacts around hair and shoulders.",
        } as const);

  return { failedDimensions, retakeGuidance, backgroundAdvice };
}

export interface PhotoIntakePreflightServiceOptions {
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly capabilityRegistry?: CapabilityRegistry;
  readonly uploads: ResumableUploadPort;
}

export class PhotoIntakePreflightService {
  readonly #runtime: LifeTimeMachineRuntimePort;
  readonly #capabilityRegistry: CapabilityRegistry | undefined;
  readonly #uploads: ResumableUploadPort;

  constructor(options: PhotoIntakePreflightServiceOptions) {
    this.#runtime = options.runtime;
    this.#capabilityRegistry = options.capabilityRegistry;
    this.#uploads = options.uploads;
  }

  async executePreflight(
    context: ActorContext,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<JsonObject> {
    if (this.#capabilityRegistry === undefined) {
      throw new DomainError("CONFIGURATION_INVALID", "CapabilityRegistry is required for B07 preflight persistence");
    }
    const body = plainObject(rawBody, "B07 preflight request body");
    assertNoProhibitedFields(body);

    const allowedTopKeys = new Set([
      "assetId",
      "channel",
      "participants",
      "studioSessionId",
      "partnerId",
      "lowScoreOverride",
      "enableFaceSearch",
      "biometricSearch",
      "matchIdentityDatabase",
    ]);
    for (const key of Object.keys(body)) {
      if (!allowedTopKeys.has(key)) {
        throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in B07 preflight request`);
      }
    }

    if (context.purpose !== "age_transformation") {
      throw new DomainError("AUTH_FORBIDDEN", "B07 photo preflight requires 'age_transformation' purpose");
    }

    const assetId = identifier(body.assetId, "assetId");
    const channelAuth = authorizeCaptureChannel(context, body.channel, body);
    const declarations = parseParticipantDeclarations(context, body.participants);
    const participantIds = declarations.map((d) => d.participantId);

    if (this.#uploads.analyzePreflightMetrics === undefined) {
      throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", "Media preflight metrics broker is not configured");
    }

    const requestSha256 = sha256(
      canonicalJson({
        actorId: context.actorId,
        assetId,
        channel: channelAuth.channel,
        studioSessionId: channelAuth.studioSessionId ?? null,
        partnerId: channelAuth.partnerId ?? null,
        declarations,
        lowScoreOverride: body.lowScoreOverride ?? null,
      }),
    );

    const sys = preflightSystemActor(context.tenantId, context.requestId);
    const idemRecordId = `preflight:${context.actorId}:${sha256(idempotencyKey).slice(0, 40)}`;

    // 0a. Check actor+idempotencyKey ledger first (catches reuse of same Idempotency-Key across different payloads or assets)
    try {
      const existingIdem = await this.#runtime.getRecord<JsonObject>(
        sys,
        MEDIA_INTAKE_IDEMPOTENCY_COLLECTION,
        idemRecordId,
      );
      if (existingIdem.data.requestSha256 !== requestSha256) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "B07 preflight idempotency key was reused with different request parameters",
        );
      }
      return existingIdem.data.response as JsonObject;
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
        throw error;
      }
    }

    // 0b. Check if this assetId was already accepted under a different Idempotency-Key before invoking broker RPCs
    try {
      const existingDossier = await this.#runtime.getRecord<JsonObject>(
        sys,
        MEDIA_INTAKE_DOSSIERS_COLLECTION,
        assetId,
      );
      if (
        existingDossier.ownerActorId === context.actorId &&
        existingDossier.data.idempotencyKey === idempotencyKey
      ) {
        if (existingDossier.data.requestSha256 !== requestSha256) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            "B07 preflight idempotency key was reused with different request parameters",
          );
        }
        return existingDossier.data.response as JsonObject;
      }
      throw new DomainError("VERSION_CONFLICT", `Media asset '${assetId}' has already completed B07 intake preflight`);
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) {
        throw error;
      }
    }

    // 1. Analyze canonical JPEG pixels, EXIF/GPS absence, magic bytes, malware evidence, and faceCount via broker
    const metrics = await this.#uploads.analyzePreflightMetrics(context, {
      assetId,
      idempotencyKey: `b07-metrics:${idempotencyKey}`,
    });

    // 2. B07-R03 + Negative Case `多人照片只声明一人`: faceCount MUST equal declared participants BEFORE continuing
    if (declarations.length !== metrics.faceCount) {
      await this.#runtime.appendAudit(sys, {
        action: "media.intake.participant_count_mismatch",
        resourceType: MEDIA_INTAKE_DOSSIERS_COLLECTION,
        resourceId: assetId,
        details: {
          outcome: "denied",
          detectedFaceCount: metrics.faceCount,
          declaredParticipantCount: declarations.length,
          channel: channelAuth.channel,
        },
      });
      throw new DomainError(
        "CONSENT_REQUIRED",
        `PARTICIPANT_COUNT_MISMATCH: detected ${metrics.faceCount} identifiable face(s) in photo, but ${declarations.length} participant declaration(s) were provided`,
        {
          details: {
            detectedFaceCount: metrics.faceCount,
            declaredParticipantCount: declarations.length,
          },
        },
      );
    }

    // 3. Verify minor guardianship relationship + active B04 consent for every declared participant
    for (const decl of declarations) {
      try {
        const participantEnvelope = await this.#runtime.getRecord<JsonObject>(
          sys,
          IDENTITY_PARTICIPANTS_COLLECTION,
          decl.participantId,
        );
        if (
          participantEnvelope.data.minorStatus === "minor" &&
          decl.relationship !== "guardian_for_minor" &&
          decl.relationship !== "partner_captured_consented"
        ) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            `MINOR_GUARDIAN_RELATIONSHIP_REQUIRED: minor participant '${decl.participantId}' requires guardian_for_minor authorization`,
          );
        }
      } catch (error) {
        if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") {
          // runtime.assertConsent below will enforce registered participant + active consent fail-closed
        } else {
          throw error;
        }
      }
    }

    await this.#runtime.assertConsent(context, {
      participantIds,
      purpose: "age_transformation",
      scope: { resource: `media.asset:${assetId}`, action: "ingest" },
    });

    // 4. B07-R02 + Negative Case `同一照片反复上传刷额度`: Durable PG17 duplicate-photo & quota-farming guard
    await this.#enforceDuplicatePhotoQuotaGuard(sys, context, assetId, metrics);

    // 5. B07-R04 & B07-R05: Compute explainable quality dimensions, retake guidance, and low-score override gate
    const thresholds = DEFAULT_B07_QUALITY_THRESHOLDS;
    const { failedDimensions, retakeGuidance, backgroundAdvice } = buildRetakeGuidance(metrics, thresholds);
    const captureGuidance: JsonObject = {
      autoCropBox: metrics.autoCropBox as unknown as JsonObject,
      backgroundAdvice: backgroundAdvice as unknown as JsonObject,
      retakeGuidance: retakeGuidance as unknown as JsonObject[],
      biometricSearchPerformed: false,
      identityMatchingPerformed: false,
    };

    const disclosureHash = sha256(
      canonicalJson({
        assetId,
        canonicalSha256: metrics.canonicalSha256,
        qualityModelVersion: B07_QUALITY_MODEL_VERSION,
        failedDimensions,
        warningCode: "LOW_QUALITY_GENERATION_FAILURE_RISK",
      }),
    );

    let overrideAudit: JsonObject = {
      overridden: false,
      warningDisclosed: false,
      acknowledgedFailureRisk: false,
    };

    if (failedDimensions.length > 0) {
      if (body.lowScoreOverride === undefined || body.lowScoreOverride === null) {
        throw new DomainError(
          "VERSION_CONFLICT",
          "LOW_QUALITY_OVERRIDE_REQUIRED: photo quality is below recommended generation threshold; retake photo or explicitly confirm low-score failure-risk override",
          {
            details: {
              decision: "low_score_warning",
              qualityModelVersion: B07_QUALITY_MODEL_VERSION,
              overallScore: metrics.overallScore,
              failedDimensions: [...failedDimensions],
              overrideDisclosure: {
                warningCode: "LOW_QUALITY_GENERATION_FAILURE_RISK",
                warningMessage:
                  "Proceeding with a low-quality photo may result in generation failure or degraded facial consistency. Your explicit choice will be recorded for quality and refund attribution.",
                mayFailGeneration: true,
                disclosureHash,
              },
              captureGuidance,
            },
          },
        );
      }

      const overrideObj = plainObject(body.lowScoreOverride, "lowScoreOverride");
      const overrideKeys = Object.keys(overrideObj);
      const expectedOverrideKeys = ["confirmed", "acknowledgedFailureRisk", "disclosureHash", "userChoice"];
      if (
        overrideKeys.length !== expectedOverrideKeys.length ||
        overrideKeys.some((k) => !expectedOverrideKeys.includes(k)) ||
        overrideObj.confirmed !== true ||
        overrideObj.acknowledgedFailureRisk !== true ||
        overrideObj.userChoice !== "proceed_with_low_score" ||
        overrideObj.disclosureHash !== disclosureHash
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "LOW_SCORE_OVERRIDE_INVALID: lowScoreOverride requires confirmed=true, acknowledgedFailureRisk=true, userChoice='proceed_with_low_score', and the exact server disclosureHash",
        );
      }

      overrideAudit = {
        overridden: true,
        warningDisclosed: true,
        acknowledgedFailureRisk: true,
        userChoice: "proceed_with_low_score",
        disclosureHash,
        failedDimensions: [...failedDimensions],
        recordedByActorId: context.actorId,
        recordedAt: this.#runtime.currentTime().toISOString(),
      };
    } else if (body.lowScoreOverride !== undefined) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "lowScoreOverride cannot be submitted when all preflight quality thresholds already pass",
      );
    }

    // 6. Resolve signed participant mapping receipt from broker & persist canonical B07 media.intake-results
    const resolvedIntake = await this.#uploads.resolveIntake(context, {
      assetId,
      participantIds,
      idempotencyKey: `b07-resolve:${idempotencyKey}`,
    });

    const qualityDimensions = this.#buildQualityDimensions(metrics);

    const capabilityActor: ActorContext = {
      ...context,
      operationId: `B07:${idempotencyKey}`,
    };
    await this.#capabilityRegistry.execute(this.#runtime, "B07", {
      actor: capabilityActor,
      idempotencyKey: `b07-cap:${idempotencyKey}`,
      input: {
        assetId: resolvedIntake.assetId,
        participantIds,
        mimeType: resolvedIntake.mimeType,
        byteLength: resolvedIntake.byteLength,
        faceCount: resolvedIntake.faceCount,
        magicVerified: true,
        malwareState: "clean",
        metadataStripped: resolvedIntake.metadataStripped,
        sourceSha256: resolvedIntake.sourceSha256,
        canonicalSha256: resolvedIntake.canonicalSha256,
        lineageSha256: resolvedIntake.lineageSha256,
        scanEvidenceId: resolvedIntake.scanEvidenceId,
        scannerProvider: resolvedIntake.scannerProvider,
        scanAssessedAt: resolvedIntake.scanAssessedAt,
        participantMappingEvidenceId: resolvedIntake.participantMappingEvidenceId,
        participantMappingProvider: resolvedIntake.participantMappingProvider,
        participantMappingAssessedAt: resolvedIntake.participantMappingAssessedAt,
        participantMapComplete: resolvedIntake.participantMapComplete,
        qualityDimensions,
      },
    });

    // 7. Record fingerprint for future duplicate-photo quota protection & persist full B07 preflight dossier + idempotency receipt
    await this.#recordAcceptedFingerprint(sys, context, assetId, participantIds, channelAuth.channel, resolvedIntake, metrics);

    const responsePayload: JsonObject = {
      assetId,
      state: "accepted",
      decision: failedDimensions.length > 0 ? "accepted_with_user_override" : "pass",
      channel: channelAuth.channel,
      ...(channelAuth.studioSessionId === undefined ? {} : { studioSessionId: channelAuth.studioSessionId }),
      ...(channelAuth.partnerId === undefined ? {} : { partnerId: channelAuth.partnerId }),
      qualityModelVersion: B07_QUALITY_MODEL_VERSION,
      thresholds: thresholds as unknown as JsonObject,
      qualityDimensions,
      failedDimensions: [...failedDimensions],
      participants: declarations as unknown as JsonObject[],
      lineage: {
        sourceSha256: resolvedIntake.sourceSha256,
        canonicalSha256: resolvedIntake.canonicalSha256,
        lineageSha256: resolvedIntake.lineageSha256,
        scanEvidenceId: resolvedIntake.scanEvidenceId,
        participantMappingEvidenceId: resolvedIntake.participantMappingEvidenceId,
        exifGpsRemoved: true,
        metadataStripped: true,
      },
      captureGuidance,
      overrideAudit,
    };

    try {
      await this.#runtime.createRecord(sys, {
        collection: MEDIA_INTAKE_DOSSIERS_COLLECTION,
        id: assetId,
        processingPurpose: "product_operation",
        ownerActorId: context.actorId,
        participantIds: [],
        data: {
          assetId,
          participantIds,
          idempotencyKey,
          requestSha256,
          response: responsePayload,
        },
        idempotencyKey: `b07-dossier:${idempotencyKey}`,
      });
    } catch (error: unknown) {
      if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
    }

    try {
      await this.#runtime.createRecord(sys, {
        collection: MEDIA_INTAKE_IDEMPOTENCY_COLLECTION,
        id: idemRecordId,
        processingPurpose: "product_operation",
        ownerActorId: context.actorId,
        participantIds: [],
        data: {
          assetId,
          idempotencyKey,
          requestSha256,
          response: responsePayload,
        },
        idempotencyKey: `b07-idem-rec:${idemRecordId}`,
      });
    } catch (error: unknown) {
      if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
    }

    await this.#runtime.appendAudit(sys, {
      action: "media.intake.preflight_accepted",
      resourceType: MEDIA_INTAKE_DOSSIERS_COLLECTION,
      resourceId: assetId,
      details: {
        channel: channelAuth.channel,
        qualityModelVersion: B07_QUALITY_MODEL_VERSION,
        overallScore: metrics.overallScore,
        overridden: overrideAudit.overridden === true,
        participantCount: participantIds.length,
        exifGpsRemoved: true,
      },
    });

    return responsePayload;
  }

  /**
   * D05 Hardening: Enforces full RGBA preflight metrics, deformed-image check, duplicate-photo quota guard,
   * quality thresholds, and fingerprint registration on legacy POST /v1/capabilities/B07 whenever
   * analyzePreflightMetrics is configured on ResumableUploadPort.
   */
  async enforceCapabilityB07Preflight(
    context: ActorContext,
    input: {
      readonly assetId: string;
      readonly participantIds: readonly string[];
      readonly idempotencyKey: string;
    },
  ): Promise<JsonObject> {
    if (this.#uploads.analyzePreflightMetrics === undefined) {
      throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", "Media preflight metrics broker is not configured");
    }
    const sys = preflightSystemActor(context.tenantId, context.requestId);
    const metrics = await this.#uploads.analyzePreflightMetrics(context, {
      assetId: input.assetId,
      idempotencyKey: `b07-cap-metrics:${input.idempotencyKey}`,
    });

    if (input.participantIds.length !== metrics.faceCount) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        `PARTICIPANT_COUNT_MISMATCH: detected ${metrics.faceCount} identifiable face(s) in photo, but ${input.participantIds.length} participant(s) were supplied`,
      );
    }

    // Check if idempotent replay of an already-accepted assetId by the same owner & key
    let alreadyRecordedSameAsset = false;
    try {
      const existingFp = await this.#runtime.getRecord<JsonObject>(
        sys,
        MEDIA_INTAKE_FINGERPRINTS_COLLECTION,
        input.assetId,
      );
      if (existingFp.ownerActorId === context.actorId) {
        alreadyRecordedSameAsset = true;
      }
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) throw error;
    }

    if (!alreadyRecordedSameAsset) {
      await this.#enforceDuplicatePhotoQuotaGuard(sys, context, input.assetId, metrics);
    }

    const thresholds = DEFAULT_B07_QUALITY_THRESHOLDS;
    const { failedDimensions, retakeGuidance, backgroundAdvice } = buildRetakeGuidance(metrics, thresholds);
    if (failedDimensions.length > 0) {
      throw new DomainError(
        "VERSION_CONFLICT",
        "LOW_QUALITY_OVERRIDE_REQUIRED: photo quality is below threshold; use POST /v1/media/intakes/preflight to review retake guidance and explicitly confirm lowScoreOverride",
        {
          details: {
            decision: "low_score_warning",
            qualityModelVersion: B07_QUALITY_MODEL_VERSION,
            overallScore: metrics.overallScore,
            failedDimensions: [...failedDimensions],
            captureGuidance: {
              autoCropBox: metrics.autoCropBox as unknown as JsonObject,
              backgroundAdvice: backgroundAdvice as unknown as JsonObject,
              retakeGuidance: retakeGuidance as unknown as JsonObject[],
              biometricSearchPerformed: false,
              identityMatchingPerformed: false,
            },
          },
        },
      );
    }

    const resolvedIntake = await this.#uploads.resolveIntake(context, {
      assetId: input.assetId,
      participantIds: input.participantIds,
      idempotencyKey: input.idempotencyKey,
    });

    if (!alreadyRecordedSameAsset) {
      await this.#recordAcceptedFingerprint(
        sys,
        context,
        input.assetId,
        input.participantIds,
        "album",
        resolvedIntake,
        metrics,
      );
    }

    return {
      assetId: resolvedIntake.assetId,
      participantIds: [...input.participantIds],
      mimeType: resolvedIntake.mimeType,
      byteLength: resolvedIntake.byteLength,
      faceCount: resolvedIntake.faceCount,
      magicVerified: true,
      malwareState: "clean",
      metadataStripped: resolvedIntake.metadataStripped,
      sourceSha256: resolvedIntake.sourceSha256,
      canonicalSha256: resolvedIntake.canonicalSha256,
      lineageSha256: resolvedIntake.lineageSha256,
      scanEvidenceId: resolvedIntake.scanEvidenceId,
      scannerProvider: resolvedIntake.scannerProvider,
      scanAssessedAt: resolvedIntake.scanAssessedAt,
      participantMappingEvidenceId: resolvedIntake.participantMappingEvidenceId,
      participantMappingProvider: resolvedIntake.participantMappingProvider,
      participantMappingAssessedAt: resolvedIntake.participantMappingAssessedAt,
      participantMapComplete: resolvedIntake.participantMapComplete,
      qualityDimensions: this.#buildQualityDimensions(metrics),
    };
  }

  async getPreflightDossier(context: ActorContext, assetIdValue: string): Promise<JsonObject> {
    const assetId = identifier(assetIdValue, "assetId");
    const sys = preflightSystemActor(context.tenantId, context.requestId);
    const dossier = await this.#runtime.getRecord<JsonObject>(sys, MEDIA_INTAKE_DOSSIERS_COLLECTION, assetId);
    const privileged = context.roles.some((r) =>
      ["platform_admin", "support_agent", "moderator", "auditor", "service_account"].includes(r),
    );
    if (!privileged && dossier.ownerActorId !== context.actorId) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Media intake preflight dossier was not found");
    }
    let outcomeBinding: JsonObject | null = null;
    try {
      const binding = await this.#runtime.getRecord<JsonObject>(
        sys,
        MEDIA_INTAKE_OUTCOME_BINDINGS_COLLECTION,
        assetId,
      );
      outcomeBinding = binding.data;
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) throw error;
    }
    return {
      ...(dossier.data.response as JsonObject),
      outcomeBinding,
    };
  }

  /**
   * B07-R05 & D01 Hardening: Bind preflight quality thresholds, manual low-score override, and quality model version
   * to the server-verified generation outcome for quality-regression monitoring & refund attribution.
   * Restricted strictly to internal trusted principals (service_account, platform_admin, support_agent).
   */
  async bindGenerationOutcome(
    context: ActorContext,
    assetIdValue: string,
    rawBody: unknown,
    idempotencyKey: string,
  ): Promise<JsonObject> {
    const trustedOutcomeAuthority =
      !context.roles.some((r) =>
        [
          "consumer",
          "anonymous_guest",
          "guest",
          "partner_admin",
          "partner_employee",
          "studio_operator",
        ].includes(r as string),
      ) &&
      context.roles.some((r) => ["service_account", "platform_admin", "support_agent"].includes(r));
    if (!trustedOutcomeAuthority) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "OUTCOME_BINDING_FORBIDDEN: generation outcome and refund attribution require trusted generation workload or support authority",
      );
    }

    const assetId = identifier(assetIdValue, "assetId");
    const body = plainObject(rawBody, "B07 outcome binding body");
    const allowedKeys = new Set([
      "generationJobId",
      "workId",
      "generationModelVersion",
      "finalOutcome",
      "failureCode",
    ]);
    for (const key of Object.keys(body)) {
      if (!allowedKeys.has(key)) {
        throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in outcome binding request`);
      }
    }

    const generationJobId = identifier(body.generationJobId, "generationJobId");
    const generationModelVersion = identifier(body.generationModelVersion, "generationModelVersion");
    const workId = body.workId === undefined ? undefined : identifier(body.workId, "workId");
    const failureCode = body.failureCode === undefined ? undefined : identifier(body.failureCode, "failureCode");
    if (
      typeof body.finalOutcome !== "string" ||
      !["succeeded", "failed", "quality_rejected"].includes(body.finalOutcome)
    ) {
      throw new DomainError("VALIDATION_FAILED", "finalOutcome must be succeeded, failed, or quality_rejected");
    }
    const finalOutcome = body.finalOutcome as "succeeded" | "failed" | "quality_rejected";

    const requestSha256 = sha256(
      canonicalJson({
        actorId: context.actorId,
        assetId,
        generationJobId,
        workId: workId ?? null,
        generationModelVersion,
        finalOutcome,
        failureCode: failureCode ?? null,
      }),
    );

    const sys = preflightSystemActor(context.tenantId, context.requestId);
    const idemRecordId = `outcome:${context.actorId}:${sha256(idempotencyKey).slice(0, 40)}`;

    try {
      const existingIdem = await this.#runtime.getRecord<JsonObject>(
        sys,
        MEDIA_INTAKE_IDEMPOTENCY_COLLECTION,
        idemRecordId,
      );
      if (existingIdem.data.requestSha256 !== requestSha256) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "B07 outcome binding idempotency key was reused with different request parameters",
        );
      }
      return existingIdem.data.response as JsonObject;
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) throw error;
    }

    try {
      const existingBinding = await this.#runtime.getRecord<JsonObject>(
        sys,
        MEDIA_INTAKE_OUTCOME_BINDINGS_COLLECTION,
        assetId,
      );
      if (existingBinding.data.idempotencyKey === idempotencyKey) {
        if (existingBinding.data.requestSha256 !== requestSha256) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            "B07 outcome binding idempotency key was reused with different request parameters",
          );
        }
        return existingBinding.data;
      }
      throw new DomainError("VERSION_CONFLICT", `Outcome attribution for asset '${assetId}' is already bound`);
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) throw error;
    }

    const dossierEnvelope = await this.#runtime.getRecord<JsonObject>(
      sys,
      MEDIA_INTAKE_DOSSIERS_COLLECTION,
      assetId,
    );

    const dossier = dossierEnvelope.data.response as JsonObject;
    const overrideAudit = plainObject(dossier.overrideAudit, "stored overrideAudit");
    const qualityDimensions = plainObject(dossier.qualityDimensions, "stored qualityDimensions");
    const userOverrodeLowScore = overrideAudit.overridden === true;

    let attributionCategory:
      | "delivered_within_quality_contract"
      | "user_low_score_override_risk_realized"
      | "model_or_threshold_regression";
    let qualityRegressionCandidate: boolean;
    let refundAttribution:
      | "not_applicable"
      | "user_acknowledged_low_score_override"
      | "platform_refundable_preflight_pass_failure";

    if (finalOutcome === "succeeded") {
      attributionCategory = "delivered_within_quality_contract";
      qualityRegressionCandidate = false;
      refundAttribution = "not_applicable";
    } else if (userOverrodeLowScore) {
      attributionCategory = "user_low_score_override_risk_realized";
      qualityRegressionCandidate = false;
      refundAttribution = "user_acknowledged_low_score_override";
    } else {
      attributionCategory = "model_or_threshold_regression";
      qualityRegressionCandidate = true;
      refundAttribution = "platform_refundable_preflight_pass_failure";
    }

    const bindingRecord: JsonObject = {
      assetId,
      ownerActorId: dossierEnvelope.ownerActorId,
      recordedByActorId: context.actorId,
      idempotencyKey,
      requestSha256,
      generationJobId,
      ...(workId === undefined ? {} : { workId }),
      ...(failureCode === undefined ? {} : { failureCode }),
      preflightQualityModelVersion: String(dossier.qualityModelVersion),
      generationModelVersion,
      thresholds: dossier.thresholds as JsonObject,
      overallPreflightScore: Number(qualityDimensions.overallScore),
      userLowScoreOverride: overrideAudit as JsonObject,
      finalOutcome,
      attributionCategory,
      qualityRegressionCandidate,
      refundAttribution,
      boundAt: this.#runtime.currentTime().toISOString(),
    };

    const created = await this.#runtime.createRecord(sys, {
      collection: MEDIA_INTAKE_OUTCOME_BINDINGS_COLLECTION,
      id: assetId,
      processingPurpose: "product_operation",
      ownerActorId: dossierEnvelope.ownerActorId,
      participantIds: [],
      data: bindingRecord,
      idempotencyKey: `b07-outcome:${idempotencyKey}`,
    });

    try {
      await this.#runtime.createRecord(sys, {
        collection: MEDIA_INTAKE_IDEMPOTENCY_COLLECTION,
        id: idemRecordId,
        processingPurpose: "product_operation",
        ownerActorId: context.actorId,
        participantIds: [],
        data: {
          assetId,
          idempotencyKey,
          requestSha256,
          response: created.value.data,
        },
        idempotencyKey: `b07-out-idem-rec:${idemRecordId}`,
      });
    } catch (error: unknown) {
      if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
    }

    return created.value.data;
  }

  #buildQualityDimensions(metrics: MediaPreflightMetricsProjection): JsonObject {
    return {
      width: metrics.width,
      height: metrics.height,
      resolutionScore: metrics.resolutionScore,
      illuminationScore: metrics.illuminationScore,
      motionBlurScore: metrics.motionBlurScore,
      occlusionScore: metrics.occlusionScore,
      poseAngleScore: metrics.poseAngleScore,
      framingCropScore: metrics.framingCropScore,
      backgroundClutterScore: metrics.backgroundClutterScore,
      overallScore: metrics.overallScore,
      isDuplicatePhoto: false,
      exifGpsRemoved: true,
      scoringScope: "illustrative_generation_quality_only",
      prohibitedInferencesExcluded: true,
    };
  }

  async #recordAcceptedFingerprint(
    sys: ActorContext,
    context: ActorContext,
    assetId: string,
    participantIds: readonly string[],
    channel: PhotoCaptureChannel,
    resolvedIntake: { readonly sourceSha256: string; readonly canonicalSha256: string },
    metrics: MediaPreflightMetricsProjection,
  ): Promise<void> {
    try {
      await this.#runtime.createRecord(sys, {
        collection: MEDIA_INTAKE_FINGERPRINTS_COLLECTION,
        id: assetId,
        processingPurpose: "product_operation",
        ownerActorId: context.actorId,
        participantIds: [],
        data: {
          assetId,
          ownerActorId: context.actorId,
          participantIds: [...participantIds],
          sourceSha256: resolvedIntake.sourceSha256,
          canonicalSha256: resolvedIntake.canonicalSha256,
          perceptualDHashHex: metrics.perceptualDHashHex,
          channel,
          acceptedAt: this.#runtime.currentTime().toISOString(),
        },
        idempotencyKey: `b07-fp:${assetId}`,
      });
    } catch (error: unknown) {
      if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
    }
  }

  async #enforceDuplicatePhotoQuotaGuard(
    sys: ActorContext,
    context: ActorContext,
    assetId: string,
    metrics: MediaPreflightMetricsProjection,
  ): Promise<void> {
    let cursor: string | undefined;
    let duplicateOfAssetId: string | undefined;
    for (;;) {
      const page = await this.#runtime.scanRecordPage<JsonObject>(sys, {
        collection: MEDIA_INTAKE_FINGERPRINTS_COLLECTION,
        limit: 200,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const record of page.records) {
        if (record.ownerActorId !== context.actorId || record.id === assetId) continue;
        const storedCanonical = String(record.data.canonicalSha256 ?? "");
        const storedSource = String(record.data.sourceSha256 ?? "");
        const storedDHash = String(record.data.perceptualDHashHex ?? "");
        const exactMatch =
          storedCanonical === metrics.canonicalSha256 || storedSource === metrics.sourceSha256;
        const perceptualMatch =
          /^[a-f0-9]{16}$/.test(storedDHash) &&
          hammingDistance64(storedDHash, metrics.perceptualDHashHex) <= 4;
        if (exactMatch || perceptualMatch) {
          duplicateOfAssetId = record.id;
          break;
        }
      }
      if (duplicateOfAssetId !== undefined || page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }

    if (duplicateOfAssetId === undefined) return;

    const abuseId = sha256(`${context.actorId}:${duplicateOfAssetId}`).slice(0, 40);
    let duplicateUploadCount = 1;
    try {
      const existing = await this.#runtime.getRecord<JsonObject>(
        sys,
        MEDIA_INTAKE_QUOTA_ABUSE_COLLECTION,
        abuseId,
      );
      duplicateUploadCount = Number(existing.data.duplicateUploadCount ?? 0) + 1;
      await this.#runtime.updateRecord(sys, {
        collection: MEDIA_INTAKE_QUOTA_ABUSE_COLLECTION,
        id: abuseId,
        expectedVersion: existing.version,
        data: {
          actorId: context.actorId,
          duplicateOfAssetId,
          latestAttemptAssetId: assetId,
          duplicateUploadCount,
          lastAttemptAt: this.#runtime.currentTime().toISOString(),
        },
        idempotencyKey: `b07-dup-upd:${abuseId}:${duplicateUploadCount}`,
      });
    } catch (error) {
      if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") {
        await this.#runtime.createRecord(sys, {
          collection: MEDIA_INTAKE_QUOTA_ABUSE_COLLECTION,
          id: abuseId,
          processingPurpose: "product_operation",
          ownerActorId: context.actorId,
          participantIds: [],
          data: {
            actorId: context.actorId,
            duplicateOfAssetId,
            latestAttemptAssetId: assetId,
            duplicateUploadCount: 1,
            lastAttemptAt: this.#runtime.currentTime().toISOString(),
          },
          idempotencyKey: `b07-dup-init:${abuseId}`,
        });
      } else {
        throw error;
      }
    }

    await this.#runtime.appendAudit(sys, {
      action: "media.intake.duplicate_quota_blocked",
      resourceType: MEDIA_INTAKE_QUOTA_ABUSE_COLLECTION,
      resourceId: abuseId,
      details: {
        outcome: "denied",
        assetId,
        duplicateOfAssetId,
        duplicateUploadCount,
      },
    });

    if (duplicateUploadCount >= 2) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `DUPLICATE_PHOTO_QUOTA_ABUSE: repeated re-upload of duplicate photo '${duplicateOfAssetId}' is rate-limited to prevent quota farming`,
        {
          httpStatus: 429,
          details: {
            isDuplicatePhoto: true,
            duplicateOfAssetId,
            duplicateUploadCount,
          },
        },
      );
    }

    throw new DomainError(
      "VERSION_CONFLICT",
      `DUPLICATE_PHOTO_DETECTED: photo matches already-accepted asset '${duplicateOfAssetId}'; reuse existing asset instead of consuming additional intake quota`,
      {
        details: {
          isDuplicatePhoto: true,
          duplicateOfAssetId,
          duplicateUploadCount,
        },
      },
    );
  }
}
