import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MAX_STEP_UP_TTL_MS,
  assertQualityTrafficAllowed,
  canonicalJson,
  hasPermission,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import {
  TIMELINE_NODE_OUTPUTS_COLLECTION,
  TIMELINE_PROJECTS_COLLECTION,
} from "./age-timeline-orchestrator.js";
import {
  B16_DERIVATIVE_PROFILES,
  B16_DERIVATIVE_PROFILE_SPECS,
  B16_EMBEDDED_C2PA_GENERATOR,
  B16_PIPELINE_STAGES,
  B16_VISIBLE_AI_DISCLOSURE,
  b16Sha256,
  compileB16AudioAndCaptionManifest,
  compileB16RenderGraph,
  parseB16LicensedAssetInput,
  validateB16AssetRightsManifest,
  type B16CompiledAudioCaptionManifest,
  type B16CompiledRenderGraph,
  type B16DerivativeProfileId,
  type B16DerivativeProfileSpec,
  type B16LicensedAssetRecord,
  type B16PipelineStage,
} from "./b16-video-render-graph.js";

export const B16_LICENSES_COLLECTION = "media.b16-licensed-assets";
export const B16_RENDER_JOBS_COLLECTION = "media.b16-render-jobs";
export const B16_DERIVATIVES_COLLECTION = "media.b16-derivatives";
export const B16_QR_TOKENS_COLLECTION = "media.b16-print-qr-tokens";
export const B16_ACTIONS_COLLECTION = "media.b16-actions";

export const B16_MAX_STAGE_ATTEMPTS = 3;

export type B16StageStatus = "pending" | "completed" | "failed_retryable" | "blocked_terminal";

export interface B16StageCheckpoint {
  readonly stage: B16PipelineStage;
  readonly status: B16StageStatus;
  readonly attempts: number;
  readonly stageInputSha256: string;
  readonly artifactRefId: string | null;
  readonly artifactSha256: string | null;
  readonly lastErrorCode: string | null;
  readonly lastErrorMessage: string | null;
  readonly completedAt: string | null;
}

export interface B16MasterAssetDescriptor {
  readonly masterAssetId: string;
  readonly masterSha256: string;
  readonly totalDurationMs: number;
  readonly renderGraphSha256: string;
  readonly audioCaptionManifestSha256: string;
  readonly visibleAiDisclosure: string;
  readonly embeddedProvenanceUrn: string;
  readonly provenanceManifestSha256: string;
  readonly createdAt: string;
}

export interface B16DerivativeArtifactRecord {
  readonly derivativeId: string;
  readonly renderId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly projectId: string;
  readonly sourceAssetId: string;
  readonly participantIds: readonly string[];
  readonly profileId: B16DerivativeProfileId;
  readonly spec: B16DerivativeProfileSpec;
  readonly masterAssetId: string;
  readonly masterSha256: string;
  readonly derivativeSha256: string;
  readonly qrTokenId: string | null;
  readonly qrVerificationDigest: string | null;
  readonly visibleAiDisclosure: string;
  readonly embeddedProvenanceUrn: string;
  readonly provenanceLineageSha256: string;
  readonly status: "published" | "revoked";
  readonly createdAt: string;
}

export interface B16RenderJobRecord {
  readonly renderId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly projectId: string;
  readonly sourceAssetId: string;
  readonly sourceSha256: string;
  readonly participantIds: readonly string[];
  readonly containsMinor: boolean;
  readonly templateId: string;
  readonly modelVersion: string;
  readonly provider: string;
  readonly requestedProfiles: readonly B16DerivativeProfileId[];
  readonly rawAudioCaptionConfig: JsonObject;
  readonly requiredLicenseIds: readonly string[];
  readonly renderGraph: B16CompiledRenderGraph;
  readonly audioCaptionManifest: B16CompiledAudioCaptionManifest;
  readonly stageCheckpoints: Readonly<Record<B16PipelineStage, B16StageCheckpoint>>;
  readonly status:
    | "staging"
    | "queued"
    | "in_progress"
    | "partial_failed_retryable"
    | "failed_terminal"
    | "published"
    | "revoked"
    | "aborted";
  readonly published: boolean;
  readonly masterAsset: B16MasterAssetDescriptor | null;
  readonly derivativeIds: readonly string[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function requireIdentifier(value: unknown, label: string, maxLen = 128): string {
  if (
    typeof value !== "string" ||
    value.length < 1 ||
    value.length > maxLen ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]*$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

function requireSafeNote(value: unknown, label: string, minLen = 2, maxLen = 300): string {
  if (
    typeof value !== "string" ||
    value.trim().length < minLen ||
    value.length > maxLen ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be ${minLen}..${maxLen} printable characters`);
  }
  return value.trim();
}

function b16SystemActor(
  tenantId: string,
  requestId: string,
  purpose: "age_transformation" | "product_operation" = "age_transformation",
): ActorContext {
  return {
    actorId: "b16-video-audio-caption-pipeline",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: [
      "record:create",
      "record:read",
      "record:update",
      "record:list",
      "consent:read",
      "audit:append",
      "audit:read",
    ],
    purpose,
    requestId,
    stepUp: true,
  };
}

function assertAgeTransformationPurpose(actor: ActorContext): void {
  if (actor.purpose !== "age_transformation") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B16 video pipeline requires purpose 'age_transformation', received '${actor.purpose}'`,
    );
  }
}

function assertFreshStepUpWindow(actor: ActorContext, now: Date, operationLabel: string): void {
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires step-up authentication`);
  }
  const nowMs = now.getTime();
  if (actor.stepUpExpiresAt !== undefined) {
    const expMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up authentication has expired`);
    }
    if (expMs - nowMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up TTL exceeds maximum short-lived window`);
    }
    if (actor.stepUpIssuedAt !== undefined) {
      const iatMs = Date.parse(actor.stepUpIssuedAt);
      if (!Number.isFinite(iatMs) || iatMs > nowMs + 5_000 || expMs <= iatMs || expMs - iatMs > MAX_STEP_UP_TTL_MS) {
        throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up window is invalid`);
      }
    }
  } else if (actor.stepUpIssuedAt !== undefined) {
    const iatMs = Date.parse(actor.stepUpIssuedAt);
    if (!Number.isFinite(iatMs) || iatMs > nowMs + 5_000 || nowMs - iatMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up authentication has expired`);
    }
  }
}

function assertHumanCatalogAdmin(actor: ActorContext, now: Date, label: string): void {
  assertAgeTransformationPurpose(actor);
  if (
    actor.roles.includes("consumer") ||
    actor.roles.includes("service_account") ||
    actor.identityKind === "anonymous_guest" ||
    actor.identityKind === "service_account" ||
    !actor.roles.some((r) => r === "platform_admin" || r === "moderator") ||
    !hasPermission(actor, "record:create")
  ) {
    throw new DomainError("AUTH_FORBIDDEN", `${label} requires a step-up platform_admin or moderator`);
  }
  assertFreshStepUpWindow(actor, now, label);
}

const B16_OWNER_PORTAL_ROLES = new Set(["consumer", "guardian", "household_admin"]);

function assertWorkerOrStepUpAdmin(actor: ActorContext, now: Date, label: string): void {
  assertAgeTransformationPurpose(actor);
  if (
    actor.identityKind === "anonymous_guest" ||
    (!actor.roles.includes("service_account") &&
      !actor.roles.some((r) => r === "platform_admin" || r === "moderator"))
  ) {
    throw new DomainError("AUTH_FORBIDDEN", `${label} requires a media worker service_account or step-up admin`);
  }
  if (!hasPermission(actor, "record:update")) {
    throw new DomainError("AUTH_FORBIDDEN", `${label} requires explicit record:update permission`);
  }
  if (actor.roles.includes("service_account")) {
    return;
  }
  assertFreshStepUpWindow(actor, now, label);
}

function assertJobCreatorAuthority(actor: ActorContext, ownerActorId: string, now: Date): void {
  assertAgeTransformationPurpose(actor);
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot create B16 video render jobs");
  }
  if (actor.roles.includes("service_account")) {
    if (!hasPermission(actor, "record:create")) {
      throw new DomainError("AUTH_FORBIDDEN", "Service account requires record:create permission for B16 render jobs");
    }
    return;
  }
  if (actor.roles.some((r) => r === "platform_admin" || r === "studio_operator")) {
    if (!hasPermission(actor, "record:create")) {
      throw new DomainError("AUTH_FORBIDDEN", "Operator requires record:create permission for B16 render jobs");
    }
    if (actor.roles.includes("platform_admin")) {
      assertFreshStepUpWindow(actor, now, "B16 admin render job creation");
    }
    return;
  }
  if (actor.roles.some((r) => B16_OWNER_PORTAL_ROLES.has(r))) {
    if (actor.actorId !== ownerActorId) {
      throw new DomainError("AUTH_FORBIDDEN", "Callers can only create B16 render jobs for their own projects");
    }
    return;
  }
  throw new DomainError("AUTH_FORBIDDEN", "Actor is not authorized to create B16 render jobs");
}

function assertJobReaderAuthority(actor: ActorContext, ownerActorId: string): void {
  assertAgeTransformationPurpose(actor);
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot read B16 render jobs");
  }
  if (
    actor.roles.some((r) =>
      ["platform_admin", "auditor", "moderator", "service_account", "studio_operator"].includes(r),
    ) &&
    hasPermission(actor, "record:read")
  ) {
    return;
  }
  if (actor.roles.some((r) => B16_OWNER_PORTAL_ROLES.has(r))) {
    if (actor.actorId !== ownerActorId) {
      throw new DomainError("AUTH_FORBIDDEN", "B16 render job belongs to another account");
    }
    return;
  }
  throw new DomainError("AUTH_FORBIDDEN", "Actor lacks record:read authority for B16 render job");
}

async function tryGetRecord(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope | undefined> {
  try {
    return await runtime.getRecord(actor, collection, id);
  } catch (error) {
    if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") return undefined;
    throw error;
  }
}

export class B16VideoAudioCaptionPipelineService {
  private readonly clock: () => Date;

  constructor(
    private readonly runtime: LifeTimeMachineRuntimePort,
    clock?: () => Date,
  ) {
    this.clock = clock ?? (() => new Date());
  }

  /**
   * Pre-authorized, actor-scoped operation-bound idempotency (`(tenantId, actorScope, idempotencyKey)`):
   * - Callers MUST be authenticated & authorized BEFORE claiming `B16_ACTIONS_COLLECTION`.
   * - Replaying a completed action runs `onReplayVerify` so revoked consent, deleted B05 media,
   *   stopped B15 quality controls, or expired/revoked copyright licenses are NEVER resurrected.
   */
  private async runIdempotentAction<T>(
    sys: ActorContext,
    actorScope: string,
    operation: string,
    idempotencyKey: string,
    requestPayload: unknown,
    execute: () => Promise<T>,
    onReplayVerify?: (cachedResult: T) => Promise<void>,
  ): Promise<T> {
    if (typeof idempotencyKey !== "string" || idempotencyKey.trim().length < 8 || idempotencyKey.length > 200) {
      throw new DomainError(
        "IDEMPOTENCY_CONFLICT",
        "Idempotency-Key (8..200 chars) is required for B16 video pipeline mutations",
      );
    }
    const cleanKey = idempotencyKey.trim();
    const actionId = `b16act_${b16Sha256(`${sys.tenantId}\u0000${actorScope}\u0000${cleanKey}`).slice(0, 44)}`;
    const fingerprint = b16Sha256({ actorScope, operation, requestPayload });
    const claimNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    let ownsClaim = false;

    const verifyAndReturnReplay = async (rawResult: unknown): Promise<T> => {
      const typed = rawResult as T;
      if (onReplayVerify !== undefined) {
        await onReplayVerify(typed);
      }
      return typed;
    };

    const existing = await tryGetRecord(this.runtime, sys, B16_ACTIONS_COLLECTION, actionId);
    if (existing !== undefined) {
      if (existing.data.fingerprint !== fingerprint || existing.data.operation !== operation) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different B16 operation or payload",
        );
      }
      if (existing.data.status === "completed") {
        return verifyAndReturnReplay(existing.data.result);
      }
      if (existing.data.status === "failed_rolled_back") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B16_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            data: { operation, fingerprint, status: "in_flight", claimNonce },
            idempotencyKey: `b16-reclaim:${actionId}:${claimNonce}`,
          });
          ownsClaim = true;
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
        }
      }
    } else {
      try {
        await this.runtime.createRecord(sys, {
          collection: B16_ACTIONS_COLLECTION,
          id: actionId,
          processingPurpose: "age_transformation",
          ownerActorId: null,
          participantIds: [],
          data: { operation, fingerprint, status: "in_flight", claimNonce },
          idempotencyKey: `b16-claim:${actionId}`,
        });
        ownsClaim = true;
      } catch (error) {
        if (!(error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code))) {
          throw error;
        }
      }
    }

    if (!ownsClaim) {
      for (let poll = 0; poll < 40; poll += 1) {
        const current = await tryGetRecord(this.runtime, sys, B16_ACTIONS_COLLECTION, actionId);
        if (current !== undefined) {
          if (current.data.fingerprint !== fingerprint || current.data.operation !== operation) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              "Idempotency-Key was reused with a different B16 operation or payload",
            );
          }
          if (current.data.status === "completed") {
            return verifyAndReturnReplay(current.data.result);
          }
          if (current.data.status === "failed_rolled_back") {
            throw new DomainError("VERSION_CONFLICT", "Concurrent B16 mutation rolled back; retry request");
          }
        }
        await delay(15);
      }
      const finalEnv = await tryGetRecord(this.runtime, sys, B16_ACTIONS_COLLECTION, actionId);
      if (finalEnv?.data.status === "completed" && finalEnv.data.fingerprint === fingerprint) {
        return verifyAndReturnReplay(finalEnv.data.result);
      }
      throw new DomainError("VERSION_CONFLICT", "B16 operation is in flight; retry shortly");
    }

    try {
      const result = await execute();
      const claimEnv = await tryGetRecord(this.runtime, sys, B16_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined) {
        await this.runtime.updateRecord(sys, {
          collection: B16_ACTIONS_COLLECTION,
          id: actionId,
          expectedVersion: claimEnv.version,
          data: {
            operation,
            fingerprint,
            status: "completed",
            result: JSON.parse(canonicalJson(result)) as JsonObject,
          },
          idempotencyKey: `b16-done:${actionId}:${claimNonce}`,
        });
      }
      return result;
    } catch (error) {
      const claimEnv = await tryGetRecord(this.runtime, sys, B16_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined && claimEnv.data.status === "in_flight") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B16_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: claimEnv.version,
            data: { operation, fingerprint, status: "failed_rolled_back", claimNonce },
            idempotencyKey: `b16-rb:${actionId}:${claimNonce}`,
          });
        } catch {
          // Best-effort status rollback
        }
      }
      throw error;
    }
  }

  async registerLicensedAsset(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B16LicensedAssetRecord> {
    const now = this.clock();
    assertHumanCatalogAdmin(actor, now, "B16 licensed asset registration");
    const parsed = parseB16LicensedAssetInput(rawInput);
    const sys = b16SystemActor(actor.tenantId, actor.requestId);

    return this.runIdempotentAction(
      sys,
      `actor:${actor.actorId}`,
      "b16.registerLicensedAsset",
      idempotencyKey,
      parsed,
      async () => {
        const existing = await tryGetRecord(this.runtime, sys, B16_LICENSES_COLLECTION, parsed.licenseId);
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B16_LICENSES_COLLECTION,
            id: parsed.licenseId,
            processingPurpose: "age_transformation",
            ownerActorId: null,
            participantIds: [],
            data: parsed as unknown as JsonObject,
            idempotencyKey: `b16-lic-create:${parsed.licenseId}:${b16Sha256(parsed).slice(0, 24)}`,
          });
        } else {
          if ((existing.data as unknown as B16LicensedAssetRecord).revoked === true && parsed.revoked !== true) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `LICENSE_REVOCATION_IRREVERSIBLE: revoked B16 licensed asset '${parsed.licenseId}' cannot be un-revoked; register a new licenseId`,
            );
          }
          await this.runtime.updateRecord(sys, {
            collection: B16_LICENSES_COLLECTION,
            id: parsed.licenseId,
            expectedVersion: existing.version,
            data: parsed as unknown as JsonObject,
            idempotencyKey: `b16-lic-upd:${parsed.licenseId}:${existing.version}:${b16Sha256(parsed).slice(0, 24)}`,
          });
        }
        await this.runtime.appendAudit(sys, {
          action: "media.b16.license_registered",
          resourceType: "b16_licensed_asset",
          resourceId: parsed.licenseId,
          details: {
            assetType: parsed.assetType,
            licenseKind: parsed.licenseKind,
            allowedTerritories: [...parsed.allowedTerritories],
            expiresAt: parsed.expiresAt,
            ageRating: parsed.ageRating,
            revoked: parsed.revoked,
            actorId: actor.actorId,
          },
        });
        return parsed;
      },
      async (cachedLicense) => {
        if (!cachedLicense.revoked) {
          const liveEnv = await tryGetRecord(this.runtime, sys, B16_LICENSES_COLLECTION, cachedLicense.licenseId);
          if (liveEnv !== undefined && (liveEnv.data as unknown as B16LicensedAssetRecord).revoked === true) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `LICENSE_REVOKED: B16 licensed asset '${cachedLicense.licenseId}' has been revoked`,
            );
          }
        }
      },
    );
  }

  async getLicensedAsset(actor: ActorContext, licenseIdValue: string): Promise<B16LicensedAssetRecord> {
    assertAgeTransformationPurpose(actor);
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot read B16 licensed assets");
    }
    const licenseId = requireIdentifier(licenseIdValue, "licenseId", 120);
    const sys = b16SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B16_LICENSES_COLLECTION, licenseId);
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B16 licensed asset '${licenseId}' was not found`);
    }
    return env.data as unknown as B16LicensedAssetRecord;
  }

  private async fetchRegisteredLicensesById(
    sys: ActorContext,
    rawAudioCaptionConfig: unknown,
  ): Promise<{ readonly map: Map<string, B16LicensedAssetRecord>; readonly ids: readonly string[] }> {
    const cfg =
      rawAudioCaptionConfig === null || typeof rawAudioCaptionConfig !== "object" || Array.isArray(rawAudioCaptionConfig)
        ? {}
        : (rawAudioCaptionConfig as Record<string, unknown>);
    const candidateIds = new Set<string>();
    if (cfg.music !== null && typeof cfg.music === "object" && !Array.isArray(cfg.music)) {
      const mId = (cfg.music as Record<string, unknown>).musicLicenseId;
      if (typeof mId === "string" && mId.trim() !== "") candidateIds.add(mId.trim());
    }
    if (cfg.narration !== null && typeof cfg.narration === "object" && !Array.isArray(cfg.narration)) {
      const vId = (cfg.narration as Record<string, unknown>).voiceLicenseId;
      if (typeof vId === "string" && vId.trim() !== "") candidateIds.add(vId.trim());
    }
    if (Array.isArray(cfg.additionalLicenseIds)) {
      for (const item of cfg.additionalLicenseIds) {
        if (typeof item === "string" && item.trim() !== "") candidateIds.add(item.trim());
      }
    }

    const map = new Map<string, B16LicensedAssetRecord>();
    for (const licId of candidateIds) {
      const validId = requireIdentifier(licId, "licenseId", 120);
      const env = await tryGetRecord(this.runtime, sys, B16_LICENSES_COLLECTION, validId);
      if (env !== undefined) {
        map.set(validId, env.data as unknown as B16LicensedAssetRecord);
      }
    }
    return { map, ids: Object.freeze([...candidateIds].sort()) };
  }

  /**
   * Live runtime verification of B05 deletion receipts, B07 clean photo intake,
   * B04 `age_transformation` consent, separate B04 `voice_cloning` consent (when `voiceCloning === true`),
   * and B15 quality traffic stops!
   */
  private async verifyLiveMediaAndConsents(input: {
    readonly sys: ActorContext;
    readonly sourceAssetId: string;
    readonly expectedOwnerActorId: string;
    readonly participantIds: readonly string[];
    readonly voiceCloning: boolean;
    readonly voiceConsentId: string | null;
    readonly templateId: string;
    readonly modelVersion: string;
    readonly provider: string;
    readonly checkTrafficStop: boolean;
  }): Promise<{ readonly containsMinor: boolean; readonly sourceSha256: string }> {
    const prodSys = b16SystemActor(input.sys.tenantId, input.sys.requestId, "product_operation");
    const deleted = await tryGetRecord(this.runtime, prodSys, "media.deletion-receipts", input.sourceAssetId);
    if (deleted !== undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `SOURCE_ASSET_DELETED: source asset '${input.sourceAssetId}' has been deleted under B05 and cannot render or serve video`,
      );
    }

    const intake = await tryGetRecord(this.runtime, input.sys, "media.intake-results", input.sourceAssetId);
    if (
      intake === undefined ||
      intake.ownerActorId !== input.expectedOwnerActorId ||
      intake.data.executionState !== "persisted" ||
      intake.data.malwareState !== "clean" ||
      intake.data.magicVerified !== true
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `sourceAssetId '${input.sourceAssetId}' must be an accepted, clean B07 intake owned by '${input.expectedOwnerActorId}'`,
      );
    }

    const intakeParticipants = Array.isArray(intake.data.participantIds)
      ? (intake.data.participantIds as string[])
      : [...intake.participantIds];
    const sortedIntake = [...intakeParticipants].sort();
    const sortedExpected = [...input.participantIds].sort();
    if (
      sortedIntake.length === 0 ||
      sortedIntake.length !== sortedExpected.length ||
      sortedIntake.some((id, idx) => id !== sortedExpected[idx])
    ) {
      throw new DomainError(
        "TENANT_SCOPE_MISMATCH",
        "B16 render participants must match the authorized B07 photo intake participants",
      );
    }

    // Live B04 age_transformation consent
    const ageConsents = await this.runtime.requireConsent(input.sys, {
      participantIds: input.participantIds,
      purpose: "age_transformation",
      scope: { resource: `media.asset:${input.sourceAssetId}`, action: "transform" },
      at: this.clock().toISOString(),
    });

    // Separate B04 voice_cloning consent when voiceCloning is enabled (B16-R03)
    if (input.voiceCloning) {
      if (input.voiceConsentId === null) {
        throw new DomainError(
          "CONSENT_REQUIRED",
          "VOICE_CLONING_CONSENT_REQUIRED: voiceCloning requires a separate active voice_cloning consent",
        );
      }
      const voiceSys: ActorContext = { ...input.sys, purpose: "voice_cloning" };
      const matchingConsents = await this.runtime.requireConsent(voiceSys, {
        participantIds: input.participantIds,
        purpose: "voice_cloning",
        scope: { resource: `media.asset:${input.sourceAssetId}`, action: "synthesize_voice" },
        at: this.clock().toISOString(),
      });
      if (!matchingConsents.some((c) => c.id === input.voiceConsentId)) {
        throw new DomainError(
          "CONSENT_REQUIRED",
          `VOICE_CLONING_CONSENT_MISMATCH: voiceConsentId '${input.voiceConsentId}' is not an active voice_cloning consent for '${input.sourceAssetId}'`,
        );
      }
    }

    if (input.checkTrafficStop) {
      await assertQualityTrafficAllowed(this.runtime, input.sys, {
        templateId: input.templateId,
        participantIds: [...input.participantIds],
        provider: input.provider,
        modelVersion: input.modelVersion,
      });
    }

    const containsMinor =
      intake.containsMinor === true ||
      intake.data.containsMinor === true ||
      ageConsents.some(
        (c) =>
          (c as unknown as Record<string, unknown>).isMinor === true || c.grantorCapacity === "guardian",
      );
    const sourceSha256 =
      typeof intake.data.canonicalSha256 === "string" && /^[a-f0-9]{64}$/u.test(intake.data.canonicalSha256)
        ? intake.data.canonicalSha256
        : typeof intake.data.sourceSha256 === "string" && /^[a-f0-9]{64}$/u.test(intake.data.sourceSha256)
          ? intake.data.sourceSha256
          : b16Sha256(input.sourceAssetId);

    return { containsMinor, sourceSha256 };
  }

  private async verifyLiveAssetLicenses(
    sys: ActorContext,
    job: Pick<B16RenderJobRecord, "requiredLicenseIds" | "audioCaptionManifest" | "containsMinor">,
    at: Date,
  ): Promise<void> {
    if (job.requiredLicenseIds.length === 0) return;
    const currentLicenses = new Map<string, B16LicensedAssetRecord>();
    for (const licId of job.requiredLicenseIds) {
      const licEnv = await tryGetRecord(this.runtime, sys, B16_LICENSES_COLLECTION, licId);
      if (licEnv !== undefined) {
        currentLicenses.set(licId, licEnv.data as unknown as B16LicensedAssetRecord);
      }
    }
    validateB16AssetRightsManifest({
      requiredLicenseIds: job.requiredLicenseIds,
      registeredLicenses: currentLicenses,
      deliveryTerritory: job.audioCaptionManifest.deliveryTerritory,
      containsMinor: job.containsMinor,
      now: at,
    });
  }

  private async verifyLiveJobAndLicenses(
    sys: ActorContext,
    job: B16RenderJobRecord,
    at: Date,
    checkTrafficStop: boolean,
  ): Promise<void> {
    await this.verifyLiveMediaAndConsents({
      sys,
      sourceAssetId: job.sourceAssetId,
      expectedOwnerActorId: job.ownerActorId,
      participantIds: job.participantIds,
      voiceCloning: job.audioCaptionManifest.narration.voiceCloning,
      voiceConsentId: job.audioCaptionManifest.narration.voiceConsentId,
      templateId: job.templateId,
      modelVersion: job.modelVersion,
      provider: job.provider,
      checkTrafficStop,
    });
    await this.verifyLiveAssetLicenses(sys, job, at);
  }

  /**
   * Verifies every requested keyframe against the persisted B14 timeline project and its
   * publishable `TIMELINE_NODE_OUTPUTS_COLLECTION` records (`publishable === true`, matching `outputAssetId` & `outputSha256`).
   */
  private async resolveVerifiedB14Keyframes(
    sys: ActorContext,
    projectId: string,
    rawRenderGraph: Record<string, unknown>,
  ): Promise<{
    readonly ownerActorId: string;
    readonly sourceAssetId: string;
    readonly participantIds: readonly string[];
    readonly containsMinorFromProject: boolean;
    readonly templateId: string;
    readonly modelVersion: string;
    readonly enrichedRenderGraphInput: Record<string, unknown>;
  }> {
    const projectEnv = await tryGetRecord(this.runtime, sys, TIMELINE_PROJECTS_COLLECTION, projectId);
    if (projectEnv === undefined || projectEnv.ownerActorId === null) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B14 timeline project '${projectId}' was not found`);
    }
    const project = projectEnv.data;
    const ownerActorId = projectEnv.ownerActorId;
    const sourceAssetId = requireIdentifier(project.sourceAssetId, "project.sourceAssetId");
    const participantIds = Array.isArray(project.participantIds)
      ? project.participantIds.map((p, idx) => requireIdentifier(p, `project.participantIds[${idx}]`))
      : [];
    if (participantIds.length === 0) {
      throw new DomainError("VALIDATION_FAILED", `B14 timeline project '${projectId}' has no participants`);
    }

    const nodeStates = asPlainObject(project.nodeStates ?? {}, "project.nodeStates");
    const plan = asPlainObject(project.generationPlan ?? {}, "project.generationPlan");
    const templateId = typeof plan.templateId === "string" ? plan.templateId : "classic-portrait-v1";

    const requestedAges = Array.isArray(rawRenderGraph.targetAges)
      ? rawRenderGraph.targetAges.map((age, idx) => {
          if (typeof age !== "number" || !Number.isInteger(age) || age < 0 || age > 100) {
            throw new DomainError("VALIDATION_FAILED", `renderGraph.targetAges[${idx}] must be 0..100`);
          }
          return age;
        })
      : undefined;

    const rawKeyframesInput = Array.isArray(rawRenderGraph.keyframes) ? rawRenderGraph.keyframes : undefined;
    if (requestedAges !== undefined && rawKeyframesInput !== undefined) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "renderGraph must specify either keyframes or targetAges, not both",
      );
    }

    const verifiedKeyframes: Array<Record<string, unknown>> = [];
    const seenAges = new Set<number>();
    const b14IdentityByNodeId = new Map<string, number>();
    let resolvedModelVersion = "seedream-v2";

    if (rawKeyframesInput !== undefined) {
      if (rawKeyframesInput.length < 2 || rawKeyframesInput.length > 24) {
        throw new DomainError("VALIDATION_FAILED", "renderGraph.keyframes must contain 2..24 keyframes");
      }
      for (let i = 0; i < rawKeyframesInput.length; i += 1) {
        const kf = asPlainObject(rawKeyframesInput[i], `renderGraph.keyframes[${i}]`);
        const targetAge = kf.targetAge;
        if (typeof targetAge !== "number" || !Number.isInteger(targetAge) || targetAge < 0 || targetAge > 100) {
          throw new DomainError("VALIDATION_FAILED", `keyframes[${i}].targetAge must be an integer in [0, 100]`);
        }
        if (seenAges.has(targetAge)) {
          throw new DomainError("VALIDATION_FAILED", `Duplicate targetAge '${targetAge}' in renderGraph.keyframes`);
        }
        seenAges.add(targetAge);

        const stateObj = nodeStates[String(targetAge)];
        if (stateObj === null || typeof stateObj !== "object" || Array.isArray(stateObj)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Target age '${targetAge}' does not exist in B14 project '${projectId}'`,
          );
        }
        const st = stateObj as Record<string, unknown>;
        const canonicalNodeId = String(st.nodeId ?? `age-${targetAge}`);
        if (kf.nodeId !== undefined && kf.nodeId !== canonicalNodeId) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `keyframes[${i}].nodeId ('${String(kf.nodeId)}') must match canonical B14 nodeId '${canonicalNodeId}'`,
          );
        }
        if (st.published !== true || st.status !== "ready" || typeof st.latestOutputRecordId !== "string") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B14_NODE_UNPUBLISHABLE: age node '${targetAge}' in project '${projectId}' is not publishable (status='${String(st.status)}')`,
          );
        }
        const outEnv = await tryGetRecord(
          this.runtime,
          sys,
          TIMELINE_NODE_OUTPUTS_COLLECTION,
          st.latestOutputRecordId,
        );
        if (outEnv === undefined || outEnv.data.publishable !== true) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B14_NODE_UNPUBLISHABLE: output record for age '${targetAge}' is missing or unpublishable`,
          );
        }
        if (typeof outEnv.data.modelVersion === "string") {
          resolvedModelVersion = outEnv.data.modelVersion;
        }
        const qScores =
          outEnv.data.qualityScores !== null &&
          typeof outEnv.data.qualityScores === "object" &&
          !Array.isArray(outEnv.data.qualityScores)
            ? (outEnv.data.qualityScores as Record<string, unknown>)
            : {};
        if (typeof qScores.identitySimilarity === "number" && Number.isFinite(qScores.identitySimilarity)) {
          b14IdentityByNodeId.set(canonicalNodeId, qScores.identitySimilarity);
        }
        const actualAssetId = String(outEnv.data.outputAssetId);
        const actualSha256 = String(outEnv.data.outputSha256);
        if (kf.outputAssetId !== undefined && kf.outputAssetId !== actualAssetId) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `keyframes[${i}].outputAssetId does not match published B14 node output '${actualAssetId}'`,
          );
        }
        if (kf.outputSha256 !== undefined && kf.outputSha256 !== actualSha256) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `keyframes[${i}].outputSha256 does not match published B14 node digest`,
          );
        }
        verifiedKeyframes.push({
          ...kf,
          nodeId: canonicalNodeId,
          targetAge,
          outputAssetId: actualAssetId,
          outputSha256: actualSha256,
        });
      }
    } else {
      const candidateAges =
        requestedAges ??
        Object.keys(nodeStates)
          .map((k) => Number(k))
          .filter((n) => Number.isInteger(n))
          .sort((a, b) => a - b);
      if (candidateAges.length < 2) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `B14 project '${projectId}' requires at least 2 published age nodes to render a B16 video`,
        );
      }
      if (new Set(candidateAges).size !== candidateAges.length) {
        throw new DomainError("VALIDATION_FAILED", "renderGraph.targetAges must not contain duplicate ages");
      }
      for (const targetAge of candidateAges) {
        const stateObj = nodeStates[String(targetAge)];
        if (stateObj === null || typeof stateObj !== "object" || Array.isArray(stateObj)) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `Target age '${targetAge}' does not exist in B14 project '${projectId}'`,
          );
        }
        const st = stateObj as Record<string, unknown>;
        const canonicalNodeId = String(st.nodeId ?? `age-${targetAge}`);
        if (st.published !== true || st.status !== "ready" || typeof st.latestOutputRecordId !== "string") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B14_NODE_UNPUBLISHABLE: age node '${targetAge}' in project '${projectId}' is not publishable`,
          );
        }
        const outEnv = await tryGetRecord(
          this.runtime,
          sys,
          TIMELINE_NODE_OUTPUTS_COLLECTION,
          st.latestOutputRecordId,
        );
        if (outEnv === undefined || outEnv.data.publishable !== true) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B14_NODE_UNPUBLISHABLE: output record for age '${targetAge}' is missing or unpublishable`,
          );
        }
        if (typeof outEnv.data.modelVersion === "string") {
          resolvedModelVersion = outEnv.data.modelVersion;
        }
        const qScores =
          outEnv.data.qualityScores !== null &&
          typeof outEnv.data.qualityScores === "object" &&
          !Array.isArray(outEnv.data.qualityScores)
            ? (outEnv.data.qualityScores as Record<string, unknown>)
            : {};
        if (typeof qScores.identitySimilarity === "number" && Number.isFinite(qScores.identitySimilarity)) {
          b14IdentityByNodeId.set(canonicalNodeId, qScores.identitySimilarity);
        }
        verifiedKeyframes.push({
          nodeId: canonicalNodeId,
          targetAge,
          outputAssetId: String(outEnv.data.outputAssetId),
          outputSha256: String(outEnv.data.outputSha256),
        });
      }
    }

    // B16-P1-02: Cross-check continuityProbes against canonical B14 node IDs and server-verified B14 identitySimilarity!
    if (Array.isArray(rawRenderGraph.continuityProbes)) {
      const validNodeIds = new Set(verifiedKeyframes.map((k) => String(k.nodeId)));
      for (let i = 0; i < rawRenderGraph.continuityProbes.length; i += 1) {
        const probe = asPlainObject(rawRenderGraph.continuityProbes[i], `continuityProbes[${i}]`);
        const fromId = requireIdentifier(probe.fromNodeId, `continuityProbes[${i}].fromNodeId`, 80);
        const toId = requireIdentifier(probe.toNodeId, `continuityProbes[${i}].toNodeId`, 80);
        if (!validNodeIds.has(fromId) || !validNodeIds.has(toId) || fromId === toId) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `continuityProbes[${i}] references unknown or identical keyframe nodeId ('${fromId}' -> '${toId}')`,
          );
        }
        if (typeof probe.identitySimilarity === "number") {
          const serverMaxIdSim = Math.min(
            b14IdentityByNodeId.get(fromId) ?? 1,
            b14IdentityByNodeId.get(toId) ?? 1,
          );
          if (probe.identitySimilarity > serverMaxIdSim + 1e-6) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `CLIENT_CONTINUITY_INFLATION_FORBIDDEN: continuityProbes[${i}].identitySimilarity (${probe.identitySimilarity}) exceeds server-verified B14 node ceiling (${serverMaxIdSim})`,
            );
          }
        }
      }
    }

    const { targetAges: _omittedTargetAges, ...restGraph } = rawRenderGraph;
    const containsMinorFromProject = projectEnv.containsMinor === true || project.containsMinor === true;

    return {
      ownerActorId,
      sourceAssetId,
      participantIds: Object.freeze(participantIds),
      containsMinorFromProject,
      templateId,
      modelVersion: resolvedModelVersion,
      enrichedRenderGraphInput: {
        ...restGraph,
        keyframes: verifiedKeyframes,
      },
    };
  }

  async createRenderJob(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B16RenderJobRecord> {
    const now = this.clock();
    assertAgeTransformationPurpose(actor);
    const obj = asPlainObject(rawInput, "createRenderJob");
    assertAllowedKeys(
      obj,
      ["renderId", "projectId", "provider", "profiles", "renderGraph", "audioCaptionConfig"],
      "createRenderJob",
    );

    const renderId = requireIdentifier(obj.renderId, "renderId", 120);
    const projectId = requireIdentifier(obj.projectId, "projectId", 120);
    const provider = requireIdentifier(obj.provider ?? "generation-engine", "provider", 80);

    const rawProfiles = obj.profiles ?? [...B16_DERIVATIVE_PROFILES];
    if (!Array.isArray(rawProfiles) || rawProfiles.length < 1 || rawProfiles.length > 4) {
      throw new DomainError("VALIDATION_FAILED", "profiles must specify 1..4 supported B16 derivative profiles");
    }
    const requestedProfiles = rawProfiles.map((p, idx) => {
      if (typeof p !== "string" || !(B16_DERIVATIVE_PROFILES as readonly string[]).includes(p)) {
        throw new DomainError("VALIDATION_FAILED", `profiles[${idx}] ('${String(p)}') is unsupported`);
      }
      return p as B16DerivativeProfileId;
    });
    if (new Set(requestedProfiles).size !== requestedProfiles.length) {
      throw new DomainError("VALIDATION_FAILED", "profiles must not contain duplicates");
    }

    const rawGraphObj = asPlainObject(obj.renderGraph ?? {}, "renderGraph");
    const rawAudioObj = asPlainObject(obj.audioCaptionConfig ?? {}, "audioCaptionConfig");

    const sys = b16SystemActor(actor.tenantId, actor.requestId);
    // B16-P0-02: Authenticate & verify project ownership BEFORE claiming B16_ACTIONS_COLLECTION!
    if (actor.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot create B16 video render jobs");
    }
    const projectPrecheck = await tryGetRecord(this.runtime, sys, TIMELINE_PROJECTS_COLLECTION, projectId);
    if (projectPrecheck === undefined || projectPrecheck.ownerActorId === null) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B14 timeline project '${projectId}' was not found`);
    }
    assertJobCreatorAuthority(actor, projectPrecheck.ownerActorId, now);

    const requestEnvelope = {
      renderId,
      projectId,
      provider,
      profiles: requestedProfiles,
      renderGraph: rawGraphObj,
      audioCaptionConfig: rawAudioObj,
    };

    return this.runIdempotentAction(
      sys,
      `actor:${actor.actorId}`,
      "b16.createRenderJob",
      idempotencyKey,
      requestEnvelope,
      async () => {
        const preExisting = await tryGetRecord(this.runtime, sys, B16_RENDER_JOBS_COLLECTION, renderId);
        if (preExisting !== undefined && (preExisting.data as unknown as B16RenderJobRecord).status !== "aborted") {
          throw new DomainError("VERSION_CONFLICT", `B16 render job '${renderId}' already exists`);
        }

        const b14Resolved = await this.resolveVerifiedB14Keyframes(sys, projectId, rawGraphObj);
        assertJobCreatorAuthority(actor, b14Resolved.ownerActorId, now);

      const compiledGraph = compileB16RenderGraph(b14Resolved.enrichedRenderGraphInput);
      const { map: licenseMap } = await this.fetchRegisteredLicensesById(sys, rawAudioObj);

      // Peek minor status from B07 intake BEFORE compiling audio/caption manifest so minor guards trigger deterministically
      const intakePeek = await tryGetRecord(this.runtime, sys, "media.intake-results", b14Resolved.sourceAssetId);
      const peekContainsMinor =
        b14Resolved.containsMinorFromProject ||
        intakePeek?.containsMinor === true ||
        intakePeek?.data.containsMinor === true;

      let compiledManifest = compileB16AudioAndCaptionManifest({
        rawAudioCaptionConfig: rawAudioObj,
        totalVideoDurationMs: compiledGraph.totalDurationMs,
        containsMinor: peekContainsMinor,
        registeredLicenses: licenseMap,
        now,
      });

      const liveVerified = await this.verifyLiveMediaAndConsents({
        sys,
        sourceAssetId: b14Resolved.sourceAssetId,
        expectedOwnerActorId: b14Resolved.ownerActorId,
        participantIds: b14Resolved.participantIds,
        voiceCloning: compiledManifest.narration.voiceCloning,
        voiceConsentId: compiledManifest.narration.voiceConsentId,
        templateId: b14Resolved.templateId,
        modelVersion: b14Resolved.modelVersion,
        provider,
        checkTrafficStop: true,
      });

      const effectiveContainsMinor = liveVerified.containsMinor || peekContainsMinor;
      if (effectiveContainsMinor && !peekContainsMinor) {
        compiledManifest = compileB16AudioAndCaptionManifest({
          rawAudioCaptionConfig: rawAudioObj,
          totalVideoDurationMs: compiledGraph.totalDurationMs,
          containsMinor: true,
          registeredLicenses: licenseMap,
          now,
        });
      }
      if (
        effectiveContainsMinor &&
        !actor.roles.includes("service_account") &&
        !actor.roles.includes("platform_admin") &&
        actor.guardianVerified !== true
      ) {
        throw new DomainError(
          "GUARDIAN_VERIFICATION_REQUIRED",
          "Minor B16 video render job creation requires verified guardian authority",
        );
      }

      const stageCheckpoints = buildInitialStageCheckpoints(
        renderId,
        compiledGraph.graphSha256,
        compiledManifest.manifestSha256,
        requestedProfiles,
      );

      const createdAt = now.toISOString();
      const jobRecord: B16RenderJobRecord = Object.freeze({
        renderId,
        tenantId: actor.tenantId,
        ownerActorId: b14Resolved.ownerActorId,
        projectId,
        sourceAssetId: b14Resolved.sourceAssetId,
        sourceSha256: liveVerified.sourceSha256,
        participantIds: b14Resolved.participantIds,
        containsMinor: effectiveContainsMinor,
        templateId: b14Resolved.templateId,
        modelVersion: b14Resolved.modelVersion,
        provider,
        requestedProfiles: Object.freeze(requestedProfiles),
        rawAudioCaptionConfig: JSON.parse(canonicalJson(rawAudioObj)) as JsonObject,
        requiredLicenseIds: Object.freeze(compiledManifest.rightsManifest.map((r) => r.licenseId)),
        renderGraph: compiledGraph,
        audioCaptionManifest: compiledManifest,
        stageCheckpoints,
        status: "queued",
        published: false,
        masterAsset: null,
        derivativeIds: Object.freeze([]),
        createdAt,
        updatedAt: createdAt,
      });

      if (preExisting === undefined) {
        await this.runtime.createRecord(sys, {
          collection: B16_RENDER_JOBS_COLLECTION,
          id: renderId,
          processingPurpose: "age_transformation",
          ownerActorId: b14Resolved.ownerActorId,
          participantIds: [],
          containsMinor: jobRecord.containsMinor,
          data: jobRecord as unknown as JsonObject,
          idempotencyKey: `b16-job-create:${renderId}`,
        });
      } else {
        await this.runtime.updateRecord(sys, {
          collection: B16_RENDER_JOBS_COLLECTION,
          id: renderId,
          expectedVersion: preExisting.version,
          ownerActorId: b14Resolved.ownerActorId,
          participantIds: [],
          containsMinor: jobRecord.containsMinor,
          data: jobRecord as unknown as JsonObject,
          idempotencyKey: `b16-job-reclaim:${renderId}:${preExisting.version}`,
        });
      }

      await this.runtime.appendAudit(sys, {
        action: "media.b16.render_job_created",
        resourceType: "b16_render_job",
        resourceId: renderId,
        details: {
          projectId,
          sourceAssetId: b14Resolved.sourceAssetId,
          ordering: compiledGraph.ordering,
          continuityState: compiledGraph.continuitySummary.overallState,
          degradedTransitionCount: compiledGraph.continuitySummary.degradedTransitionCount,
          voiceCloning: compiledManifest.narration.voiceCloning,
          profiles: [...requestedProfiles],
          actorId: actor.actorId,
        },
      });

      return jobRecord;
    },
    async (replayedJob) => {
      await this.verifyLiveJobAndLicenses(sys, replayedJob, this.clock(), true);
    });
  }

  /**
   * B16-R04, B16-R05 & Negative Case 3:
   * Executes or retries the 4 idempotent stages (`transcode -> captions -> audio_mix -> mux_package`).
   * - Re-verifies live B04 (`age_transformation` + separate `voice_cloning`), B05 deletion, B15 traffic stops,
   *   and live asset license expiry/revocation BEFORE executing any pending/failed stage!
   * - Preserves already-`completed` stage checkpoints across retries (so if `audio_mix` succeeded and
   *   `mux_package` failed, `transcode`, `captions`, and `audio_mix` are NOT re-executed; `published`
   *   remains `false` with zero partial/unlabelled derivatives exposed until `mux_package` succeeds on retry).
   */
  async executeOrRetryStages(
    actor: ActorContext,
    renderIdValue: string,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<{
    readonly job: B16RenderJobRecord;
    readonly derivatives: readonly B16DerivativeArtifactRecord[];
    readonly executedStages: readonly B16PipelineStage[];
    readonly skippedCompletedStages: readonly B16PipelineStage[];
  }> {
    const now = this.clock();
    assertWorkerOrStepUpAdmin(actor, now, "B16 stage execution/retry");
    const renderId = requireIdentifier(renderIdValue, "renderId", 120);
    const obj = asPlainObject(rawInput ?? {}, "executeOrRetryStages");
    assertAllowedKeys(obj, ["stages", "stageOutcomes", "workerId"], "executeOrRetryStages");

    const workerId = requireIdentifier(obj.workerId ?? actor.actorId, "workerId", 120);
    const targetStages: readonly B16PipelineStage[] =
      obj.stages === undefined
        ? B16_PIPELINE_STAGES
        : (() => {
            if (!Array.isArray(obj.stages) || obj.stages.length < 1 || obj.stages.length > 4) {
              throw new DomainError("VALIDATION_FAILED", "stages must be a non-empty subset of B16 pipeline stages");
            }
            const parsed = obj.stages.map((s, idx) => {
              if (typeof s !== "string" || !(B16_PIPELINE_STAGES as readonly string[]).includes(s)) {
                throw new DomainError("VALIDATION_FAILED", `stages[${idx}] ('${String(s)}') is invalid`);
              }
              return s as B16PipelineStage;
            });
            return Object.freeze(parsed);
          })();

    const outcomesObj = obj.stageOutcomes === undefined ? {} : asPlainObject(obj.stageOutcomes, "stageOutcomes");
    assertAllowedKeys(outcomesObj, B16_PIPELINE_STAGES, "stageOutcomes");

    const sys = b16SystemActor(actor.tenantId, actor.requestId);
    const requestEnvelope = { renderId, workerId, stages: targetStages, stageOutcomes: outcomesObj };

    return this.runIdempotentAction(
      sys,
      "worker_fleet",
      "b16.executeOrRetryStages",
      idempotencyKey,
      requestEnvelope,
      async () => {
        let jobEnv = await tryGetRecord(this.runtime, sys, B16_RENDER_JOBS_COLLECTION, renderId);
        if (jobEnv === undefined || (jobEnv.data as unknown as B16RenderJobRecord).status === "aborted") {
          throw new DomainError("RESOURCE_NOT_FOUND", `B16 render job '${renderId}' was not found`);
        }
        let job = jobEnv.data as unknown as B16RenderJobRecord;

        // Re-verify live B05 deletion, B04 age_transformation + voice_cloning consents, B15 traffic stop, and live license expiry!
        await this.verifyLiveJobAndLicenses(sys, job, now, true);

        if (job.status === "failed_terminal") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `STAGE_RETRY_BUDGET_EXHAUSTED: B16 render job '${renderId}' is terminally blocked and cannot be retried`,
          );
        }

      if (job.status === "published") {
        const existingDerivatives = await this.loadDerivatives(sys, job.derivativeIds);
        return Object.freeze({
          job,
          derivatives: existingDerivatives,
          executedStages: Object.freeze<B16PipelineStage[]>([]),
          skippedCompletedStages: Object.freeze([...B16_PIPELINE_STAGES]),
        });
      }

      const checkpoints: Record<B16PipelineStage, B16StageCheckpoint> = {
        ...job.stageCheckpoints,
      };
      const executedStages: B16PipelineStage[] = [];
      const skippedCompletedStages: B16PipelineStage[] = [];
      let failedStage: B16StageCheckpoint | null = null;

      for (const stage of B16_PIPELINE_STAGES) {
        const cp = checkpoints[stage];
        if (cp.status === "completed") {
          skippedCompletedStages.push(stage);
          continue;
        }
        if (!targetStages.includes(stage)) {
          break;
        }
        if (cp.status === "blocked_terminal" || cp.attempts >= B16_MAX_STAGE_ATTEMPTS) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `STAGE_RETRY_BUDGET_EXHAUSTED: stage '${stage}' exhausted maximum attempts (${B16_MAX_STAGE_ATTEMPTS})`,
          );
        }

        const rawOutcome = outcomesObj[stage];
        let shouldFail = false;
        let errorCode = "DEPENDENCY_UNAVAILABLE";
        let errorMessage = `Transient media worker failure in stage '${stage}'`;
        let terminalFailure = false;

        if (rawOutcome !== undefined) {
          const out = asPlainObject(rawOutcome, `stageOutcomes.${stage}`);
          assertAllowedKeys(out, ["outcome", "errorCode", "errorMessage"], `stageOutcomes.${stage}`);
          if (
            out.outcome !== "succeeded" &&
            out.outcome !== "transient_failure" &&
            out.outcome !== "terminal_failure"
          ) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `stageOutcomes.${stage}.outcome must be succeeded, transient_failure, or terminal_failure`,
            );
          }
          if (out.outcome !== "succeeded") {
            shouldFail = true;
            terminalFailure = out.outcome === "terminal_failure";
            if (out.errorCode !== undefined) {
              errorCode = requireIdentifier(out.errorCode, `stageOutcomes.${stage}.errorCode`, 80);
            }
            if (out.errorMessage !== undefined) {
              errorMessage = requireSafeNote(out.errorMessage, `stageOutcomes.${stage}.errorMessage`, 4, 240);
            }
          }
        }

        const nextAttempt = cp.attempts + 1;
        executedStages.push(stage);

        if (shouldFail) {
          const exhausted = terminalFailure || nextAttempt >= B16_MAX_STAGE_ATTEMPTS;
          const failedCp: B16StageCheckpoint = Object.freeze({
            ...cp,
            status: exhausted ? "blocked_terminal" : "failed_retryable",
            attempts: nextAttempt,
            lastErrorCode: errorCode,
            lastErrorMessage: errorMessage,
          });
          checkpoints[stage] = failedCp;
          failedStage = failedCp;
          break;
        }

        const completedAt = this.clock().toISOString();
        const artifactSha256 = b16Sha256({
          renderId,
          stage,
          stageInputSha256: cp.stageInputSha256,
          graphSha256: job.renderGraph.graphSha256,
          manifestSha256: job.audioCaptionManifest.manifestSha256,
        });
        checkpoints[stage] = Object.freeze({
          ...cp,
          status: "completed",
          attempts: nextAttempt,
          artifactRefId: `b16-${stage}-${renderId}`,
          artifactSha256,
          lastErrorCode: null,
          lastErrorMessage: null,
          completedAt,
        });
      }

      if (executedStages.length === 0) {
        const nextRequired = B16_PIPELINE_STAGES.find((s) => checkpoints[s].status !== "completed");
        throw new DomainError(
          "VALIDATION_FAILED",
          `Requested stages cannot execute before predecessor stage '${String(nextRequired)}' completes`,
        );
      }

      const allCompleted = B16_PIPELINE_STAGES.every((s) => checkpoints[s].status === "completed");
      const updatedAt = this.clock().toISOString();

      if (!allCompleted) {
        // Negative Case 3 & B16-P2-03: Persist partial stage checkpoints WITHOUT publishing master or derivatives!
        const nextPartialStatus =
          failedStage === null
            ? "in_progress"
            : failedStage.status === "blocked_terminal"
              ? "failed_terminal"
              : "partial_failed_retryable";
        const partialJob: B16RenderJobRecord = Object.freeze({
          ...job,
          stageCheckpoints: Object.freeze(checkpoints),
          status: nextPartialStatus,
          published: false,
          masterAsset: null,
          derivativeIds: Object.freeze([]),
          updatedAt,
        });
        await this.runtime.updateRecord(sys, {
          collection: B16_RENDER_JOBS_COLLECTION,
          id: renderId,
          expectedVersion: jobEnv.version,
          ownerActorId: job.ownerActorId,
          participantIds: [],
          containsMinor: job.containsMinor,
          data: partialJob as unknown as JsonObject,
          idempotencyKey: `b16-job-partial:${renderId}:${jobEnv.version}:${b16Sha256(checkpoints).slice(0, 16)}`,
        });
        await this.runtime.appendAudit(sys, {
          action:
            failedStage !== null ? "media.b16.stage_failed_checkpointed" : "media.b16.stage_progressed_checkpointed",
          resourceType: "b16_render_job",
          resourceId: renderId,
          details: {
            workerId,
            executedStages,
            skippedCompletedStages,
            failedStage: failedStage?.stage ?? null,
            failedStatus: failedStage?.status ?? null,
            published: false,
          },
        });
        return Object.freeze({
          job: partialJob,
          derivatives: Object.freeze<B16DerivativeArtifactRecord[]>([]),
          executedStages: Object.freeze(executedStages),
          skippedCompletedStages: Object.freeze(skippedCompletedStages),
        });
      }

      // All 4 stages succeeded -> materialize master descriptor + all requested derivative profiles with mandatory AI provenance & lineage!
      const masterAssetId = `b16-master-${renderId}`;
      const masterSha256 = b16Sha256({
        renderId,
        transcodeSha256: checkpoints.transcode.artifactSha256,
        captionsSha256: checkpoints.captions.artifactSha256,
        audioMixSha256: checkpoints.audio_mix.artifactSha256,
        muxPackageSha256: checkpoints.mux_package.artifactSha256,
      });
      const provenanceManifestSha256 = b16Sha256({
        masterAssetId,
        masterSha256,
        sourceAssetId: job.sourceAssetId,
        sourceSha256: job.sourceSha256,
        renderGraphSha256: job.renderGraph.graphSha256,
        audioCaptionManifestSha256: job.audioCaptionManifest.manifestSha256,
        visibleAiDisclosure: B16_VISIBLE_AI_DISCLOSURE,
        embeddedProvenanceUrn: B16_EMBEDDED_C2PA_GENERATOR,
      });

      const masterAsset: B16MasterAssetDescriptor = Object.freeze({
        masterAssetId,
        masterSha256,
        totalDurationMs: job.renderGraph.totalDurationMs,
        renderGraphSha256: job.renderGraph.graphSha256,
        audioCaptionManifestSha256: job.audioCaptionManifest.manifestSha256,
        visibleAiDisclosure: B16_VISIBLE_AI_DISCLOSURE,
        embeddedProvenanceUrn: B16_EMBEDDED_C2PA_GENERATOR,
        provenanceManifestSha256,
        createdAt: updatedAt,
      });

      const derivatives: B16DerivativeArtifactRecord[] = [];
      const derivativeIds: string[] = [];

      for (const profileId of job.requestedProfiles) {
        const spec = B16_DERIVATIVE_PROFILE_SPECS[profileId];
        const derivativeId = `b16-deriv-${renderId}-${profileId}`;
        const derivativeSha256 = b16Sha256({
          derivativeId,
          masterAssetId,
          masterSha256,
          profileId,
          spec,
          visibleAiDisclosure: B16_VISIBLE_AI_DISCLOSURE,
          embeddedProvenanceUrn: B16_EMBEDDED_C2PA_GENERATOR,
        });

        let qrTokenId: string | null = null;
        let qrVerificationDigest: string | null = null;
        if (spec.includesQrLandingToken) {
          qrTokenId = `b16qr_${b16Sha256(`${actor.tenantId}\u0000${renderId}\u0000${derivativeId}`).slice(0, 36)}`;
          qrVerificationDigest = b16Sha256({
            qrTokenId,
            renderId,
            derivativeId,
            masterAssetId,
            masterSha256,
            derivativeSha256,
            visibleAiDisclosure: B16_VISIBLE_AI_DISCLOSURE,
          });
          const existingQr = await tryGetRecord(this.runtime, sys, B16_QR_TOKENS_COLLECTION, qrTokenId);
          const qrDoc = {
            qrTokenId,
            renderId,
            derivativeId,
            ownerActorId: job.ownerActorId,
            projectId: job.projectId,
            sourceAssetId: job.sourceAssetId,
            participantIds: [...job.participantIds],
            masterAssetId,
            masterSha256,
            derivativeSha256,
            qrVerificationDigest,
            visibleAiDisclosure: B16_VISIBLE_AI_DISCLOSURE,
            embeddedProvenanceUrn: B16_EMBEDDED_C2PA_GENERATOR,
            voiceCloning: job.audioCaptionManifest.narration.voiceCloning,
            voiceConsentId: job.audioCaptionManifest.narration.voiceConsentId,
            createdAt: updatedAt,
          };
          if (existingQr === undefined) {
            await this.runtime.createRecord(sys, {
              collection: B16_QR_TOKENS_COLLECTION,
              id: qrTokenId,
              processingPurpose: "age_transformation",
              ownerActorId: job.ownerActorId,
              participantIds: [],
              containsMinor: job.containsMinor,
              data: qrDoc,
              idempotencyKey: `b16-qr:${qrTokenId}`,
            });
          }
        }

        const provenanceLineageSha256 = b16Sha256({
          sourceAssetId: job.sourceAssetId,
          sourceSha256: job.sourceSha256,
          masterAssetId,
          masterSha256,
          derivativeId,
          derivativeSha256,
          provenanceManifestSha256,
        });

        const derivRecord: B16DerivativeArtifactRecord = Object.freeze({
          derivativeId,
          renderId,
          tenantId: actor.tenantId,
          ownerActorId: job.ownerActorId,
          projectId: job.projectId,
          sourceAssetId: job.sourceAssetId,
          participantIds: job.participantIds,
          profileId,
          spec,
          masterAssetId,
          masterSha256,
          derivativeSha256,
          qrTokenId,
          qrVerificationDigest,
          visibleAiDisclosure: B16_VISIBLE_AI_DISCLOSURE,
          embeddedProvenanceUrn: B16_EMBEDDED_C2PA_GENERATOR,
          provenanceLineageSha256,
          status: "published",
          createdAt: updatedAt,
        });

        const existingDeriv = await tryGetRecord(this.runtime, sys, B16_DERIVATIVES_COLLECTION, derivativeId);
        if (existingDeriv === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B16_DERIVATIVES_COLLECTION,
            id: derivativeId,
            processingPurpose: "age_transformation",
            ownerActorId: job.ownerActorId,
            participantIds: [],
            containsMinor: job.containsMinor,
            data: derivRecord as unknown as JsonObject,
            idempotencyKey: `b16-deriv:${derivativeId}`,
          });
        }
        derivatives.push(derivRecord);
        derivativeIds.push(derivativeId);
      }

      jobEnv = (await tryGetRecord(this.runtime, sys, B16_RENDER_JOBS_COLLECTION, renderId))!;
      job = jobEnv.data as unknown as B16RenderJobRecord;
      const publishedJob: B16RenderJobRecord = Object.freeze({
        ...job,
        stageCheckpoints: Object.freeze(checkpoints),
        status: "published",
        published: true,
        masterAsset,
        derivativeIds: Object.freeze(derivativeIds),
        updatedAt,
      });

      await this.runtime.updateRecord(sys, {
        collection: B16_RENDER_JOBS_COLLECTION,
        id: renderId,
        expectedVersion: jobEnv.version,
        ownerActorId: job.ownerActorId,
        participantIds: [],
        containsMinor: job.containsMinor,
        data: publishedJob as unknown as JsonObject,
        idempotencyKey: `b16-job-publish:${renderId}:${jobEnv.version}`,
      });

      await this.runtime.appendAudit(sys, {
        action: "media.b16.render_job_published",
        resourceType: "b16_render_job",
        resourceId: renderId,
        details: {
          workerId,
          masterAssetId,
          masterSha256,
          derivativeIds,
          executedStages,
          skippedCompletedStages,
          continuityState: job.renderGraph.continuitySummary.overallState,
        },
      });

      return Object.freeze({
        job: publishedJob,
        derivatives: Object.freeze(derivatives),
        executedStages: Object.freeze(executedStages),
        skippedCompletedStages: Object.freeze(skippedCompletedStages),
      });
    },
    async (replayedExecution) => {
      await this.verifyLiveJobAndLicenses(sys, replayedExecution.job, this.clock(), true);
    });
  }

  /**
   * Read projection enforcing live B05 deletion cascade and live B04 (`age_transformation` + `voice_cloning`)
   * revocation cascade: if consent is withdrawn or source asset is deleted, master & derivatives are never returned!
   */
  async getRenderJobProjection(
    actor: ActorContext,
    renderIdValue: string,
  ): Promise<{
    readonly job: B16RenderJobRecord;
    readonly derivatives: readonly B16DerivativeArtifactRecord[];
  }> {
    assertAgeTransformationPurpose(actor);
    const renderId = requireIdentifier(renderIdValue, "renderId", 120);
    const sys = b16SystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B16_RENDER_JOBS_COLLECTION, renderId);
    if (env === undefined || (env.data as unknown as B16RenderJobRecord).status === "aborted") {
      throw new DomainError("RESOURCE_NOT_FOUND", `B16 render job '${renderId}' was not found`);
    }
    const job = env.data as unknown as B16RenderJobRecord;
    assertJobReaderAuthority(actor, job.ownerActorId);

    // Enforce live B05 deletion, live B04 consent (including voice_cloning withdrawal cascade!), AND live license expiry/revocation (B16-P1-01)!
    await this.verifyLiveJobAndLicenses(sys, job, this.clock(), false);

    const derivatives = job.published ? await this.loadDerivatives(sys, job.derivativeIds) : Object.freeze([]);
    return Object.freeze({ job, derivatives });
  }

  async getDerivativeArtifact(
    actor: ActorContext,
    renderIdValue: string,
    profileIdValue: string,
  ): Promise<B16DerivativeArtifactRecord> {
    if (
      typeof profileIdValue !== "string" ||
      !(B16_DERIVATIVE_PROFILES as readonly string[]).includes(profileIdValue)
    ) {
      throw new DomainError("VALIDATION_FAILED", `Unsupported B16 derivative profile '${String(profileIdValue)}'`);
    }
    const projection = await this.getRenderJobProjection(actor, renderIdValue);
    if (!projection.job.published) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B16 render job '${projection.job.renderId}' has not completed all stages and has no published derivatives`,
      );
    }
    const match = projection.derivatives.find((d) => d.profileId === profileIdValue);
    if (match === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Derivative profile '${profileIdValue}' was not requested on render job '${projection.job.renderId}'`,
      );
    }
    return match;
  }

  async verifyPrintQrCard(
    actor: ActorContext,
    qrTokenIdValue: string,
  ): Promise<Readonly<Record<string, unknown>>> {
    assertAgeTransformationPurpose(actor);
    const qrTokenId = requireIdentifier(qrTokenIdValue, "qrTokenId", 120);
    const sys = b16SystemActor(actor.tenantId, actor.requestId);
    const qrEnv = await tryGetRecord(this.runtime, sys, B16_QR_TOKENS_COLLECTION, qrTokenId);
    if (qrEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B16 print QR token '${qrTokenId}' was not found`);
    }
    const qr = qrEnv.data;
    const ownerActorId = String(qr.ownerActorId);
    assertJobReaderAuthority(actor, ownerActorId);

    const renderId = String(qr.renderId);
    const projection = await this.getRenderJobProjection(actor, renderId);
    const qrDerivative = projection.derivatives.find((d) => d.profileId === "print_qr_card");
    if (qrDerivative === undefined || qrDerivative.qrTokenId !== qrTokenId) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Print QR derivative for token '${qrTokenId}' is not active`);
    }

    return Object.freeze({
      verified: true,
      qrTokenId,
      renderId,
      derivativeId: qrDerivative.derivativeId,
      masterAssetId: qrDerivative.masterAssetId,
      masterSha256: qrDerivative.masterSha256,
      derivativeSha256: qrDerivative.derivativeSha256,
      qrVerificationDigest: qrDerivative.qrVerificationDigest,
      provenanceLineageSha256: qrDerivative.provenanceLineageSha256,
      visibleAiDisclosure: qrDerivative.visibleAiDisclosure,
      embeddedProvenanceUrn: qrDerivative.embeddedProvenanceUrn,
      illustrativeNonPredictive: true,
    });
  }

  private async loadDerivatives(
    sys: ActorContext,
    derivativeIds: readonly string[],
  ): Promise<readonly B16DerivativeArtifactRecord[]> {
    const list: B16DerivativeArtifactRecord[] = [];
    for (const id of derivativeIds) {
      const env = await tryGetRecord(this.runtime, sys, B16_DERIVATIVES_COLLECTION, id);
      if (env !== undefined) {
        const rec = env.data as unknown as B16DerivativeArtifactRecord;
        if (rec.status === "published") {
          list.push(rec);
        }
      }
    }
    return Object.freeze(list);
  }
}

function buildInitialStageCheckpoints(
  renderId: string,
  graphSha256: string,
  manifestSha256: string,
  profiles: readonly B16DerivativeProfileId[],
): Readonly<Record<B16PipelineStage, B16StageCheckpoint>> {
  const mk = (stage: B16PipelineStage, extra: unknown): B16StageCheckpoint =>
    Object.freeze({
      stage,
      status: "pending",
      attempts: 0,
      stageInputSha256: b16Sha256({ renderId, stage, extra }),
      artifactRefId: null,
      artifactSha256: null,
      lastErrorCode: null,
      lastErrorMessage: null,
      completedAt: null,
    });

  return Object.freeze({
    transcode: mk("transcode", { graphSha256 }),
    captions: mk("captions", { manifestSha256 }),
    audio_mix: mk("audio_mix", { graphSha256, manifestSha256 }),
    mux_package: mk("mux_package", { graphSha256, manifestSha256, profiles }),
  });
}
