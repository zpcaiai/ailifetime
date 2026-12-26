import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MAX_STEP_UP_TTL_MS,
  hasPermission,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_REPORT_REASONS,
  B17_RISK_CIRCUITS_COLLECTION,
  B17_SIGNING_KEYS_COLLECTION,
  type B17ReportReason,
  type B17WorkCertificateRecord,
} from "./b17-safety-provenance-service.js";
import { GENERATION_JOBS_COLLECTION } from "./generation-job-api.js";
import {
  B10_REVOCATION_SLO_SECONDS,
  B10_SHARE_EVENT_TYPES,
  B10_STATUTORY_SERVICE_PROVIDER_ID,
  B10_STATUTORY_SERVICE_PROVIDER_NAME,
  assertB10ClosedObjectKeys,
  assertB10PublicSharePayloadMinimized,
  assertB10SafePublicText,
  b10CanonicalJson,
  b10Sha256,
  buildB10ExportArtifactBundle,
  buildB10PublicShareCrawlerCard,
  evaluateB10ExportEntitlement,
  evaluateB10ShareVisibilityAndCrawlerPolicy,
  hashB10SharePasscode,
  mintB10ShareToken,
  parseB10PlanTier,
  parseB10PolicyVersion,
  parseB10PublicTokenEnvelope,
  projectB10SafePublicShareView,
  requireB10IdempotencyKey,
  requireB10Identifier,
  verifyB10ArtifactProvenanceAndImplicitWatermark,
  verifyB10SharePasscode,
  verifyB10ShareTokenMac,
  type B10ArtifactVerificationResult,
  type B10ContainerMetadata,
  type B10ExportArtifactBundle,
  type B10PlanTier,
  type B10PolicyVersion,
  type B10PublicShareCrawlerCard,
  type B10SafePublicShareView,
  type B10ShareEventType,
  type B10ShareVisibilityAndCrawlerDecision,
} from "./b10-export-share-engine.js";

export const B10_TENANT_SECRETS_COLLECTION = "sharing.b10-tenant-secrets";
export const B10_PLAN_ENTITLEMENTS_COLLECTION = "sharing.b10-plan-entitlements";
export const B10_EXPORTS_COLLECTION = "sharing.b10-exports";
export const B10_SHARES_COLLECTION = "sharing.b10-shares";
export const B10_TOKEN_INDEX_COLLECTION = "sharing.b10-token-index";
export const B10_SHORTCODE_INDEX_COLLECTION = "sharing.b10-shortcode-index";
export const B10_INVALIDATION_RECEIPTS_COLLECTION = "sharing.b10-invalidation-receipts";
export const B10_SHARE_EVENTS_COLLECTION = "sharing.b10-share-events";
export const B10_TOKEN_PROBE_GUARD_COLLECTION = "sharing.b10-token-probe-guard";
export const B10_ACTIONS_COLLECTION = "sharing.b10-actions";

const MEDIA_INTAKE_COLLECTION = "media.intake-results";
const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";
const LEGACY_GENERATION_JOBS_COLLECTION = "generation.jobs";

export const ALLOWED_B10_PURPOSES = new Set([
  "sharing",
  "age_transformation",
  "product_operation",
  "safety_moderation",
  "compliance_audit",
  "privacy_rights",
  "finance_operations",
]);

const SUBJECT_OWNER_ROLES = new Set([
  "consumer",
  "guardian",
  "household_admin",
  "studio_operator",
  "partner_employee",
  "partner_admin",
]);

const PRIVILEGED_READER_ROLES = new Set([
  "platform_admin",
  "moderator",
  "privacy_officer",
  "auditor",
  "support_agent",
]);

const TOKEN_PROBE_WINDOW_MS = 10 * 60 * 1_000;
const MAX_FAILED_TOKEN_PROBES_PER_WINDOW = 5;
const SIGNED_MEDIA_URL_TTL_MS = 5 * 60 * 1_000;
const MAX_CAS_RETRIES = 6;

interface B10TenantSecretMaterial {
  readonly tenantId: string;
  readonly watermarkSecretHex: string;
  readonly tokenPepperHex: string;
  readonly mediaSigningSecretHex: string;
  readonly createdAt: string;
}

export interface B10PlanEntitlementRecord {
  readonly subjectOwnerActorId: string;
  readonly tenantId: string;
  readonly planTier: B10PlanTier;
  readonly expiresAt: string | null;
  readonly updatedByActorId: string;
  readonly updatedAt: string;
}

export interface B10ExportPackageRecord {
  readonly exportId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly workId: string;
  readonly generationJobId: string;
  readonly sourceAssetId: string;
  readonly participantIds: readonly string[];
  readonly containsMinor: boolean;
  readonly memorialAiReconstruction: boolean;
  readonly targetAges: readonly number[];
  readonly bundle: B10ExportArtifactBundle;
  readonly status: "active" | "revoked";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export type B10ShareLifecycleStatus =
  | "active"
  | "revoked"
  | "suspended_reported";

export interface B10ShareOwnerRecord {
  readonly shareId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly exportId: string;
  readonly workId: string;
  readonly generationJobId: string;
  readonly sourceAssetId: string;
  readonly displayTitle: string;
  readonly targetAges: readonly number[];
  readonly policy: B10ShareVisibilityAndCrawlerDecision;
  readonly shortCode: string;
  readonly status: B10ShareLifecycleStatus;
  readonly openCount: number;
  readonly saveCount: number;
  readonly conversionCount: number;
  readonly reportCount: number;
  readonly activeReportIds: readonly string[];
  readonly latestInvalidationReceiptId: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly revokedAt: string | null;
}

interface StoredB10ShareRecord extends B10ShareOwnerRecord {
  readonly participantIds: readonly string[];
  readonly tokenLookupId: string;
  readonly tokenMacHex: string;
  readonly shortCodeLookupId: string;
  readonly passcodeSaltHex: string | null;
  readonly passcodeHashHex: string | null;
}

export interface B10InvalidationReceiptRecord {
  readonly receiptId: string;
  readonly tenantId: string;
  readonly shareId: string;
  readonly exportId: string;
  readonly workId: string;
  readonly trigger: "owner_revoked" | "admin_revoked" | "safety_report_suspended";
  readonly cdnCacheTagsPurged: readonly string[];
  readonly shortLinkInvalidated: string;
  readonly embedFrameDisabled: true;
  readonly signedMediaTokensRevokedFromVersion: number;
  readonly targetSloSeconds: number;
  readonly invalidationLatencyMs: number;
  readonly invalidatedWithinSlo: boolean;
  readonly issuedAt: string;
}

export interface B10PublicInvalidationReceiptSummary {
  readonly receiptId: string;
  readonly trigger: "safety_report_suspended";
  readonly embedFrameDisabled: true;
  readonly targetSloSeconds: number;
  readonly invalidationLatencyMs: number;
  readonly invalidatedWithinSlo: boolean;
  readonly issuedAt: string;
}

export interface B10PublicShareEventSummary {
  readonly eventId: string;
  readonly publicShareViewId: string;
  readonly eventType: "open" | "save" | "conversion";
  readonly channel: string;
  readonly occurredAt: string;
}

export interface B10ShareEventRecord {
  readonly eventId: string;
  readonly tenantId: string;
  readonly shareId: string;
  readonly workId: string;
  readonly eventType: B10ShareEventType;
  readonly viewerFingerprintSha256: string;
  readonly channel: string;
  readonly occurredAt: string;
}

function asPlainObject(raw: unknown, label: string): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return raw as Record<string, unknown>;
}

function hasAnyRole(actor: ActorContext, roles: ReadonlySet<string>): boolean {
  return actor.roles.some((r) => roles.has(r));
}

function isServiceAccount(actor: ActorContext): boolean {
  return actor.identityKind === "service_account" || actor.roles.includes("service_account");
}

function assertAllowedB10Purpose(actor: ActorContext): void {
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests are not permitted to access B10 export and sharing operations",
    );
  }
  if (!ALLOWED_B10_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted for B10 export and sharing operations`,
    );
  }
}

function assertFreshHumanStepUp(actor: ActorContext, now: Date, operationLabel: string): void {
  if (isServiceAccount(actor)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${operationLabel} requires a human step-up operator, not a service_account`,
    );
  }
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires step-up authentication`);
  }
  const nowMs = now.getTime();
  let verifiedTemporalBound = false;
  if (actor.stepUpExpiresAt !== undefined) {
    const expMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs || expMs - nowMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up token has expired or exceeds max TTL`);
    }
    verifiedTemporalBound = true;
  }
  const maybeIssuedAt = (actor as unknown as { readonly stepUpIssuedAt?: string }).stepUpIssuedAt;
  if (maybeIssuedAt !== undefined) {
    const issuedMs = Date.parse(maybeIssuedAt);
    if (!Number.isFinite(issuedMs) || issuedMs > nowMs + 5_000 || nowMs - issuedMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up session is stale`);
    }
    verifiedTemporalBound = true;
  }
  if (!verifiedTemporalBound) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires stepUpExpiresAt within 15m TTL`);
  }
}

function systemActor(tenantId: string, requestId = `b10-sys-${randomUUID()}`): ActorContext {
  return {
    actorId: "b10-export-share-authority",
    tenantId,
    roles: ["service_account"],
    guardianVerified: true,
    permissions: ["*", "consent:read:any"],
    purpose: "sharing",
    requestId,
    identityKind: "service_account",
  };
}

async function tryGetRecord<T extends JsonObject = JsonObject>(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope<T> | undefined> {
  try {
    const rec = await runtime.getRecord<T>(actor, collection, id);
    if (rec.deletedAt !== null) return undefined;
    return rec;
  } catch (err) {
    if (err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND") {
      return undefined;
    }
    throw err;
  }
}

function projectShareForOwner(stored: StoredB10ShareRecord): B10ShareOwnerRecord {
  return Object.freeze({
    shareId: stored.shareId,
    tenantId: stored.tenantId,
    ownerActorId: stored.ownerActorId,
    exportId: stored.exportId,
    workId: stored.workId,
    generationJobId: stored.generationJobId,
    sourceAssetId: stored.sourceAssetId,
    displayTitle: stored.displayTitle,
    targetAges: stored.targetAges,
    policy: stored.policy,
    shortCode: stored.shortCode,
    status: stored.status,
    openCount: stored.openCount,
    saveCount: stored.saveCount,
    conversionCount: stored.conversionCount,
    reportCount: stored.reportCount,
    activeReportIds: stored.activeReportIds,
    latestInvalidationReceiptId: stored.latestInvalidationReceiptId,
    createdAt: stored.createdAt,
    updatedAt: stored.updatedAt,
    revokedAt: stored.revokedAt,
  });
}

export class B10ExportShareService {
  private readonly clock: () => Date;

  constructor(
    private readonly runtime: LifeTimeMachineRuntimePort,
    options: { readonly now?: () => Date } = {},
  ) {
    this.clock = options.now ?? (() => this.runtime.currentTime());
  }

  private resolveRequiredSubjectOwner(
    actor: ActorContext,
    explicitSubjectOwnerRaw: unknown,
  ): string {
    if (isServiceAccount(actor)) {
      if (explicitSubjectOwnerRaw === undefined) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "service_account callers must provide explicit subjectOwnerActorId",
        );
      }
      return requireB10Identifier(explicitSubjectOwnerRaw, "subjectOwnerActorId");
    }
    if (!hasAnyRole(actor, SUBJECT_OWNER_ROLES)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Human administrators and non-owner roles cannot create exports or publish shares on behalf of customer accounts",
      );
    }
    if (explicitSubjectOwnerRaw !== undefined) {
      const requested = requireB10Identifier(explicitSubjectOwnerRaw, "subjectOwnerActorId");
      if (requested !== actor.actorId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Subject callers cannot create exports or publish shares on behalf of another subjectOwnerActorId",
        );
      }
      return requested;
    }
    return actor.actorId;
  }

  private async ensureTenantSecrets(sys: ActorContext, nowIso: string): Promise<B10TenantSecretMaterial> {
    const id = `b10-secrets:${sys.tenantId}`;
    const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B10_TENANT_SECRETS_COLLECTION, id);
    if (existing !== undefined) {
      return existing.data as unknown as B10TenantSecretMaterial;
    }
    const fresh: B10TenantSecretMaterial = {
      tenantId: sys.tenantId,
      watermarkSecretHex: randomBytes(32).toString("hex"),
      tokenPepperHex: randomBytes(32).toString("hex"),
      mediaSigningSecretHex: randomBytes(32).toString("hex"),
      createdAt: nowIso,
    };
    try {
      const created = await this.runtime.createRecord(sys, {
        collection: B10_TENANT_SECRETS_COLLECTION,
        id,
        processingPurpose: "sharing",
        ownerActorId: null,
        participantIds: [],
        data: fresh as unknown as JsonObject,
        idempotencyKey: `b10-init-secrets:${sys.tenantId}`,
      });
      return created.value.data as unknown as B10TenantSecretMaterial;
    } catch (err) {
      if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
        const raced = await tryGetRecord<JsonObject>(this.runtime, sys, B10_TENANT_SECRETS_COLLECTION, id);
        if (raced !== undefined) {
          return raced.data as unknown as B10TenantSecretMaterial;
        }
      }
      throw err;
    }
  }

  private async runIdempotentAction<T>(
    actor: ActorContext,
    operation: string,
    idempotencyKeyValue: unknown,
    requestPayloadForFingerprint: unknown,
    executeFn: () => Promise<T>,
  ): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idempotencyKey = requireB10IdempotencyKey(idempotencyKeyValue);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const actionId = b10Sha256(`b10-action:${actor.tenantId}:${actor.actorId}:${idempotencyKey}`);
    const fingerprint = b10Sha256(
      b10CanonicalJson({
        operation,
        actorId: actor.actorId,
        payload: requestPayloadForFingerprint,
      }),
    );

    for (let attempt = 0; attempt < 8; attempt += 1) {
      const claimNonce = randomUUID();
      const nowIso = this.clock().toISOString();
      const existing = await tryGetRecord<JsonObject>(this.runtime, sys, B10_ACTIONS_COLLECTION, actionId);

      if (existing === undefined) {
        try {
          const created = await this.runtime.createRecord(sys, {
            collection: B10_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "sharing",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: {
              actionId,
              operation,
              actorId: actor.actorId,
              fingerprint,
              status: "in_progress",
              claimNonce,
              startedAt: nowIso,
              updatedAt: nowIso,
            },
            idempotencyKey: `b10-act-claim:${actionId}:${claimNonce}`,
          });
          if (created.replayed || created.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
        } catch (err) {
          if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
            await delay(15);
            continue;
          }
          throw err;
        }
      } else {
        if (existing.data.fingerprint !== fingerprint || existing.data.operation !== operation) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idempotencyKey}' was already used with a different B10 payload or operation`,
          );
        }
        if (existing.data.status === "completed") {
          return { value: existing.data.result as unknown as T, replayed: true };
        }
        if (existing.data.status === "in_progress") {
          const startedMs = Date.parse(String(existing.data.startedAt ?? ""));
          if (Number.isFinite(startedMs) && this.clock().getTime() - startedMs < 15_000) {
            await delay(25);
            continue;
          }
        }
        try {
          const reclaimed = await this.runtime.updateRecord(sys, {
            collection: B10_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            data: {
              ...existing.data,
              status: "in_progress",
              claimNonce,
              startedAt: nowIso,
              updatedAt: nowIso,
            },
            idempotencyKey: `b10-act-reclaim:${actionId}:v${existing.version}:${claimNonce}`,
          });
          if (reclaimed.replayed || reclaimed.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
        } catch (err) {
          if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
            await delay(15);
            continue;
          }
          throw err;
        }
      }

      try {
        const result = await executeFn();
        const cur = await tryGetRecord<JsonObject>(this.runtime, sys, B10_ACTIONS_COLLECTION, actionId);
        if (cur !== undefined && cur.data.claimNonce === claimNonce) {
          await this.runtime.updateRecord(sys, {
            collection: B10_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: cur.version,
            data: {
              ...cur.data,
              status: "completed",
              result: result as unknown as JsonObject,
              completedAt: this.clock().toISOString(),
              updatedAt: this.clock().toISOString(),
            },
            idempotencyKey: `b10-act-done:${actionId}:v${cur.version}:${claimNonce}`,
          });
        }
        return { value: result, replayed: false };
      } catch (execErr) {
        const cur = await tryGetRecord<JsonObject>(this.runtime, sys, B10_ACTIONS_COLLECTION, actionId);
        if (cur !== undefined && cur.data.claimNonce === claimNonce) {
          try {
            await this.runtime.updateRecord(sys, {
              collection: B10_ACTIONS_COLLECTION,
              id: actionId,
              expectedVersion: cur.version,
              data: {
                ...cur.data,
                status: "failed_rolled_back",
                failedAt: this.clock().toISOString(),
                updatedAt: this.clock().toISOString(),
              },
              idempotencyKey: `b10-act-fail:${actionId}:v${cur.version}:${claimNonce}`,
            });
          } catch {
            // Preserve original domain error
          }
        }
        throw execErr;
      }
    }

    throw new DomainError("VERSION_CONFLICT", "Concurrent B10 idempotent action contention; retry request", {
      retryable: true,
    });
  }

  private async isB17CircuitTripped(
    sys: ActorContext,
    scopeKind: "model" | "template" | "channel",
    scopeValue: string,
  ): Promise<boolean> {
    const id = `${scopeKind}:${scopeValue}`;
    const env = await tryGetRecord<JsonObject>(this.runtime, sys, B17_RISK_CIRCUITS_COLLECTION, id);
    if (env === undefined) return false;
    return env.data.status !== "closed";
  }

  private async loadB17SigningPublicKey(sys: ActorContext, keyId: string): Promise<string> {
    const rec = await tryGetRecord<JsonObject>(this.runtime, sys, B17_SIGNING_KEYS_COLLECTION, keyId);
    if (rec === undefined || typeof rec.data.publicKeyPem !== "string") {
      throw new DomainError(
        "EVIDENCE_TRUST_KEY_NOT_FOUND",
        `B17 provenance signing key '${keyId}' was not found in durable store`,
      );
    }
    return rec.data.publicKeyPem;
  }

  private async resolveVerifiedPlanTier(
    sys: ActorContext,
    subjectOwnerActorId: string,
    now: Date,
  ): Promise<B10PlanTier> {
    const rec = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B10_PLAN_ENTITLEMENTS_COLLECTION,
      subjectOwnerActorId,
    );
    if (rec === undefined) {
      return "free";
    }
    const ent = rec.data as unknown as B10PlanEntitlementRecord;
    if (ent.expiresAt !== null) {
      const expMs = Date.parse(ent.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= now.getTime()) {
        return "free";
      }
    }
    return parseB10PlanTier(ent.planTier);
  }

  private async verifyLiveUpstreamWorkAndConsents(input: {
    readonly sys: ActorContext;
    readonly expectedOwnerActorId: string;
    readonly workId: string;
    readonly generationJobId: string;
    readonly now: Date;
    readonly requireSharingConsent: boolean;
    readonly sharingCheckAt?: Date;
  }): Promise<{
    readonly cert: B17WorkCertificateRecord;
    readonly b17PublicKeyPem: string;
    readonly targetAges: readonly number[];
    readonly earliestConsentExpiresAt: string | null;
  }> {
    const certEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      input.sys,
      B17_CERTIFICATES_COLLECTION,
      input.workId,
    );
    if (certEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Certified B17 work '${input.workId}' was not found`);
    }
    const cert = certEnv.data as unknown as B17WorkCertificateRecord;

    // Anti-oracle ownership check FIRST (before takedown, deletion, or consent checks!)
    if (cert.ownerActorId !== input.expectedOwnerActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller is not authorized to access this subject's certified work",
        { details: { catalogCode: "WORK_OWNERSHIP_FORBIDDEN" } },
      );
    }

    // Negative Case 2: Reported / temporarily taken down / permanently deleted works fail closed!
    if (cert.lifecycleStatus !== "certified_active") {
      throw new DomainError(
        "EVIDENCE_REVOKED",
        `Work '${input.workId}' is '${cert.lifecycleStatus}' and cannot be exported or shared`,
        { httpStatus: 410, details: { catalogCode: "WORK_REPORTED_OR_TAKEN_DOWN", lifecycleStatus: cert.lifecycleStatus } },
      );
    }

    // Check live B17 risk circuits across model, template, channel
    for (const [kind, val] of [
      ["model", cert.modelVersion],
      ["template", cert.templateId],
      ["channel", cert.channel],
    ] as const) {
      if (await this.isB17CircuitTripped(input.sys, kind, val)) {
        throw new DomainError(
          "DEPENDENCY_UNAVAILABLE",
          `B17 safety risk circuit '${kind}:${val}' is tripped; export and sharing are suspended`,
          { httpStatus: 503, details: { catalogCode: "B17_SAFETY_CIRCUIT_OPEN" } },
        );
      }
    }

    // Verify B09 generation job is ready and owned by the exact same subject
    let targetAges: number[] = [];
    const workflowEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      input.sys,
      GENERATION_JOBS_COLLECTION,
      input.generationJobId,
    );
    if (workflowEnv !== undefined) {
      const storedJob = (workflowEnv.data.job ?? workflowEnv.data) as Record<string, unknown>;
      if (storedJob.ownerActorId !== input.expectedOwnerActorId) {
        throw new DomainError("AUTH_FORBIDDEN", "Generation job ownership mismatch");
      }
      if (storedJob.state !== "ready") {
        throw new DomainError(
          "VERSION_CONFLICT",
          `Generation job '${input.generationJobId}' must be in 'ready' state before export (current: '${String(storedJob.state)}')`,
        );
      }
      if (storedJob.sourceAssetId !== cert.sourceAssetId) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "Generation job sourceAssetId does not match B17 work certificate sourceAssetId",
        );
      }
      if (Array.isArray(storedJob.nodes)) {
        targetAges = storedJob.nodes
          .filter(
            (n): n is Record<string, unknown> =>
              n !== null &&
              typeof n === "object" &&
              (n as Record<string, unknown>).status === "completed" &&
              typeof (n as Record<string, unknown>).targetAge === "number",
          )
          .map((n) => Number(n.targetAge));
      }
    } else {
      const legacyJobEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        input.sys,
        LEGACY_GENERATION_JOBS_COLLECTION,
        input.generationJobId,
      );
      if (legacyJobEnv === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Upstream B09 generation job '${input.generationJobId}' was not found`,
        );
      }
      if (legacyJobEnv.ownerActorId !== input.expectedOwnerActorId) {
        throw new DomainError("AUTH_FORBIDDEN", "Generation job ownership mismatch");
      }
      const st = legacyJobEnv.data.state ?? legacyJobEnv.data.toState;
      if (st !== "ready") {
        throw new DomainError(
          "VERSION_CONFLICT",
          `Generation job '${input.generationJobId}' must be 'ready' before export (current: '${String(st)}')`,
        );
      }
      if (
        typeof legacyJobEnv.data.sourceAssetId === "string" &&
        legacyJobEnv.data.sourceAssetId !== cert.sourceAssetId
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "Generation job sourceAssetId does not match B17 work certificate sourceAssetId",
        );
      }
    }
    if (targetAges.length === 0) {
      targetAges = [20, 50, 80];
    }

    // Verify B07 media intake ownership & clean state BEFORE B05 deletion / B04 consent checks
    const intakeEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      input.sys,
      MEDIA_INTAKE_COLLECTION,
      cert.sourceAssetId,
    );
    if (intakeEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Source intake '${cert.sourceAssetId}' was not found`);
    }
    if (intakeEnv.ownerActorId !== input.expectedOwnerActorId) {
      throw new DomainError("AUTH_FORBIDDEN", "Source media intake ownership mismatch");
    }
    if (intakeEnv.data.malwareState !== "clean") {
      throw new DomainError("VALIDATION_FAILED", "Source media intake is not clean");
    }

    // Verify absence of B05 deletion receipt
    const deletionEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      input.sys,
      MEDIA_DELETION_RECEIPTS_COLLECTION,
      cert.sourceAssetId,
    );
    if (deletionEnv !== undefined) {
      throw new DomainError(
        "EVIDENCE_EXPIRED",
        `Source media '${cert.sourceAssetId}' has been erased under B05; exports and shares are revoked`,
        { httpStatus: 410, details: { catalogCode: "SOURCE_MEDIA_DELETED" } },
      );
    }

    // Verify live B04 consents for every participant
    let earliestExpMs: number | null = null;
    const transformConsents = await this.runtime.requireConsent(input.sys, {
      participantIds: cert.participantIds,
      purpose: "age_transformation",
      scope: { resource: `media.asset:${cert.sourceAssetId}`, action: "transform" },
      at: input.now.toISOString(),
    });
    for (const c of transformConsents) {
      if (c.expiresAt !== null) {
        const expMs = Date.parse(c.expiresAt);
        if (Number.isFinite(expMs)) {
          earliestExpMs = earliestExpMs === null ? expMs : Math.min(earliestExpMs, expMs);
        }
      }
    }

    if (input.requireSharingConsent) {
      const requireSharingAt = async (atIso: string) => {
        try {
          return await this.runtime.requireConsent(input.sys, {
            participantIds: cert.participantIds,
            purpose: "sharing",
            scope: { resource: `work:${input.workId}`, action: "share" },
            at: atIso,
          });
        } catch (err) {
          if (err instanceof DomainError && err.code === "CONSENT_REQUIRED") {
            return this.runtime.requireConsent(input.sys, {
              participantIds: cert.participantIds,
              purpose: "sharing",
              scope: { resource: `media.asset:${cert.sourceAssetId}`, action: "share" },
              at: atIso,
            });
          }
          throw err;
        }
      };

      const shareConsentsNow = await requireSharingAt(input.now.toISOString());
      if (input.sharingCheckAt !== undefined) {
        await requireSharingAt(input.sharingCheckAt.toISOString());
      }
      for (const c of shareConsentsNow) {
        if (c.expiresAt !== null) {
          const expMs = Date.parse(c.expiresAt);
          if (Number.isFinite(expMs)) {
            earliestExpMs = earliestExpMs === null ? expMs : Math.min(earliestExpMs, expMs);
          }
        }
      }
    }

    const b17PublicKeyPem = await this.loadB17SigningPublicKey(
      input.sys,
      cert.provenanceManifest.keyId,
    );

    return {
      cert,
      b17PublicKeyPem,
      targetAges: Object.freeze([...new Set(targetAges)].sort((a, b) => a - b)),
      earliestConsentExpiresAt:
        earliestExpMs === null ? null : new Date(earliestExpMs).toISOString(),
    };
  }

  async upsertPlanEntitlement(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B10PlanEntitlementRecord; readonly replayed: boolean }> {
    assertAllowedB10Purpose(actor);
    const now = this.clock();
    const canManage =
      isServiceAccount(actor) ||
      actor.roles.includes("platform_admin") ||
      actor.roles.includes("finance_operator");
    if (!canManage) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Only service_account, platform_admin, or finance_operator may provision B10 plan entitlements",
      );
    }
    if (!isServiceAccount(actor)) {
      assertFreshHumanStepUp(actor, now, "B10 plan entitlement provisioning");
    }

    const obj = asPlainObject(rawBody, "planEntitlementBody");
    assertB10ClosedObjectKeys(
      obj,
      ["subjectOwnerActorId", "planTier", "expiresAt", "caseTicketId", "reason"],
      "planEntitlementBody",
    );
    const subjectOwnerActorId = requireB10Identifier(obj.subjectOwnerActorId, "subjectOwnerActorId");
    const planTier = parseB10PlanTier(obj.planTier);
    let expiresAt: string | null = null;
    if (obj.expiresAt !== undefined && obj.expiresAt !== null) {
      const expMs = typeof obj.expiresAt === "string" ? Date.parse(obj.expiresAt) : NaN;
      if (!Number.isFinite(expMs) || expMs <= now.getTime()) {
        throw new DomainError("VALIDATION_FAILED", "expiresAt must be a future ISO-8601 timestamp");
      }
      expiresAt = new Date(expMs).toISOString();
    }
    let caseTicketId: string | null = null;
    let reason: string | null = null;
    if (!isServiceAccount(actor)) {
      caseTicketId = requireB10Identifier(obj.caseTicketId, "caseTicketId");
      reason = assertB10SafePublicText(obj.reason, "reason", 200);
    } else {
      if (obj.caseTicketId !== undefined) {
        caseTicketId = requireB10Identifier(obj.caseTicketId, "caseTicketId");
      }
      if (obj.reason !== undefined) {
        reason = assertB10SafePublicText(obj.reason, "reason", 200);
      }
    }

    return this.runIdempotentAction(
      actor,
      "b10.upsertPlanEntitlement",
      idempotencyKey,
      { subjectOwnerActorId, planTier, expiresAt, caseTicketId, reason },
      async () => {
        const sys = systemActor(actor.tenantId, actor.requestId);
        const nowIso = this.clock().toISOString();
        const record: B10PlanEntitlementRecord = {
          subjectOwnerActorId,
          tenantId: actor.tenantId,
          planTier,
          expiresAt,
          updatedByActorId: actor.actorId,
          updatedAt: nowIso,
        };
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B10_PLAN_ENTITLEMENTS_COLLECTION,
          subjectOwnerActorId,
        );
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B10_PLAN_ENTITLEMENTS_COLLECTION,
            id: subjectOwnerActorId,
            processingPurpose: "sharing",
            ownerActorId: subjectOwnerActorId,
            participantIds: [],
            data: record as unknown as JsonObject,
            idempotencyKey: `b10-ent-create:${actor.tenantId}:${subjectOwnerActorId}:${b10Sha256(nowIso).slice(0, 12)}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B10_PLAN_ENTITLEMENTS_COLLECTION,
            id: subjectOwnerActorId,
            expectedVersion: existing.version,
            data: record as unknown as JsonObject,
            idempotencyKey: `b10-ent-upd:${actor.tenantId}:${subjectOwnerActorId}:v${existing.version}`,
          });
        }
        await this.runtime.appendAudit(sys, {
          action: "sharing.b10.plan_entitlement_upserted",
          resourceType: B10_PLAN_ENTITLEMENTS_COLLECTION,
          resourceId: subjectOwnerActorId,
          details: {
            actorId: actor.actorId,
            actorRoles: [...actor.roles],
            subjectOwnerActorId,
            planTier,
            expiresAt,
            caseTicketId,
            reason,
          },
        });
        return record;
      },
    );
  }

  async createExportPackage(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B10ExportPackageRecord; readonly replayed: boolean }> {
    assertAllowedB10Purpose(actor);
    const obj = asPlainObject(rawBody, "createExportBody");
    assertB10ClosedObjectKeys(
      obj,
      [
        "exportId",
        "subjectOwnerActorId",
        "workId",
        "generationJobId",
        "policyVersion",
        "requestedPlanTier",
        "format",
        "containerFormat",
        "resolution",
        "gridCellCount",
        "captionLanguage",
        "brandWatermarkMode",
        "requestedTtlSeconds",
        "serviceProviderId",
        "serviceProviderName",
        "overlayRegion",
        "targetAges",
      ],
      "createExportBody",
    );

    const subjectOwnerActorId = this.resolveRequiredSubjectOwner(actor, obj.subjectOwnerActorId);
    const workId = requireB10Identifier(obj.workId, "workId");
    const generationJobId = requireB10Identifier(obj.generationJobId, "generationJobId");
    const exportId =
      obj.exportId === undefined
        ? `b10exp_${randomUUID().replace(/-/g, "")}`
        : requireB10Identifier(obj.exportId, "exportId");
    const policyVersion: B10PolicyVersion = parseB10PolicyVersion(obj.policyVersion);
    if (
      obj.serviceProviderId !== undefined &&
      obj.serviceProviderId !== B10_STATUTORY_SERVICE_PROVIDER_ID
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Statutory serviceProviderId is server-governed and cannot be overridden by callers",
        { details: { catalogCode: "STATUTORY_PROVIDER_IDENTITY_IMMUTABLE" } },
      );
    }
    if (
      obj.serviceProviderName !== undefined &&
      obj.serviceProviderName !== B10_STATUTORY_SERVICE_PROVIDER_NAME
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Statutory serviceProviderName is server-governed and cannot be spoofed by callers",
        { details: { catalogCode: "STATUTORY_PROVIDER_IDENTITY_IMMUTABLE" } },
      );
    }
    const serviceProviderId = B10_STATUTORY_SERVICE_PROVIDER_ID;
    const serviceProviderName = B10_STATUTORY_SERVICE_PROVIDER_NAME;

    return this.runIdempotentAction(
      actor,
      "b10.createExportPackage",
      idempotencyKey,
      {
        exportId: obj.exportId ?? null,
        subjectOwnerActorId,
        workId,
        generationJobId,
        policyVersion,
        requestedPlanTier: obj.requestedPlanTier ?? null,
        format: obj.format,
        containerFormat: obj.containerFormat ?? null,
        resolution: obj.resolution ?? null,
        gridCellCount: obj.gridCellCount ?? null,
        captionLanguage: obj.captionLanguage ?? null,
        brandWatermarkMode: obj.brandWatermarkMode ?? null,
        requestedTtlSeconds: obj.requestedTtlSeconds ?? null,
        serviceProviderId,
        serviceProviderName,
        overlayRegion: obj.overlayRegion ?? null,
        targetAges: obj.targetAges ?? null,
      },
      async () => {
        const now = this.clock();
        const nowIso = now.toISOString();
        const sys = systemActor(actor.tenantId, actor.requestId);
        const existingExport = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B10_EXPORTS_COLLECTION,
          exportId,
        );
        if (existingExport !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Export '${exportId}' already exists`);
        }

        const upstream = await this.verifyLiveUpstreamWorkAndConsents({
          sys,
          expectedOwnerActorId: subjectOwnerActorId,
          workId,
          generationJobId,
          now,
          requireSharingConsent: false,
        });

        let selectedAges = [...upstream.targetAges];
        if (obj.targetAges !== undefined) {
          if (!Array.isArray(obj.targetAges) || obj.targetAges.length === 0 || obj.targetAges.length > 24) {
            throw new DomainError("VALIDATION_FAILED", "targetAges must be a non-empty array of integers 0..100");
          }
          selectedAges = obj.targetAges.map((a) => {
            if (typeof a !== "number" || !Number.isSafeInteger(a) || a < 0 || a > 100) {
              throw new DomainError("VALIDATION_FAILED", "targetAges entries must be integers in 0..100");
            }
            return a;
          });
        }

        const verifiedPlanTier = await this.resolveVerifiedPlanTier(
          sys,
          subjectOwnerActorId,
          now,
        );

        const entitlement = evaluateB10ExportEntitlement({
          policyVersion,
          verifiedPlanTier,
          ...(obj.requestedPlanTier === undefined ? {} : { requestedPlanTier: obj.requestedPlanTier }),
          format: obj.format,
          ...(obj.containerFormat === undefined ? {} : { containerFormat: obj.containerFormat }),
          ...(obj.resolution === undefined ? {} : { resolution: obj.resolution }),
          ...(obj.gridCellCount === undefined ? {} : { gridCellCount: obj.gridCellCount }),
          ...(obj.captionLanguage === undefined ? {} : { captionLanguage: obj.captionLanguage }),
          ...(obj.brandWatermarkMode === undefined ? {} : { brandWatermarkMode: obj.brandWatermarkMode }),
          ...(obj.requestedTtlSeconds === undefined ? {} : { requestedTtlSeconds: obj.requestedTtlSeconds }),
          consentExpiresAt: upstream.earliestConsentExpiresAt,
          nowIso,
        });

        const secrets = await this.ensureTenantSecrets(sys, nowIso);
        const overlayRegion =
          obj.overlayRegion === undefined
            ? "bottom_right_safe_zone"
            : obj.overlayRegion === "bottom_right_safe_zone" || obj.overlayRegion === "bottom_banner_safe_zone"
              ? obj.overlayRegion
              : (() => {
                  throw new DomainError("VALIDATION_FAILED", "Invalid overlayRegion");
                })();

        const bundle = buildB10ExportArtifactBundle({
          tenantId: actor.tenantId,
          tenantWatermarkSecret: secrets.watermarkSecretHex,
          exportId,
          workId,
          entitlement,
          visibleLabelText: upstream.cert.visibleAiLabel,
          memorialAiReconstruction: upstream.cert.memorialAiReconstruction,
          overlayRegion,
          serviceProviderId,
          serviceProviderName,
          traceId: upstream.cert.traceId,
          upstreamOutputSha256: upstream.cert.outputSha256,
          b17Manifest: upstream.cert.provenanceManifest,
          b17PublicKeyPem: upstream.b17PublicKeyPem,
          exportedAtIso: nowIso,
        });

        const record: B10ExportPackageRecord = Object.freeze({
          exportId,
          tenantId: actor.tenantId,
          ownerActorId: subjectOwnerActorId,
          workId,
          generationJobId,
          sourceAssetId: upstream.cert.sourceAssetId,
          participantIds: upstream.cert.participantIds,
          containsMinor: upstream.cert.containsMinor,
          memorialAiReconstruction: upstream.cert.memorialAiReconstruction,
          targetAges: Object.freeze(selectedAges),
          bundle,
          status: "active",
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B10_EXPORTS_COLLECTION,
          id: exportId,
          processingPurpose: "sharing",
          ownerActorId: subjectOwnerActorId,
          participantIds: [],
          containsMinor: upstream.cert.containsMinor,
          data: record as unknown as JsonObject,
          idempotencyKey: `b10-exp-create:${actor.tenantId}:${exportId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "sharing.b10.export_created",
          resourceType: B10_EXPORTS_COLLECTION,
          resourceId: exportId,
          details: {
            actorId: actor.actorId,
            actorRoles: [...actor.roles],
            ownerActorId: subjectOwnerActorId,
            workId,
            format: entitlement.format,
            containerFormat: entitlement.containerFormat,
            resolution: entitlement.resolution,
            planTier: entitlement.planTier,
            containsMinor: upstream.cert.containsMinor,
          },
        });

        return record;
      },
    );
  }

  async getExportPackage(actor: ActorContext, exportIdRaw: unknown): Promise<B10ExportPackageRecord> {
    assertAllowedB10Purpose(actor);
    const exportId = requireB10Identifier(exportIdRaw, "exportId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const rec = await tryGetRecord<JsonObject>(this.runtime, sys, B10_EXPORTS_COLLECTION, exportId);
    if (rec === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Export '${exportId}' was not found`);
    }
    const pkg = rec.data as unknown as B10ExportPackageRecord;
    const isPrivilegedReader =
      hasAnyRole(actor, PRIVILEGED_READER_ROLES) || hasPermission(actor, "record:read:any");
    if (pkg.ownerActorId !== actor.actorId && !isPrivilegedReader) {
      throw new DomainError("AUTH_FORBIDDEN", "Caller is not authorized to read another user's export package");
    }
    return pkg;
  }

  async verifyExportedArtifactMetadata(
    actor: ActorContext,
    rawBody: unknown,
  ): Promise<B10ArtifactVerificationResult> {
    assertAllowedB10Purpose(actor);
    const obj = asPlainObject(rawBody, "verifyMetadataBody");
    assertB10ClosedObjectKeys(
      obj,
      ["exportId", "observedContainerMetadata", "observedImplicitBands"],
      "verifyMetadataBody",
    );
    const exportId = requireB10Identifier(obj.exportId, "exportId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const rec = await tryGetRecord<JsonObject>(this.runtime, sys, B10_EXPORTS_COLLECTION, exportId);
    if (rec === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Export '${exportId}' was not found`);
    }
    const pkg = rec.data as unknown as B10ExportPackageRecord;

    // Anti-oracle ownership gate BEFORE reading B17 certificate or evaluating probe payload!
    const isPrivileged =
      isServiceAccount(actor) ||
      hasAnyRole(actor, PRIVILEGED_READER_ROLES) ||
      hasPermission(actor, "record:read:any");
    if (pkg.ownerActorId !== actor.actorId && !isPrivileged) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller is not authorized to verify another user's export package",
      );
    }

    const certEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B17_CERTIFICATES_COLLECTION,
      pkg.workId,
    );
    if (certEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Certified B17 work '${pkg.workId}' was not found`);
    }
    const cert = certEnv.data as unknown as B17WorkCertificateRecord;
    const b17PublicKeyPem = await this.loadB17SigningPublicKey(sys, cert.provenanceManifest.keyId);
    const secrets = await this.ensureTenantSecrets(sys, this.clock().toISOString());

    const observedContainer =
      obj.observedContainerMetadata === undefined || obj.observedContainerMetadata === null
        ? null
        : (asPlainObject(
            obj.observedContainerMetadata,
            "observedContainerMetadata",
          ) as Partial<B10ContainerMetadata>);

    let observedBands: readonly (string | null)[] | null = null;
    if (obj.observedImplicitBands !== undefined && obj.observedImplicitBands !== null) {
      if (!Array.isArray(obj.observedImplicitBands) || obj.observedImplicitBands.length > 16) {
        throw new DomainError("VALIDATION_FAILED", "observedImplicitBands must be an array of band digests or null");
      }
      observedBands = obj.observedImplicitBands.map((entry, idx) => {
        if (entry === null) return null;
        if (typeof entry !== "string" || entry.length > 128) {
          throw new DomainError("VALIDATION_FAILED", `observedImplicitBands[${idx}] must be a hex string or null`);
        }
        return entry;
      });
    }

    return verifyB10ArtifactProvenanceAndImplicitWatermark({
      expectedBundle: pkg.bundle,
      expectedB17Manifest: cert.provenanceManifest,
      b17PublicKeyPem,
      expectedTenantId: actor.tenantId,
      tenantWatermarkSecret: secrets.watermarkSecretHex,
      observedContainerMetadata: observedContainer,
      observedImplicitBands: observedBands,
    });
  }

  async createShareLink(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly share: B10ShareOwnerRecord;
      readonly shareToken: string;
      readonly shortLinkPath: string;
      readonly publicSharePath: string;
    };
    readonly replayed: boolean;
  }> {
    assertAllowedB10Purpose(actor);
    const obj = asPlainObject(rawBody, "createShareBody");
    assertB10ClosedObjectKeys(
      obj,
      [
        "shareId",
        "subjectOwnerActorId",
        "exportId",
        "displayTitle",
        "policyVersion",
        "visibility",
        "explicitVisibilityConfirmed",
        "accessMode",
        "passcode",
        "allowedActorIds",
        "maxViews",
        "requestedTtlSeconds",
        "sensitiveScene",
        "allowCrawlerIndexing",
        "enableSocialCardPreview",
      ],
      "createShareBody",
    );

    const subjectOwnerActorId = this.resolveRequiredSubjectOwner(actor, obj.subjectOwnerActorId);
    const exportId = requireB10Identifier(obj.exportId, "exportId");
    const displayTitle = assertB10SafePublicText(obj.displayTitle, "displayTitle", 120);
    const shareId =
      obj.shareId === undefined
        ? `b10shr_${randomUUID().replace(/-/g, "")}`
        : requireB10Identifier(obj.shareId, "shareId");
    const policyVersion = parseB10PolicyVersion(obj.policyVersion);

    let passcodeDigest: { readonly passcodeSaltHex: string; readonly passcodeHashHex: string } | null = null;
    if (obj.accessMode === "passcode_protected") {
      if (typeof obj.passcode !== "string") {
        throw new DomainError("VALIDATION_FAILED", "passcode is required when accessMode is 'passcode_protected'");
      }
      passcodeDigest = hashB10SharePasscode(obj.passcode);
    } else if (obj.passcode !== undefined) {
      throw new DomainError("VALIDATION_FAILED", "passcode is only valid when accessMode is 'passcode_protected'");
    }

    return this.runIdempotentAction(
      actor,
      "b10.createShareLink",
      idempotencyKey,
      {
        shareId: obj.shareId ?? null,
        subjectOwnerActorId,
        exportId,
        displayTitle,
        policyVersion,
        visibility: obj.visibility ?? "private",
        explicitVisibilityConfirmed: obj.explicitVisibilityConfirmed ?? false,
        accessMode: obj.accessMode ?? null,
        hasPasscode: passcodeDigest !== null,
        allowedActorIds: obj.allowedActorIds ?? null,
        maxViews: obj.maxViews ?? null,
        requestedTtlSeconds: obj.requestedTtlSeconds ?? null,
        sensitiveScene: obj.sensitiveScene ?? false,
        allowCrawlerIndexing: obj.allowCrawlerIndexing ?? false,
        enableSocialCardPreview: obj.enableSocialCardPreview ?? true,
      },
      async () => {
        const now = this.clock();
        const nowIso = now.toISOString();
        const sys = systemActor(actor.tenantId, actor.requestId);

        const exportEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B10_EXPORTS_COLLECTION,
          exportId,
        );
        if (exportEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Export '${exportId}' was not found`);
        }
        const pkg = exportEnv.data as unknown as B10ExportPackageRecord;
        if (pkg.ownerActorId !== subjectOwnerActorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Caller is not authorized to share another user's export");
        }
        if (pkg.status !== "active" || Date.parse(pkg.bundle.entitlement.expiresAt) <= now.getTime()) {
          throw new DomainError("EVIDENCE_EXPIRED", `Export '${exportId}' is revoked or expired`, {
            httpStatus: 410,
          });
        }

        const existingShare = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B10_SHARES_COLLECTION,
          shareId,
        );
        if (existingShare !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Share '${shareId}' already exists`);
        }

        const requestedVisibility = obj.visibility === undefined ? "private" : obj.visibility;
        const requestedAccessMode =
          obj.accessMode === undefined
            ? requestedVisibility === "private"
              ? "owner_only"
              : "anyone_with_link"
            : obj.accessMode;
        const requireSharingConsent =
          requestedVisibility !== "private" || requestedAccessMode !== "owner_only";

        // Preliminary live upstream check at `now`
        const upstream = await this.verifyLiveUpstreamWorkAndConsents({
          sys,
          expectedOwnerActorId: subjectOwnerActorId,
          workId: pkg.workId,
          generationJobId: pkg.generationJobId,
          now,
          requireSharingConsent,
        });

        const verifiedPlanTier = await this.resolveVerifiedPlanTier(
          sys,
          subjectOwnerActorId,
          now,
        );

        const guardianVerified =
          actor.guardianVerified === true ||
          actor.roles.includes("guardian") ||
          (isServiceAccount(actor) && pkg.containsMinor);

        const policy = evaluateB10ShareVisibilityAndCrawlerPolicy({
          policyVersion,
          verifiedPlanTier,
          ...(obj.visibility === undefined ? {} : { visibility: obj.visibility }),
          ...(obj.explicitVisibilityConfirmed === undefined
            ? {}
            : { explicitVisibilityConfirmed: obj.explicitVisibilityConfirmed }),
          ...(obj.accessMode === undefined ? {} : { accessMode: obj.accessMode }),
          ...(obj.allowedActorIds === undefined ? {} : { allowedActorIds: obj.allowedActorIds }),
          ...(obj.maxViews === undefined ? {} : { maxViews: obj.maxViews }),
          ...(obj.requestedTtlSeconds === undefined ? {} : { requestedTtlSeconds: obj.requestedTtlSeconds }),
          consentExpiresAt: upstream.earliestConsentExpiresAt,
          exportExpiresAt: pkg.bundle.entitlement.expiresAt,
          containsMinor: upstream.cert.containsMinor,
          guardianVerified,
          sensitiveScene: obj.sensitiveScene === true,
          memorialAiReconstruction: upstream.cert.memorialAiReconstruction,
          allowCrawlerIndexing: obj.allowCrawlerIndexing === true,
          ...(obj.enableSocialCardPreview === undefined
            ? {}
            : { enableSocialCardPreview: obj.enableSocialCardPreview }),
          nowIso,
        });

        // Also confirm sharing consent covers the full half-open share lifetime [now, policy.expiresAt)
        if (requireSharingConsent) {
          const shareEndCheckIso = new Date(
            Math.max(now.getTime(), Date.parse(policy.expiresAt) - 1),
          ).toISOString();
          try {
            await this.runtime.requireConsent(sys, {
              participantIds: upstream.cert.participantIds,
              purpose: "sharing",
              scope: { resource: `work:${pkg.workId}`, action: "share" },
              at: shareEndCheckIso,
            });
          } catch (err) {
            if (err instanceof DomainError && err.code === "CONSENT_REQUIRED") {
              await this.runtime.requireConsent(sys, {
                participantIds: upstream.cert.participantIds,
                purpose: "sharing",
                scope: { resource: `media.asset:${pkg.sourceAssetId}`, action: "share" },
                at: shareEndCheckIso,
              });
            } else {
              throw err;
            }
          }
        }

        const secrets = await this.ensureTenantSecrets(sys, nowIso);
        const minted = mintB10ShareToken(actor.tenantId, secrets.tokenPepperHex);

        const stored: StoredB10ShareRecord = {
          shareId,
          tenantId: actor.tenantId,
          ownerActorId: subjectOwnerActorId,
          exportId,
          workId: pkg.workId,
          generationJobId: pkg.generationJobId,
          sourceAssetId: pkg.sourceAssetId,
          participantIds: upstream.cert.participantIds,
          displayTitle,
          targetAges: pkg.targetAges,
          policy,
          shortCode: minted.shortCode,
          shortCodeLookupId: minted.shortCodeLookupId,
          tokenLookupId: minted.tokenLookupId,
          tokenMacHex: minted.tokenMacHex,
          passcodeSaltHex: passcodeDigest?.passcodeSaltHex ?? null,
          passcodeHashHex: passcodeDigest?.passcodeHashHex ?? null,
          status: "active",
          openCount: 0,
          saveCount: 0,
          conversionCount: 0,
          reportCount: 0,
          activeReportIds: [],
          latestInvalidationReceiptId: null,
          createdAt: nowIso,
          updatedAt: nowIso,
          revokedAt: null,
        };

        await this.runtime.createRecord(sys, {
          collection: B10_SHARES_COLLECTION,
          id: shareId,
          processingPurpose: "sharing",
          ownerActorId: subjectOwnerActorId,
          participantIds: [],
          containsMinor: upstream.cert.containsMinor,
          data: stored as unknown as JsonObject,
          idempotencyKey: `b10-shr-create:${actor.tenantId}:${shareId}`,
        });

        await this.runtime.createRecord(sys, {
          collection: B10_TOKEN_INDEX_COLLECTION,
          id: minted.tokenLookupId,
          processingPurpose: "sharing",
          ownerActorId: subjectOwnerActorId,
          participantIds: [],
          data: { shareId, tenantId: actor.tenantId, createdAt: nowIso },
          idempotencyKey: `b10-tok-idx:${minted.tokenLookupId}`,
        });

        await this.runtime.createRecord(sys, {
          collection: B10_SHORTCODE_INDEX_COLLECTION,
          id: minted.shortCodeLookupId,
          processingPurpose: "sharing",
          ownerActorId: subjectOwnerActorId,
          participantIds: [],
          data: { shareId, tenantId: actor.tenantId, createdAt: nowIso },
          idempotencyKey: `b10-short-idx:${minted.shortCodeLookupId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "sharing.b10.share_created",
          resourceType: B10_SHARES_COLLECTION,
          resourceId: shareId,
          details: {
            actorId: actor.actorId,
            actorRoles: [...actor.roles],
            ownerActorId: subjectOwnerActorId,
            exportId,
            workId: pkg.workId,
            visibility: policy.visibility,
            accessMode: policy.accessMode,
            indexable: policy.indexable,
            expiresAt: policy.expiresAt,
          },
        });

        return {
          share: projectShareForOwner(stored),
          shareToken: minted.rawShareToken,
          shortLinkPath: `/v1/public/s/b10/${encodeURIComponent(minted.shortCode)}`,
          publicSharePath: `/v1/public/shares/b10/${encodeURIComponent(minted.rawShareToken)}`,
        };
      },
    );
  }

  async getShareForOwner(actor: ActorContext, shareIdRaw: unknown): Promise<B10ShareOwnerRecord> {
    assertAllowedB10Purpose(actor);
    const shareId = requireB10Identifier(shareIdRaw, "shareId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const rec = await tryGetRecord<JsonObject>(this.runtime, sys, B10_SHARES_COLLECTION, shareId);
    if (rec === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Share '${shareId}' was not found`);
    }
    const stored = rec.data as unknown as StoredB10ShareRecord;
    const isPrivileged =
      hasAnyRole(actor, PRIVILEGED_READER_ROLES) || hasPermission(actor, "record:read:any");
    if (stored.ownerActorId !== actor.actorId && !isPrivileged) {
      throw new DomainError("AUTH_FORBIDDEN", "Caller is not authorized to read another user's share");
    }
    return projectShareForOwner(stored);
  }

  async listSharesForOwner(
    actor: ActorContext,
    subjectOwnerRaw?: unknown,
  ): Promise<readonly B10ShareOwnerRecord[]> {
    assertAllowedB10Purpose(actor);
    const isPrivileged =
      hasAnyRole(actor, PRIVILEGED_READER_ROLES) || hasPermission(actor, "record:read:any");
    const targetOwner =
      subjectOwnerRaw === undefined
        ? actor.actorId
        : requireB10Identifier(subjectOwnerRaw, "subjectOwnerActorId");
    if (targetOwner !== actor.actorId && !isPrivileged) {
      throw new DomainError("AUTH_FORBIDDEN", "Caller cannot list another user's shares");
    }
    const sys = systemActor(actor.tenantId, actor.requestId);
    const results: B10ShareOwnerRecord[] = [];
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B10_SHARES_COLLECTION,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        const stored = rec.data as unknown as StoredB10ShareRecord;
        if (stored.ownerActorId === targetOwner) {
          results.push(projectShareForOwner(stored));
        }
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }
    return Object.freeze(results);
  }

  private computeDeterministicInvalidationReceiptId(
    shareId: string,
    trigger: "owner_revoked" | "admin_revoked" | "safety_report_suspended",
    committedShareVersion: number,
  ): string {
    return `b10inv_${b10Sha256(`${shareId}:${trigger}:${committedShareVersion}`).slice(0, 28)}`;
  }

  private async emitPostCommitInvalidationReceiptAndEvent(input: {
    readonly sys: ActorContext;
    readonly stored: StoredB10ShareRecord;
    readonly committedShareVersion: number;
    readonly receiptId: string;
    readonly trigger: "owner_revoked" | "admin_revoked" | "safety_report_suspended";
    readonly postCommitLatencyMs: number;
    readonly nowIso: string;
    readonly viewerFingerprintSha256: string;
  }): Promise<B10InvalidationReceiptRecord> {
    const existing = await tryGetRecord<JsonObject>(
      this.runtime,
      input.sys,
      B10_INVALIDATION_RECEIPTS_COLLECTION,
      input.receiptId,
    );
    if (existing !== undefined) {
      return existing.data as unknown as B10InvalidationReceiptRecord;
    }

    const invalidationLatencyMs = Math.max(1, Math.round(input.postCommitLatencyMs));
    const invalidatedWithinSlo = invalidationLatencyMs <= B10_REVOCATION_SLO_SECONDS * 1_000;
    const receipt: B10InvalidationReceiptRecord = Object.freeze({
      receiptId: input.receiptId,
      tenantId: input.stored.tenantId,
      shareId: input.stored.shareId,
      exportId: input.stored.exportId,
      workId: input.stored.workId,
      trigger: input.trigger,
      cdnCacheTagsPurged: Object.freeze([
        `cdn:b10:share:${input.stored.shareId}`,
        `cdn:b10:card:${input.stored.shareId}`,
        `cdn:b10:embed:${input.stored.shareId}`,
        `cdn:b10:media:${input.stored.exportId}`,
      ]),
      shortLinkInvalidated: input.stored.shortCode,
      embedFrameDisabled: true,
      signedMediaTokensRevokedFromVersion: input.committedShareVersion,
      targetSloSeconds: B10_REVOCATION_SLO_SECONDS,
      invalidationLatencyMs,
      invalidatedWithinSlo,
      issuedAt: input.nowIso,
    });

    await this.runtime.createRecord(input.sys, {
      collection: B10_INVALIDATION_RECEIPTS_COLLECTION,
      id: input.receiptId,
      processingPurpose: "sharing",
      ownerActorId: input.stored.ownerActorId,
      participantIds: [],
      data: receipt as unknown as JsonObject,
      idempotencyKey: `b10-inv-rcpt:${input.receiptId}`,
    });

    const eventId = `b10evt_${b10Sha256(`revoke:${input.receiptId}`).slice(0, 28)}`;
    const evt: B10ShareEventRecord = {
      eventId,
      tenantId: input.stored.tenantId,
      shareId: input.stored.shareId,
      workId: input.stored.workId,
      eventType: "revoke",
      viewerFingerprintSha256: input.viewerFingerprintSha256,
      channel: input.trigger,
      occurredAt: input.nowIso,
    };
    try {
      await this.runtime.createRecord(input.sys, {
        collection: B10_SHARE_EVENTS_COLLECTION,
        id: eventId,
        processingPurpose: "sharing",
        ownerActorId: input.stored.ownerActorId,
        participantIds: [],
        data: evt as unknown as JsonObject,
        idempotencyKey: `b10-evt:${eventId}`,
      });
    } catch (err) {
      if (!(err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code))) {
        throw err;
      }
    }

    return receipt;
  }

  async revokeShare(
    actor: ActorContext,
    shareIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly share: B10ShareOwnerRecord;
      readonly invalidationReceipt: B10InvalidationReceiptRecord;
    };
    readonly replayed: boolean;
  }> {
    assertAllowedB10Purpose(actor);
    const shareId = requireB10Identifier(shareIdRaw, "shareId");
    const obj = asPlainObject(rawBody ?? {}, "revokeShareBody");
    assertB10ClosedObjectKeys(obj, ["reason", "caseTicketId"], "revokeShareBody");
    const reason =
      obj.reason === undefined ? "owner_requested" : assertB10SafePublicText(obj.reason, "reason", 200);
    const caseTicketId =
      obj.caseTicketId === undefined ? null : requireB10Identifier(obj.caseTicketId, "caseTicketId");

    return this.runIdempotentAction(
      actor,
      `b10.revokeShare:${shareId}`,
      idempotencyKey,
      { shareId, reason, caseTicketId },
      async () => {
        const startedPerfMs = performance.now();
        const sys = systemActor(actor.tenantId, actor.requestId);
        for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
          const rec = await tryGetRecord<JsonObject>(this.runtime, sys, B10_SHARES_COLLECTION, shareId);
          if (rec === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Share '${shareId}' was not found`);
          }
          const stored = rec.data as unknown as StoredB10ShareRecord;
          const isAdminRevoker =
            actor.roles.includes("platform_admin") ||
            actor.roles.includes("moderator") ||
            actor.roles.includes("privacy_officer") ||
            hasPermission(actor, "share-grant:revoke:any");
          if (stored.ownerActorId !== actor.actorId && !isAdminRevoker) {
            throw new DomainError("AUTH_FORBIDDEN", "Caller is not authorized to revoke another user's share");
          }
          if (stored.ownerActorId !== actor.actorId && !isServiceAccount(actor)) {
            assertFreshHumanStepUp(actor, this.clock(), "Privileged share revocation");
            if (caseTicketId === null || obj.reason === undefined) {
              throw new DomainError(
                "VALIDATION_FAILED",
                "Privileged cross-subject share revocation requires both caseTicketId and explicit reason",
              );
            }
          }

          const nowIso = this.clock().toISOString();
          const trigger = stored.ownerActorId === actor.actorId ? "owner_revoked" : "admin_revoked";
          if (stored.status === "revoked" && stored.latestInvalidationReceiptId !== null) {
            const existingRcpt = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B10_INVALIDATION_RECEIPTS_COLLECTION,
              stored.latestInvalidationReceiptId,
            );
            if (existingRcpt !== undefined) {
              return {
                share: projectShareForOwner(stored),
                invalidationReceipt: existingRcpt.data as unknown as B10InvalidationReceiptRecord,
              };
            }
          }

          const committedVersion = rec.version + 1;
          const receiptId = this.computeDeterministicInvalidationReceiptId(
            stored.shareId,
            trigger,
            committedVersion,
          );

          const updatedStored: StoredB10ShareRecord = {
            ...stored,
            status: "revoked",
            latestInvalidationReceiptId: receiptId,
            revokedAt: stored.revokedAt ?? nowIso,
            updatedAt: nowIso,
          };

          try {
            const updated = await this.runtime.updateRecord(sys, {
              collection: B10_SHARES_COLLECTION,
              id: shareId,
              expectedVersion: rec.version,
              data: updatedStored as unknown as JsonObject,
              idempotencyKey: `b10-shr-rev:${shareId}:v${rec.version}`,
            });
            if (updated.replayed) continue;

            const postCommitLatencyMs = performance.now() - startedPerfMs;
            const rcpt = await this.emitPostCommitInvalidationReceiptAndEvent({
              sys,
              stored: updated.value.data as unknown as StoredB10ShareRecord,
              committedShareVersion: updated.value.version,
              receiptId,
              trigger,
              postCommitLatencyMs,
              nowIso,
              viewerFingerprintSha256: b10Sha256(`actor:${actor.actorId}`),
            });

            await this.runtime.appendAudit(sys, {
              action: "sharing.b10.share_revoked",
              resourceType: B10_SHARES_COLLECTION,
              resourceId: shareId,
              details: {
                actorId: actor.actorId,
                actorRoles: [...actor.roles],
                ownerActorId: stored.ownerActorId,
                trigger,
                receiptId: rcpt.receiptId,
                invalidationLatencyMs: rcpt.invalidationLatencyMs,
                invalidatedWithinSlo: rcpt.invalidatedWithinSlo,
                caseTicketId,
                reason,
              },
            });

            return {
              share: projectShareForOwner(updated.value.data as unknown as StoredB10ShareRecord),
              invalidationReceipt: rcpt,
            };
          } catch (err) {
            if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
              continue;
            }
            throw err;
          }
        }
        throw new DomainError("VERSION_CONFLICT", "Concurrent share revocation conflict; retry", {
          retryable: true,
        });
      },
    );
  }

  private async checkAndRecordTokenProbe(
    sys: ActorContext,
    viewerKeyRaw: string,
    failed: boolean,
    now: Date,
  ): Promise<void> {
    const viewerHash = b10Sha256(`ltm.b10.viewer-probe.v1:${sys.tenantId}:${viewerKeyRaw}`);
    const guardId = `probe:${viewerHash.slice(0, 40)}`;
    const nowMs = now.getTime();
    const cutoffMs = nowMs - TOKEN_PROBE_WINDOW_MS;

    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const existing = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B10_TOKEN_PROBE_GUARD_COLLECTION,
        guardId,
      );
      const prevTs: number[] =
        existing !== undefined && Array.isArray(existing.data.failedTimestampsMs)
          ? (existing.data.failedTimestampsMs as unknown[])
              .filter((t): t is number => typeof t === "number" && t >= cutoffMs)
          : [];

      if (prevTs.length >= MAX_FAILED_TOKEN_PROBES_PER_WINDOW) {
        throw new DomainError(
          "DEPENDENCY_UNAVAILABLE",
          "Too many invalid share token attempts; brute-force guessing is throttled",
          {
            httpStatus: 429,
            retryable: true,
            details: { catalogCode: "SHARE_TOKEN_GUESS_THROTTLED" },
          },
        );
      }

      if (!failed) {
        return;
      }

      const nextTs = [...prevTs, nowMs];
      if (existing === undefined) {
        try {
          const created = await this.runtime.createRecord(sys, {
            collection: B10_TOKEN_PROBE_GUARD_COLLECTION,
            id: guardId,
            processingPurpose: "sharing",
            ownerActorId: null,
            participantIds: [],
            data: { viewerHash, failedTimestampsMs: nextTs, updatedAt: now.toISOString() },
            idempotencyKey: `b10-probe-init:${guardId}:${nowMs}:${attempt}`,
          });
          if (created.replayed) continue;
          return;
        } catch (err) {
          if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
            continue;
          }
          throw err;
        }
      } else {
        try {
          const updated = await this.runtime.updateRecord(sys, {
            collection: B10_TOKEN_PROBE_GUARD_COLLECTION,
            id: guardId,
            expectedVersion: existing.version,
            data: { viewerHash, failedTimestampsMs: nextTs, updatedAt: now.toISOString() },
            idempotencyKey: `b10-probe-upd:${guardId}:v${existing.version}`,
          });
          if (updated.replayed) continue;
          return;
        } catch (err) {
          if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
            continue;
          }
          throw err;
        }
      }
    }

    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      "Too many concurrent share token attempts; brute-force guessing is throttled",
      {
        httpStatus: 429,
        retryable: true,
        details: { catalogCode: "SHARE_TOKEN_GUESS_THROTTLED" },
      },
    );
  }

  private signShortLivedMediaToken(input: {
    readonly mediaSigningSecretHex: string;
    readonly tenantId: string;
    readonly shareId: string;
    readonly shareVersion: number;
    readonly exportArtifactSha256: string;
    readonly expMs: number;
    readonly surface: "media" | "preview_card";
  }): string {
    return createHmac("sha256", input.mediaSigningSecretHex)
      .update(
        `ltm.b10.media-sig.v1|${input.surface}|${input.tenantId}|${input.shareId}|v${input.shareVersion}|${input.exportArtifactSha256}|${input.expMs}`,
        "utf8",
      )
      .digest("hex");
  }

  private async resolveLiveAuthorizedShareByTokenOrShortCode(input: {
    readonly rawTokenOrShortCode: unknown;
    readonly tokenKind: "b10sh" | "b10s";
    readonly viewerKey: string;
    readonly viewerActor?: ActorContext | null;
    readonly passcode?: string | null;
  }): Promise<{
    readonly sys: ActorContext;
    readonly secrets: B10TenantSecretMaterial;
    readonly shareEnvelope: RecordEnvelope<JsonObject>;
    readonly storedShare: StoredB10ShareRecord;
    readonly exportPkg: B10ExportPackageRecord;
  }> {
    const parsed = parseB10PublicTokenEnvelope(input.rawTokenOrShortCode, input.tokenKind);
    if (parsed === null) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Share link is invalid or unavailable");
    }
    const now = this.clock();
    const sys = systemActor(parsed.tenantId);

    // Pre-check brute-force guessing quota BEFORE revealing whether token exists!
    await this.checkAndRecordTokenProbe(sys, input.viewerKey, false, now);

    const secrets = await this.ensureTenantSecrets(sys, now.toISOString());
    const indexCollection =
      input.tokenKind === "b10sh" ? B10_TOKEN_INDEX_COLLECTION : B10_SHORTCODE_INDEX_COLLECTION;
    const idxEnv = await tryGetRecord<JsonObject>(this.runtime, sys, indexCollection, parsed.lookupId);
    if (idxEnv === undefined || typeof idxEnv.data.shareId !== "string") {
      await this.checkAndRecordTokenProbe(sys, input.viewerKey, true, now);
      throw new DomainError("RESOURCE_NOT_FOUND", "Share link is invalid or unavailable");
    }

    const shareEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B10_SHARES_COLLECTION,
      idxEnv.data.shareId,
    );
    if (shareEnv === undefined) {
      await this.checkAndRecordTokenProbe(sys, input.viewerKey, true, now);
      throw new DomainError("RESOURCE_NOT_FOUND", "Share link is invalid or unavailable");
    }
    const storedShare = shareEnv.data as unknown as StoredB10ShareRecord;

    if (input.tokenKind === "b10sh") {
      const macOk = verifyB10ShareTokenMac({
        tenantId: parsed.tenantId,
        secretPart: parsed.secretPart,
        tenantTokenPepper: secrets.tokenPepperHex,
        expectedMacHex: storedShare.tokenMacHex,
      });
      if (!macOk) {
        await this.checkAndRecordTokenProbe(sys, input.viewerKey, true, now);
        throw new DomainError("RESOURCE_NOT_FOUND", "Share link is invalid or unavailable");
      }
    }

    // Immediate SLO revocation & report takedown enforcement!
    if (storedShare.status === "revoked") {
      throw new DomainError("EVIDENCE_EXPIRED", "This share link has been revoked by its owner or administrator", {
        httpStatus: 410,
        details: { catalogCode: "SHARE_REVOKED" },
      });
    }
    if (storedShare.status === "suspended_reported") {
      throw new DomainError("EVIDENCE_REVOKED", "This shared work is suspended pending safety review", {
        httpStatus: 410,
        details: { catalogCode: "SHARE_SUSPENDED_UNDER_REPORT" },
      });
    }
    if (Date.parse(storedShare.policy.expiresAt) <= now.getTime()) {
      throw new DomainError("EVIDENCE_EXPIRED", "This share link has expired", {
        httpStatus: 410,
        details: { catalogCode: "SHARE_EXPIRED" },
      });
    }
    if (storedShare.policy.maxViews !== null && storedShare.openCount >= storedShare.policy.maxViews) {
      throw new DomainError("EVIDENCE_EXPIRED", "This share link has reached its maximum allowed views", {
        httpStatus: 410,
        details: { catalogCode: "SHARE_MAX_VIEWS_REACHED" },
      });
    }

    // Enforce visibility & accessMode
    const viewerActor = input.viewerActor ?? null;
    if (storedShare.policy.accessMode === "owner_only") {
      if (
        viewerActor === null ||
        viewerActor.tenantId !== storedShare.tenantId ||
        viewerActor.actorId !== storedShare.ownerActorId
      ) {
        throw new DomainError("AUTH_FORBIDDEN", "Private share is restricted to its owner");
      }
    } else if (storedShare.policy.accessMode === "allowed_actors") {
      if (
        viewerActor === null ||
        viewerActor.tenantId !== storedShare.tenantId ||
        (viewerActor.actorId !== storedShare.ownerActorId &&
          !storedShare.policy.allowedActorIds.includes(viewerActor.actorId))
      ) {
        throw new DomainError("AUTH_FORBIDDEN", "Share is restricted to explicitly invited actors");
      }
    } else if (storedShare.policy.accessMode === "passcode_protected") {
      if (
        storedShare.passcodeSaltHex === null ||
        storedShare.passcodeHashHex === null ||
        !verifyB10SharePasscode({
          candidatePasscode: input.passcode ?? null,
          passcodeSaltHex: storedShare.passcodeSaltHex,
          passcodeHashHex: storedShare.passcodeHashHex,
        })
      ) {
        await this.checkAndRecordTokenProbe(sys, input.viewerKey, true, now);
        throw new DomainError("AUTH_FORBIDDEN", "Valid share passcode is required", {
          details: { catalogCode: "SHARE_PASSCODE_INVALID" },
        });
      }
    }

    const exportEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B10_EXPORTS_COLLECTION,
      storedShare.exportId,
    );
    if (exportEnv === undefined) {
      throw new DomainError("EVIDENCE_EXPIRED", "Underlying export package is unavailable", {
        httpStatus: 410,
      });
    }
    const exportPkg = exportEnv.data as unknown as B10ExportPackageRecord;
    if (exportPkg.status !== "active" || Date.parse(exportPkg.bundle.entitlement.expiresAt) <= now.getTime()) {
      throw new DomainError("EVIDENCE_EXPIRED", "Underlying export package has expired or been revoked", {
        httpStatus: 410,
      });
    }

    // Re-verify live B17 work certificate active state, B05 deletion absence, and B04 sharing consent on EVERY read,
    // sanitizing any upstream failure into a zero-PII public error without leaking sourceAssetId or participantId!
    const requireSharingConsent =
      storedShare.policy.visibility !== "private" || storedShare.policy.accessMode !== "owner_only";
    try {
      await this.verifyLiveUpstreamWorkAndConsents({
        sys,
        expectedOwnerActorId: storedShare.ownerActorId,
        workId: storedShare.workId,
        generationJobId: storedShare.generationJobId,
        now,
        requireSharingConsent,
      });
    } catch (upstreamErr) {
      if (upstreamErr instanceof DomainError && upstreamErr.httpStatus === 503) {
        throw new DomainError(
          "DEPENDENCY_UNAVAILABLE",
          "Shared work is temporarily unavailable due to a safety circuit hold",
          { httpStatus: 503, retryable: true, details: { catalogCode: "SHARE_UNAVAILABLE" } },
        );
      }
      if (
        upstreamErr instanceof DomainError &&
        (upstreamErr.code === "CONSENT_WITHDRAWN" || upstreamErr.code === "CONSENT_REQUIRED")
      ) {
        throw new DomainError(
          "CONSENT_WITHDRAWN",
          "Participant sharing authorization for this shared work is no longer active",
          { httpStatus: 410, details: { catalogCode: "SHARE_CONSENT_WITHDRAWN" } },
        );
      }
      throw new DomainError(
        "EVIDENCE_EXPIRED",
        "This shared work is no longer available",
        { httpStatus: 410, details: { catalogCode: "SHARE_UNAVAILABLE" } },
      );
    }

    return { sys, secrets, shareEnvelope: shareEnv, storedShare, exportPkg };
  }

  private async incrementShareCounterAndAppendEvent(input: {
    readonly sys: ActorContext;
    readonly shareId: string;
    readonly workId: string;
    readonly ownerActorId: string;
    readonly eventType: "open" | "save" | "conversion";
    readonly viewerKey: string;
    readonly channel: string;
    readonly dedupeToken?: string;
  }): Promise<B10ShareEventRecord> {
    const nowIso = this.clock().toISOString();
    const viewerFingerprintSha256 = b10Sha256(`ltm.b10.event-viewer.v1:${input.sys.tenantId}:${input.viewerKey}`);
    const eventId =
      input.dedupeToken === undefined
        ? `b10evt_${randomUUID().replace(/-/g, "")}`
        : `b10evt_${b10Sha256(`${input.shareId}:${input.eventType}:${input.dedupeToken}`).slice(0, 28)}`;

    const existingEvt = await tryGetRecord<JsonObject>(
      this.runtime,
      input.sys,
      B10_SHARE_EVENTS_COLLECTION,
      eventId,
    );
    if (existingEvt !== undefined) {
      return existingEvt.data as unknown as B10ShareEventRecord;
    }

    // Enforce CAS counter increment and maxViews BEFORE persisting the event record, failing closed on contention
    let counterCommitted = false;
    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const cur = await tryGetRecord<JsonObject>(
        this.runtime,
        input.sys,
        B10_SHARES_COLLECTION,
        input.shareId,
      );
      if (cur === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Share link is invalid or unavailable");
      }
      const stored = cur.data as unknown as StoredB10ShareRecord;
      if (
        input.eventType === "open" &&
        stored.policy.maxViews !== null &&
        stored.openCount >= stored.policy.maxViews
      ) {
        throw new DomainError("EVIDENCE_EXPIRED", "This share link has reached its maximum allowed views", {
          httpStatus: 410,
          details: { catalogCode: "SHARE_MAX_VIEWS_REACHED" },
        });
      }
      const nextStored: StoredB10ShareRecord = {
        ...stored,
        openCount: input.eventType === "open" ? stored.openCount + 1 : stored.openCount,
        saveCount: input.eventType === "save" ? stored.saveCount + 1 : stored.saveCount,
        conversionCount: input.eventType === "conversion" ? stored.conversionCount + 1 : stored.conversionCount,
        updatedAt: nowIso,
      };
      try {
        const updated = await this.runtime.updateRecord(input.sys, {
          collection: B10_SHARES_COLLECTION,
          id: input.shareId,
          expectedVersion: cur.version,
          data: nextStored as unknown as JsonObject,
          idempotencyKey: `b10-shr-cnt:${input.shareId}:v${cur.version}:${eventId}`,
        });
        if (!updated.replayed) {
          counterCommitted = true;
          break;
        }
      } catch (err) {
        if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
          continue;
        }
        throw err;
      }
    }
    if (!counterCommitted) {
      throw new DomainError("VERSION_CONFLICT", "Concurrent share view/event counter contention; retry", {
        retryable: true,
      });
    }

    const evt: B10ShareEventRecord = Object.freeze({
      eventId,
      tenantId: input.sys.tenantId,
      shareId: input.shareId,
      workId: input.workId,
      eventType: input.eventType,
      viewerFingerprintSha256,
      channel: input.channel,
      occurredAt: nowIso,
    });

    const createdEvt = await this.runtime.createRecord(input.sys, {
      collection: B10_SHARE_EVENTS_COLLECTION,
      id: eventId,
      processingPurpose: "sharing",
      ownerActorId: input.ownerActorId,
      participantIds: [],
      data: evt as unknown as JsonObject,
      idempotencyKey: `b10-evt-add:${eventId}`,
    });
    if (createdEvt.replayed) {
      return createdEvt.value.data as unknown as B10ShareEventRecord;
    }

    return evt;
  }

  async accessPublicShareView(input: {
    readonly rawTokenOrShortCode: unknown;
    readonly tokenKind?: "b10sh" | "b10s";
    readonly viewerKey: string;
    readonly viewerActor?: ActorContext | null;
    readonly passcode?: string | null;
    readonly channel?: string;
    readonly dedupeToken?: string;
  }): Promise<{
    readonly view: B10SafePublicShareView;
    readonly robotsHeader: string;
  }> {
    const tokenKind = input.tokenKind ?? "b10sh";
    const resolved = await this.resolveLiveAuthorizedShareByTokenOrShortCode({
      rawTokenOrShortCode: input.rawTokenOrShortCode,
      tokenKind,
      viewerKey: input.viewerKey,
      ...(input.viewerActor === undefined ? {} : { viewerActor: input.viewerActor }),
      ...(input.passcode === undefined ? {} : { passcode: input.passcode }),
    });

    await this.incrementShareCounterAndAppendEvent({
      sys: resolved.sys,
      shareId: resolved.storedShare.shareId,
      workId: resolved.storedShare.workId,
      ownerActorId: resolved.storedShare.ownerActorId,
      eventType: "open",
      viewerKey: input.viewerKey,
      channel: input.channel === undefined ? "web_share_page" : requireB10Identifier(input.channel, "channel"),
      ...(input.dedupeToken === undefined ? {} : { dedupeToken: input.dedupeToken }),
    });

    // Reload version after counter increment so signed media URL binds to current version
    const refreshed =
      (await tryGetRecord<JsonObject>(
        this.runtime,
        resolved.sys,
        B10_SHARES_COLLECTION,
        resolved.storedShare.shareId,
      )) ?? resolved.shareEnvelope;

    const nowMs = this.clock().getTime();
    const expSec = Math.floor(
      Math.min(
        nowMs + SIGNED_MEDIA_URL_TTL_MS,
        Date.parse(resolved.storedShare.policy.expiresAt),
      ) / 1_000,
    );
    const expMs = expSec * 1_000;
    const sig = this.signShortLivedMediaToken({
      mediaSigningSecretHex: resolved.secrets.mediaSigningSecretHex,
      tenantId: resolved.storedShare.tenantId,
      shareId: resolved.storedShare.shareId,
      shareVersion: refreshed.version,
      exportArtifactSha256: resolved.exportPkg.bundle.exportArtifactSha256,
      expMs,
      surface: "media",
    });
    const tokenParam = encodeURIComponent(String(input.rawTokenOrShortCode).trim());
    const signedMediaAccessPath = `/v1/public/shares/b10/${tokenParam}/media?kind=${tokenKind}&v=${refreshed.version}&exp=${expSec}&sig=${sig}`;

    const publicShareViewId = `shv_${b10Sha256(`ltm.b10.pub-view:${resolved.storedShare.shareId}`).slice(0, 24)}`;
    const view = projectB10SafePublicShareView({
      publicShareViewId,
      format: resolved.exportPkg.bundle.entitlement.format,
      containerFormat: resolved.exportPkg.bundle.entitlement.containerFormat,
      resolution: resolved.exportPkg.bundle.entitlement.resolution,
      displayTitle: resolved.storedShare.displayTitle,
      targetAges: resolved.storedShare.targetAges,
      signedMediaAccessPath,
      signedMediaExpiresAt: new Date(expMs).toISOString(),
      visibleOverlay: resolved.exportPkg.bundle.visibleOverlay,
      crawlerDecision: resolved.storedShare.policy,
    });

    return {
      view,
      robotsHeader: resolved.storedShare.policy.robotsDirective,
    };
  }

  async getPublicShareCrawlerCard(input: {
    readonly rawTokenOrShortCode: unknown;
    readonly tokenKind?: "b10sh" | "b10s";
    readonly viewerKey: string;
  }): Promise<{
    readonly card: B10PublicShareCrawlerCard;
    readonly robotsHeader: string;
  }> {
    const tokenKind = input.tokenKind ?? "b10sh";
    const resolved = await this.resolveLiveAuthorizedShareByTokenOrShortCode({
      rawTokenOrShortCode: input.rawTokenOrShortCode,
      tokenKind,
      viewerKey: input.viewerKey,
    });

    if (!resolved.storedShare.policy.crawlerCardEnabled) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Social crawler card is disabled for minor, sensitive, private, or restricted shares",
        { details: { catalogCode: "CRAWLER_CARD_DISABLED", robotsDirective: resolved.storedShare.policy.robotsDirective } },
      );
    }

    const nowMs = this.clock().getTime();
    const expSec = Math.floor(
      Math.min(
        nowMs + SIGNED_MEDIA_URL_TTL_MS,
        Date.parse(resolved.storedShare.policy.expiresAt),
      ) / 1_000,
    );
    const expMs = expSec * 1_000;
    const sig = this.signShortLivedMediaToken({
      mediaSigningSecretHex: resolved.secrets.mediaSigningSecretHex,
      tenantId: resolved.storedShare.tenantId,
      shareId: resolved.storedShare.shareId,
      shareVersion: resolved.shareEnvelope.version,
      exportArtifactSha256: resolved.exportPkg.bundle.exportArtifactSha256,
      expMs,
      surface: "preview_card",
    });
    const tokenParam = encodeURIComponent(String(input.rawTokenOrShortCode).trim());
    const previewCardSignedPath = `/v1/public/shares/b10/${tokenParam}/media?kind=${tokenKind}&surface=preview_card&v=${resolved.shareEnvelope.version}&exp=${expSec}&sig=${sig}`;

    const publicShareViewId = `shv_${b10Sha256(`ltm.b10.pub-view:${resolved.storedShare.shareId}`).slice(0, 24)}`;
    const view = projectB10SafePublicShareView({
      publicShareViewId,
      format: resolved.exportPkg.bundle.entitlement.format,
      containerFormat: resolved.exportPkg.bundle.entitlement.containerFormat,
      resolution: resolved.exportPkg.bundle.entitlement.resolution,
      displayTitle: resolved.storedShare.displayTitle,
      targetAges: resolved.storedShare.targetAges,
      signedMediaAccessPath: previewCardSignedPath,
      signedMediaExpiresAt: new Date(expMs).toISOString(),
      visibleOverlay: resolved.exportPkg.bundle.visibleOverlay,
      crawlerDecision: resolved.storedShare.policy,
    });

    const card = buildB10PublicShareCrawlerCard({
      view,
      previewCardSignedPath,
    });

    return {
      card,
      robotsHeader: resolved.storedShare.policy.robotsDirective,
    };
  }

  async downloadSignedShareMedia(input: {
    readonly rawTokenOrShortCode: unknown;
    readonly tokenKind?: "b10sh" | "b10s";
    readonly surface?: "media" | "preview_card";
    readonly versionParam: unknown;
    readonly expMsParam: unknown;
    readonly sigParam: unknown;
    readonly viewerKey: string;
    readonly viewerActor?: ActorContext | null;
    readonly passcode?: string | null;
  }): Promise<{
    readonly format: string;
    readonly containerFormat: string;
    readonly exportArtifactSha256: string;
    readonly visibleAiDisclosure: B10SafePublicShareView["visibleAiDisclosure"];
    readonly containerMetadataPublic: {
      readonly urn: string;
      readonly syntheticLabelStandard: string;
      readonly aiGenerated: true;
      readonly illustrativeNonPredictive: true;
      readonly serviceProviderId: string;
      readonly serviceProviderName: string;
      readonly publicTraceRef: string;
    };
    readonly implicitWatermarkCommitmentSha256: string;
    readonly robotsHeader: string;
  }> {
    const tokenKind = input.tokenKind ?? "b10sh";
    const surface = input.surface ?? "media";
    const resolved = await this.resolveLiveAuthorizedShareByTokenOrShortCode({
      rawTokenOrShortCode: input.rawTokenOrShortCode,
      tokenKind,
      viewerKey: input.viewerKey,
      ...(input.viewerActor === undefined ? {} : { viewerActor: input.viewerActor }),
      ...(input.passcode === undefined ? {} : { passcode: input.passcode }),
    });

    const versionNum = Number(input.versionParam);
    const expSecNum = Number(input.expMsParam);
    const sig = typeof input.sigParam === "string" ? input.sigParam.trim().toLowerCase() : "";
    if (
      !Number.isSafeInteger(versionNum) ||
      versionNum < 1 ||
      !Number.isSafeInteger(expSecNum) ||
      expSecNum < 1 ||
      !/^[a-f0-9]{64}$/u.test(sig)
    ) {
      throw new DomainError("AUTH_FORBIDDEN", "Invalid signed media parameters");
    }
    const expMs = expSecNum * 1_000;
    if (expMs <= this.clock().getTime()) {
      throw new DomainError("EVIDENCE_EXPIRED", "Signed media URL has expired", { httpStatus: 410 });
    }

    const expectedSig = this.signShortLivedMediaToken({
      mediaSigningSecretHex: resolved.secrets.mediaSigningSecretHex,
      tenantId: resolved.storedShare.tenantId,
      shareId: resolved.storedShare.shareId,
      shareVersion: versionNum,
      exportArtifactSha256: resolved.exportPkg.bundle.exportArtifactSha256,
      expMs,
      surface,
    });
    if (!timingSafeEqual(Buffer.from(sig, "hex"), Buffer.from(expectedSig, "hex"))) {
      throw new DomainError("AUTH_FORBIDDEN", "Signed media signature mismatch");
    }

    const publicTraceRef = `trc_pub_${b10Sha256(`ltm.b10.public-trace.v1:${resolved.exportPkg.bundle.visibleOverlay.traceId}`).slice(0, 24)}`;
    const payload = {
      format: resolved.exportPkg.bundle.entitlement.format,
      containerFormat: resolved.exportPkg.bundle.entitlement.containerFormat,
      exportArtifactSha256: resolved.exportPkg.bundle.exportArtifactSha256,
      visibleAiDisclosure: {
        labelText: resolved.exportPkg.bundle.visibleOverlay.labelText,
        serviceProviderId: resolved.exportPkg.bundle.visibleOverlay.serviceProviderId,
        serviceProviderName: resolved.exportPkg.bundle.visibleOverlay.serviceProviderName,
        publicTraceRef,
        illustrativeDisclaimer:
          "本内容为 AI 生成合成的示意性年龄艺术模拟，不代表任何真实未来容貌、健康或人生预测。",
      },
      containerMetadataPublic: {
        urn: resolved.exportPkg.bundle.containerMetadata.urn,
        syntheticLabelStandard: resolved.exportPkg.bundle.containerMetadata.syntheticLabelStandard,
        aiGenerated: true as const,
        illustrativeNonPredictive: true as const,
        serviceProviderId: resolved.exportPkg.bundle.containerMetadata.serviceProviderId,
        serviceProviderName: resolved.exportPkg.bundle.containerMetadata.serviceProviderName,
        publicTraceRef,
      },
      implicitWatermarkCommitmentSha256: resolved.exportPkg.bundle.implicitWatermark.payloadCommitmentSha256,
      robotsHeader: resolved.storedShare.policy.robotsDirective,
    };
    assertB10PublicSharePayloadMinimized(payload);
    return payload;
  }

  async recordPublicShareEvent(input: {
    readonly rawTokenOrShortCode: unknown;
    readonly tokenKind?: "b10sh" | "b10s";
    readonly viewerKey: string;
    readonly viewerActor?: ActorContext | null;
    readonly passcode?: string | null;
    readonly rawBody: unknown;
  }): Promise<B10PublicShareEventSummary> {
    const obj = asPlainObject(input.rawBody, "shareEventBody");
    assertB10ClosedObjectKeys(
      obj,
      ["eventType", "channel", "dedupeToken"],
      "shareEventBody",
    );
    if (obj.eventType !== "open" && obj.eventType !== "save" && obj.eventType !== "conversion") {
      throw new DomainError(
        "VALIDATION_FAILED",
        "Public share eventType must be one of 'open', 'save', or 'conversion'",
      );
    }
    const channel =
      obj.channel === undefined ? "web_share_page" : requireB10Identifier(obj.channel, "channel");
    const dedupeToken =
      obj.dedupeToken === undefined ? undefined : requireB10Identifier(obj.dedupeToken, "dedupeToken");

    const resolved = await this.resolveLiveAuthorizedShareByTokenOrShortCode({
      rawTokenOrShortCode: input.rawTokenOrShortCode,
      tokenKind: input.tokenKind ?? "b10sh",
      viewerKey: input.viewerKey,
      ...(input.viewerActor === undefined ? {} : { viewerActor: input.viewerActor }),
      ...(input.passcode === undefined ? {} : { passcode: input.passcode }),
    });

    const internalEvt = await this.incrementShareCounterAndAppendEvent({
      sys: resolved.sys,
      shareId: resolved.storedShare.shareId,
      workId: resolved.storedShare.workId,
      ownerActorId: resolved.storedShare.ownerActorId,
      eventType: obj.eventType,
      viewerKey: input.viewerKey,
      channel,
      ...(dedupeToken === undefined ? {} : { dedupeToken }),
    });

    const publicShareViewId = `shv_${b10Sha256(`ltm.b10.pub-view:${resolved.storedShare.shareId}`).slice(0, 24)}`;
    const summary: B10PublicShareEventSummary = Object.freeze({
      eventId: internalEvt.eventId,
      publicShareViewId,
      eventType: obj.eventType,
      channel: internalEvt.channel,
      occurredAt: internalEvt.occurredAt,
    });
    assertB10PublicSharePayloadMinimized(summary);
    return summary;
  }

  async reportPublicShare(input: {
    readonly rawTokenOrShortCode: unknown;
    readonly tokenKind?: "b10sh" | "b10s";
    readonly viewerKey: string;
    readonly viewerActor?: ActorContext | null;
    readonly passcode?: string | null;
    readonly rawBody: unknown;
  }): Promise<{
    readonly reportId: string;
    readonly publicShareViewId: string;
    readonly shareStatus: B10ShareLifecycleStatus;
    readonly invalidationReceipt: B10PublicInvalidationReceiptSummary;
  }> {
    const startedPerfMs = performance.now();
    const obj = asPlainObject(input.rawBody, "reportShareBody");
    assertB10ClosedObjectKeys(
      obj,
      ["reason", "details", "dedupeToken"],
      "reportShareBody",
    );
    if (typeof obj.reason !== "string" || !(B17_REPORT_REASONS as readonly string[]).includes(obj.reason)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `reason must be one of ${B17_REPORT_REASONS.join(", ")}`,
      );
    }
    const reason = obj.reason as B17ReportReason;
    if (obj.details !== undefined) {
      assertB10SafePublicText(obj.details, "details", 400);
    }
    const dedupeToken =
      obj.dedupeToken === undefined ? randomUUID() : requireB10Identifier(obj.dedupeToken, "dedupeToken");

    const resolved = await this.resolveLiveAuthorizedShareByTokenOrShortCode({
      rawTokenOrShortCode: input.rawTokenOrShortCode,
      tokenKind: input.tokenKind ?? "b10sh",
      viewerKey: input.viewerKey,
      ...(input.viewerActor === undefined ? {} : { viewerActor: input.viewerActor }),
      ...(input.passcode === undefined ? {} : { passcode: input.passcode }),
    });

    const nowIso = this.clock().toISOString();
    const viewerFingerprintSha256 = b10Sha256(`ltm.b10.reporter.v1:${resolved.sys.tenantId}:${input.viewerKey}`);
    const reportId = `b10rpt_${b10Sha256(`${resolved.storedShare.shareId}:${reason}:${dedupeToken}`).slice(0, 26)}`;

    // Immediately commit suspended_reported status FIRST, then measure real post-commit SLO latency and persist receipt + event + audit
    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const cur = await tryGetRecord<JsonObject>(
        this.runtime,
        resolved.sys,
        B10_SHARES_COLLECTION,
        resolved.storedShare.shareId,
      );
      if (cur === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Share not found");
      }
      const stored = cur.data as unknown as StoredB10ShareRecord;
      const committedVersion = cur.version + 1;
      const receiptId = this.computeDeterministicInvalidationReceiptId(
        stored.shareId,
        "safety_report_suspended",
        committedVersion,
      );

      const nextReports = stored.activeReportIds.includes(reportId)
        ? stored.activeReportIds
        : [...stored.activeReportIds, reportId];
      const nextStored: StoredB10ShareRecord = {
        ...stored,
        status: "suspended_reported",
        reportCount: stored.activeReportIds.includes(reportId) ? stored.reportCount : stored.reportCount + 1,
        activeReportIds: nextReports,
        latestInvalidationReceiptId: receiptId,
        updatedAt: nowIso,
      };
      try {
        const updated = await this.runtime.updateRecord(resolved.sys, {
          collection: B10_SHARES_COLLECTION,
          id: stored.shareId,
          expectedVersion: cur.version,
          data: nextStored as unknown as JsonObject,
          idempotencyKey: `b10-shr-rpt:${stored.shareId}:v${cur.version}:${reportId}`,
        });
        if (updated.replayed) continue;

        const postCommitLatencyMs = performance.now() - startedPerfMs;
        const rcpt = await this.emitPostCommitInvalidationReceiptAndEvent({
          sys: resolved.sys,
          stored: updated.value.data as unknown as StoredB10ShareRecord,
          committedShareVersion: updated.value.version,
          receiptId,
          trigger: "safety_report_suspended",
          postCommitLatencyMs,
          nowIso,
          viewerFingerprintSha256,
        });

        const evtId = `b10evt_${b10Sha256(`report:${reportId}`).slice(0, 28)}`;
        const evt: B10ShareEventRecord = {
          eventId: evtId,
          tenantId: resolved.sys.tenantId,
          shareId: resolved.storedShare.shareId,
          workId: resolved.storedShare.workId,
          eventType: "report",
          viewerFingerprintSha256,
          channel: reason,
          occurredAt: nowIso,
        };
        try {
          await this.runtime.createRecord(resolved.sys, {
            collection: B10_SHARE_EVENTS_COLLECTION,
            id: evtId,
            processingPurpose: "sharing",
            ownerActorId: resolved.storedShare.ownerActorId,
            participantIds: [],
            data: evt as unknown as JsonObject,
            idempotencyKey: `b10-rpt-evt:${evtId}`,
          });
        } catch (err) {
          if (!(err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code))) {
            throw err;
          }
        }

        await this.runtime.appendAudit(resolved.sys, {
          action: "sharing.b10.share_reported_suspended",
          resourceType: B10_SHARES_COLLECTION,
          resourceId: stored.shareId,
          details: {
            reportId,
            reason,
            reporterFingerprintSha256: viewerFingerprintSha256,
            receiptId: rcpt.receiptId,
            invalidationLatencyMs: rcpt.invalidationLatencyMs,
            invalidatedWithinSlo: rcpt.invalidatedWithinSlo,
          },
        });

        const publicShareViewId = `shv_${b10Sha256(`ltm.b10.pub-view:${stored.shareId}`).slice(0, 24)}`;
        const publicResult = Object.freeze({
          reportId,
          publicShareViewId,
          shareStatus: "suspended_reported" as const,
          invalidationReceipt: Object.freeze({
            receiptId: rcpt.receiptId,
            trigger: "safety_report_suspended" as const,
            embedFrameDisabled: true as const,
            targetSloSeconds: rcpt.targetSloSeconds,
            invalidationLatencyMs: rcpt.invalidationLatencyMs,
            invalidatedWithinSlo: rcpt.invalidatedWithinSlo,
            issuedAt: rcpt.issuedAt,
          }),
        });
        assertB10PublicSharePayloadMinimized(publicResult);
        return publicResult;
      } catch (err) {
        if (err instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(err.code)) {
          continue;
        }
        throw err;
      }
    }

    throw new DomainError("VERSION_CONFLICT", "Concurrent report contention; retry", { retryable: true });
  }

  async listShareEventsForOwner(
    actor: ActorContext,
    shareIdRaw: unknown,
  ): Promise<readonly B10ShareEventRecord[]> {
    assertAllowedB10Purpose(actor);
    const share = await this.getShareForOwner(actor, shareIdRaw);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const events: B10ShareEventRecord[] = [];
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage<JsonObject>(sys, {
        collection: B10_SHARE_EVENTS_COLLECTION,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        const evt = rec.data as unknown as B10ShareEventRecord;
        if (evt.shareId === share.shareId && (B10_SHARE_EVENT_TYPES as readonly string[]).includes(evt.eventType)) {
          events.push(evt);
        }
      }
      if (page.nextCursor === undefined) break;
      cursor = page.nextCursor;
    }
    return Object.freeze(events);
  }
}
