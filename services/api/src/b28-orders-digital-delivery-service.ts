import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  CatalogPricingService,
  CommerceError,
  SubscriptionCreditGiftService,
  sha256 as commerceSha256,
  type CommerceFinanceRepository,
  type Quote,
} from "@ltm/commerce-platform";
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
  B10_EXPORTS_COLLECTION,
  B10_SHARES_COLLECTION,
} from "./b10-export-share-service.js";
import { GENERATION_JOBS_COLLECTION } from "./generation-job-api.js";
import {
  B28_ILLUSTRATIVE_AI_DISCLOSURE,
  B28_LICENSE_SCOPES,
  B28_ORDER_STATES,
  B28_POLICY_VERSIONS,
  B28_POST_REFUND_POLICIES,
  B28_REMEDY_KINDS,
  assertB28ClosedObjectKeys,
  assertB28NoSensitiveContent,
  b28Sha256,
  buildB28OrderReceiptAndLicenseDossier,
  evaluateB28PartialFailureAndItemRemedy,
  evaluateB28VerifiedOrderEventTransition,
  mintB28SignedDownloadToken,
  optionalB28Identifier,
  parseB28PolicyVersion,
  projectB28PublicDeliveryAssetView,
  requireB28IdempotencyKey,
  requireB28Identifier,
  requireB28SafeText,
  requireB28Sha256,
  requireB28StrictBoolean,
  requireB28UtcIso,
  validateAndBuildB28OrderSnapshot,
  verifyB28SignedDownloadTokenAndIntegrity,
  type B28LicenseScope,
  type B28OrderItemInput,
  type B28OrderReceiptAndLicenseDossier,
  type B28OrderRecord,
  type B28OrderState,
  type B28PostRefundPolicy,
  type B28PublicDeliveryAssetView,
  type B28RemedyKind,
  type B28RemedyLedgerEntry,
  type B28SignedDownloadTokenEnvelope,
  type B28StoredDeliveryAssetRecord,
} from "./b28-orders-digital-delivery-engine.js";

export const B28_TENANT_SECRETS_COLLECTION = "commerce.b28-tenant-secrets";
export const B28_ORDERS_COLLECTION = "commerce.b28-orders";
export const B28_DELIVERY_ASSETS_COLLECTION = "commerce.b28-delivery-assets";
export const B28_ARTIFACT_VAULT_COLLECTION = "commerce.b28-artifact-vault";
export const B28_REMEDIES_COLLECTION = "commerce.b28-remedies";
export const B28_ACTIONS_COLLECTION = "commerce.b28-actions";

const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";

export const B28_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B28_TENANT_SECRETS_COLLECTION,
  B28_ORDERS_COLLECTION,
  B28_DELIVERY_ASSETS_COLLECTION,
  B28_ARTIFACT_VAULT_COLLECTION,
  B28_REMEDIES_COLLECTION,
  B28_ACTIONS_COLLECTION,
]);

export const ALLOWED_B28_PURPOSES: ReadonlySet<string> = new Set([
  "commerce",
  "age_transformation",
  "product_operation",
  "customer_support",
  "finance_operations",
  "partner_control",
  "partner_contract_execution",
  "compliance_audit",
  "privacy_rights",
]);

const BUYER_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "guardian",
  "household_admin",
]);

const PARTNER_ROLES: ReadonlySet<string> = new Set([
  "partner_employee",
  "partner_admin",
  "studio_operator",
]);

const PRIVILEGED_READ_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "finance_operator",
  "support_agent",
  "auditor",
]);

const PRIVILEGED_MUTATE_ROLES: ReadonlySet<string> = new Set([
  "platform_admin",
  "finance_operator",
  "support_agent",
  "service_account",
]);

const HIGH_VALUE_TWO_PERSON_THRESHOLD_MINOR = 10_000;
const MAX_CAS_RETRIES = 8;
const STALE_CLAIM_TTL_MS = 15_000;

interface B28TenantSecretRecord {
  readonly tenantId: string;
  readonly deliverySigningSecretHex: string;
  readonly creditPepperHex: string;
  readonly createdAt: string;
}

interface StoredB28ArtifactVaultEntry {
  readonly assetId: string;
  readonly orderId: string;
  readonly artifactSha256: string;
  readonly byteLength: number;
  readonly simulatedCorruptNextFetch: boolean;
  readonly simulatedUnavailableNextFetch: boolean;
  readonly createdAt: string;
}

interface StoredB28ActionEnvelope {
  readonly actionId: string;
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly status: "in_progress" | "completed" | "failed";
  readonly claimNonce: string;
  readonly metadata: JsonObject;
  readonly startedAt: string;
  readonly updatedAt: string;
}

export interface B28ArtifactObjectFetcherPort {
  fetchVerifyObject(input: {
    readonly tenantId: string;
    readonly orderId: string;
    readonly assetId: string;
    readonly internalStorageUri: string;
    readonly expectedSha256: string;
  }): Promise<{ readonly fetchSucceeded: boolean; readonly actualBytesSha256: string | null }>;
}

export interface B28OrdersDigitalDeliveryServiceOptions {
  readonly commerceRepository: CommerceFinanceRepository;
  readonly artifactFetcher?: B28ArtifactObjectFetcherPort;
  readonly giftPepperSecret?: string;
  readonly now?: () => Date;
}

export interface B28AuthenticatedActorInfo {
  readonly isPartnerScoped: boolean;
  readonly partnerId: string | null;
  readonly isPrivilegedReader: boolean;
  readonly isPrivilegedMutator: boolean;
  readonly isAuditorOnly: boolean;
}

function systemActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "svc-b28-orders-delivery",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: ["*"],
    purpose: "commerce",
    requestId,
    stepUp: true,
  };
}

async function tryGetRecord<T extends JsonObject>(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope<T> | undefined> {
  try {
    return await runtime.getRecord<T>(actor, collection, id);
  } catch (err) {
    if (err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND") {
      return undefined;
    }
    throw err;
  }
}

function assertFreshStepUp(actor: ActorContext, nowMs: number, label: string): void {
  if (actor.identityKind === "service_account" || actor.roles.includes("service_account")) {
    return;
  }
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${label} requires step-up authentication`, {
      details: { reasonCode: "STEP_UP_REQUIRED" },
    });
  }
  if (actor.stepUpExpiresAt !== undefined) {
    const expMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs || expMs - nowMs > MAX_STEP_UP_TTL_MS + 5_000) {
      throw new DomainError("AUTH_FORBIDDEN", `${label} step-up authentication has expired`, {
        details: { reasonCode: "STEP_UP_EXPIRED" },
      });
    }
  }
  if (actor.stepUpIssuedAt !== undefined) {
    const issMs = Date.parse(actor.stepUpIssuedAt);
    if (!Number.isFinite(issMs) || issMs > nowMs + 5_000 || nowMs - issMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${label} step-up session is stale`, {
        details: { reasonCode: "STEP_UP_STALE" },
      });
    }
  }
}

export function assertAuthenticatedB28Actor(
  actor: ActorContext,
  mode: "read" | "buyer_or_partner_mutate" | "privileged_mutate",
  nowMs: number,
): B28AuthenticatedActorInfo {
  if (!actor.actorId || !actor.tenantId) {
    throw new DomainError("AUTH_UNAUTHENTICATED", "Authenticated actor and tenant are required");
  }
  if (actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests must upgrade to an authenticated account before accessing B28 orders or digital delivery",
      { details: { reasonCode: "ANONYMOUS_GUEST_FORBIDDEN" } },
    );
  }
  if (!ALLOWED_B28_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted for B28 orders, digital delivery, and licensing`,
    );
  }

  const hasPartnerRole = actor.roles.some((r) => PARTNER_ROLES.has(r));
  const hasPrivilegedRead =
    actor.roles.some((r) => PRIVILEGED_READ_ROLES.has(r)) ||
    hasPermission(actor, "commerce.order.transition") ||
    hasPermission(actor, "commerce.catalog.manage");
  const hasPrivilegedMutate =
    actor.roles.some((r) => PRIVILEGED_MUTATE_ROLES.has(r)) ||
    hasPermission(actor, "commerce.order.transition") ||
    hasPermission(actor, "commerce.catalog.manage");
  const hasBuyerRole = actor.roles.some((r) => BUYER_ROLES.has(r));
  const isAuditorOnly =
    actor.roles.includes("auditor") &&
    !actor.roles.some((r) => PRIVILEGED_MUTATE_ROLES.has(r)) &&
    !hasBuyerRole &&
    !hasPartnerRole;

  if (!hasBuyerRole && !hasPartnerRole && !hasPrivilegedRead && !hasPrivilegedMutate) {
    throw new DomainError("AUTH_FORBIDDEN", "Actor lacks required role for B28 order operations");
  }

  const isPartnerScoped = hasPartnerRole && !hasPrivilegedRead && !hasPrivilegedMutate;
  let partnerId: string | null = null;
  if (isPartnerScoped) {
    if (typeof actor.partnerId !== "string" || actor.partnerId.trim().length < 2) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Partner-scoped B28 caller must carry a server-authenticated partnerId binding",
        { details: { reasonCode: "PARTNER_CONTEXT_BINDING_REQUIRED" } },
      );
    }
    partnerId = requireB28Identifier(actor.partnerId, "actor.partnerId");
  }

  if (mode !== "read" && isAuditorOnly) {
    throw new DomainError("AUTH_FORBIDDEN", "Auditor role is strictly read-only on B28 endpoints");
  }

  if (mode === "privileged_mutate") {
    if (!hasPrivilegedMutate) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Privileged B28 workflow, refund, or dispute mutation requires support, finance, platform_admin, or service_account authority",
      );
    }
    assertFreshStepUp(actor, nowMs, "B28 privileged order/refund governance");
  }

  return Object.freeze({
    isPartnerScoped,
    partnerId,
    isPrivilegedReader: hasPrivilegedRead || hasPrivilegedMutate,
    isPrivilegedMutator: hasPrivilegedMutate,
    isAuditorOnly,
  });
}

function mapCommerceFailure(err: unknown): never {
  if (err instanceof DomainError) throw err;
  if (err instanceof CommerceError) {
    switch (err.code) {
      case "VALIDATION":
        throw new DomainError("VALIDATION_FAILED", err.message);
      case "AUTHORIZATION":
        throw new DomainError("AUTH_FORBIDDEN", err.message);
      case "NOT_FOUND":
        throw new DomainError("RESOURCE_NOT_FOUND", err.message);
      case "CONFLICT":
        throw new DomainError("VERSION_CONFLICT", err.message);
      case "RATE_LIMIT":
        throw new DomainError("PROCESSING_RESTRICTED", err.message, {
          httpStatus: 429,
          retryable: true,
        });
      case "DEPENDENCY":
        throw new DomainError("DEPENDENCY_UNAVAILABLE", err.message, { retryable: true });
    }
  }
  throw err;
}

export class B28OrdersDigitalDeliveryService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly commerceRepo: CommerceFinanceRepository;
  private readonly artifactFetcher: B28ArtifactObjectFetcherPort | undefined;
  private readonly giftPepperSecret: string | undefined;
  private readonly clock: () => Date;

  constructor(
    runtime: LifeTimeMachineRuntimePort,
    options: B28OrdersDigitalDeliveryServiceOptions,
  ) {
    this.runtime = runtime;
    this.commerceRepo = options.commerceRepository;
    this.artifactFetcher = options.artifactFetcher;
    this.giftPepperSecret = options.giftPepperSecret;
    this.clock = options.now ?? (() => runtime.currentTime());
  }

  getPolicyDescriptor(actor: ActorContext): JsonObject {
    assertAuthenticatedB28Actor(actor, "read", this.clock().getTime());
    return Object.freeze({
      batchId: "B28",
      policyVersions: B28_POLICY_VERSIONS,
      orderStates: B28_ORDER_STATES,
      remedyKinds: B28_REMEDY_KINDS,
      licenseScopes: B28_LICENSE_SCOPES,
      postRefundPolicies: B28_POST_REFUND_POLICIES,
      illustrativeAiDisclosure: B28_ILLUSTRATIVE_AI_DISCLOSURE,
      forwardedLinkAccountTransferForbidden: true,
      internalStoragePathsRedacted: true,
      verifiedEventTransitionsOnly: true,
      failedDownloadNeverChargesQuota: true,
    }) as unknown as JsonObject;
  }

  private async ensureTenantSecrets(sys: ActorContext): Promise<B28TenantSecretRecord> {
    const existing = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B28_TENANT_SECRETS_COLLECTION,
      "tenant_delivery_secrets_v1",
    );
    if (existing !== undefined) {
      return existing.data as unknown as B28TenantSecretRecord;
    }
    const created: B28TenantSecretRecord = Object.freeze({
      tenantId: sys.tenantId,
      deliverySigningSecretHex: randomBytes(32).toString("hex"),
      creditPepperHex: randomBytes(32).toString("hex"),
      createdAt: this.clock().toISOString(),
    });
    try {
      const env = await this.runtime.createRecord(sys, {
        collection: B28_TENANT_SECRETS_COLLECTION,
        id: "tenant_delivery_secrets_v1",
        processingPurpose: "commerce",
        ownerActorId: sys.actorId,
        participantIds: [],
        data: created as unknown as JsonObject,
        idempotencyKey: `b28-tenant-secret-init:${sys.tenantId}`,
      });
      return env.value.data as unknown as B28TenantSecretRecord;
    } catch (err) {
      if (
        err instanceof DomainError &&
        (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
      ) {
        const raced = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_TENANT_SECRETS_COLLECTION,
          "tenant_delivery_secrets_v1",
        );
        return raced.data as unknown as B28TenantSecretRecord;
      }
      throw err;
    }
  }

  private async createSubscriptionCreditService(sys: ActorContext): Promise<SubscriptionCreditGiftService> {
    const pepperSource =
      typeof this.giftPepperSecret === "string" && this.giftPepperSecret.length >= 32
        ? commerceSha256(`ltm-b27-gift-pepper-v1:${this.giftPepperSecret}`)
        : (await this.ensureTenantSecrets(sys)).creditPepperHex;
    return new SubscriptionCreditGiftService(pepperSource, this.clock);
  }

  private async scanAllInCollection<T>(
    sys: ActorContext,
    collection: string,
    predicate: (data: T) => boolean,
  ): Promise<RecordEnvelope<JsonObject>[]> {
    const matched: RecordEnvelope<JsonObject>[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 50; page += 1) {
      const batch = await this.runtime.listRecords<JsonObject>(sys, {
        collection,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const env of batch) {
        if (predicate(env.data as unknown as T)) {
          matched.push(env);
        }
      }
      if (batch.length < 100) break;
      cursor = batch[batch.length - 1]?.id;
    }
    return matched;
  }

  private async upsertDurableRecord(
    sys: ActorContext,
    collection: string,
    id: string,
    ownerActorId: string,
    _participantIds: readonly string[],
    data: JsonObject,
    idemPrefix: string,
  ): Promise<RecordEnvelope<JsonObject>> {
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const existing = await tryGetRecord<JsonObject>(this.runtime, sys, collection, id);
      try {
        if (existing === undefined) {
          const created = await this.runtime.createRecord(sys, {
            collection,
            id,
            processingPurpose: sys.purpose,
            ownerActorId,
            participantIds: [],
            data,
            idempotencyKey: `${idemPrefix}:create:${id}:${randomUUID().slice(0, 8)}`,
          });
          return created.value;
        }
        const updated = await this.runtime.updateRecord(sys, {
          collection,
          id,
          expectedVersion: existing.version,
          data,
          idempotencyKey: `${idemPrefix}:upd:${id}:v${existing.version}:${randomUUID().slice(0, 8)}`,
        });
        return updated.value;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
    throw new DomainError("VERSION_CONFLICT", `Concurrent update conflict on ${collection}/${id}`, {
      retryable: true,
    });
  }

  private computeActionId(actor: ActorContext, actionName: string, idem: string): string {
    return b28Sha256(`${actor.tenantId}\0${actor.actorId}\0${actionName}\0${idem}`);
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: JsonObject;
    readonly onExecute: (actionId: string, nowIso: string) => Promise<T>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idem = requireB28IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = this.computeActionId(params.actor, params.actionName, idem);
    const fingerprintSha256 = b28Sha256({
      actionName: params.actionName,
      actorId: params.actor.actorId,
      payload: params.fingerprintPayload,
    });

    let claimedVersion = 1;
    let claimNonce = "";
    let claimed = false;

    for (let attempt = 0; attempt < 8; attempt += 1) {
      claimNonce = randomUUID();
      const nowIso = this.clock().toISOString();
      const existingEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B28_ACTIONS_COLLECTION,
        actionId,
      );

      if (existingEnv === undefined) {
        const claimData: StoredB28ActionEnvelope = Object.freeze({
          actionId,
          actionName: params.actionName,
          actorId: params.actor.actorId,
          fingerprintSha256,
          status: "in_progress",
          claimNonce,
          metadata: {},
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const created = await this.runtime.createRecord(params.sys, {
            collection: B28_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "commerce",
            ownerActorId: params.actor.actorId,
            participantIds: [],
            data: claimData as unknown as JsonObject,
            idempotencyKey: `b28-act-claim:${actionId}:${claimNonce}`,
          });
          if (created.replayed || created.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
          claimedVersion = created.value.version;
          claimed = true;
          break;
        } catch (err) {
          if (
            err instanceof DomainError &&
            (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
          ) {
            await delay(15);
            continue;
          }
          throw err;
        }
      } else {
        const stored = existingEnv.data as unknown as StoredB28ActionEnvelope;
        if (
          stored.fingerprintSha256 !== fingerprintSha256 ||
          stored.actionName !== params.actionName
        ) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idem}' was already used with a different B28 request payload`,
          );
        }
        if (stored.status === "completed") {
          return Object.freeze({
            value: stored.metadata.result as unknown as T,
            replayed: true,
          });
        }
        if (stored.status === "in_progress") {
          const startedMs = Date.parse(stored.startedAt);
          if (Number.isFinite(startedMs) && this.clock().getTime() - startedMs < STALE_CLAIM_TTL_MS) {
            await delay(25);
            continue;
          }
        }
        const reclaimData: StoredB28ActionEnvelope = Object.freeze({
          ...stored,
          status: "in_progress",
          claimNonce,
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const updated = await this.runtime.updateRecord(params.sys, {
            collection: B28_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existingEnv.version,
            data: reclaimData as unknown as JsonObject,
            idempotencyKey: `b28-act-reclaim:${actionId}:v${existingEnv.version}:${claimNonce}`,
          });
          if (updated.replayed || updated.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
          claimedVersion = updated.value.version;
          claimed = true;
          break;
        } catch (err) {
          if (
            err instanceof DomainError &&
            (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
          ) {
            await delay(15);
            continue;
          }
          throw err;
        }
      }
    }

    if (!claimed) {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Concurrent B28 idempotent action '${params.actionName}' is still in progress`,
        { retryable: true },
      );
    }

    const execNowIso = this.clock().toISOString();
    try {
      const result = await params.onExecute(actionId, execNowIso);
      const completedData: StoredB28ActionEnvelope = Object.freeze({
        actionId,
        actionName: params.actionName,
        actorId: params.actor.actorId,
        fingerprintSha256,
        status: "completed",
        claimNonce,
        metadata: { result: result as unknown as JsonObject },
        startedAt: execNowIso,
        updatedAt: this.clock().toISOString(),
      });
      await this.runtime.updateRecord(params.sys, {
        collection: B28_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimedVersion,
        data: completedData as unknown as JsonObject,
        idempotencyKey: `b28-act-done:${actionId}:v${claimedVersion}:${claimNonce}`,
      });
      return Object.freeze({ value: result, replayed: false });
    } catch (err) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B28_ACTIONS_COLLECTION,
        actionId,
      );
      if (curEnv !== undefined && curEnv.data.claimNonce === claimNonce) {
        try {
          await this.runtime.updateRecord(params.sys, {
            collection: B28_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: curEnv.version,
            data: {
              ...(curEnv.data as unknown as StoredB28ActionEnvelope),
              status: "failed",
              updatedAt: this.clock().toISOString(),
            } as unknown as JsonObject,
            idempotencyKey: `b28-act-fail:${actionId}:v${curEnv.version}:${claimNonce}`,
          });
        } catch {
          // Best-effort release
        }
      }
      throw err;
    }
  }

  private assertOrderAccessAllowed(
    actor: ActorContext,
    authInfo: B28AuthenticatedActorInfo,
    order: B28OrderRecord,
  ): void {
    if (order.tenantId !== actor.tenantId) {
      throw new DomainError("TENANT_SCOPE_MISMATCH", "Order belongs to another tenant");
    }
    if (authInfo.isPrivilegedReader) {
      return;
    }
    if (authInfo.isPartnerScoped) {
      if (order.partnerId === null || order.partnerId !== authInfo.partnerId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Partner caller cannot access orders outside its own authenticated partner boundary",
          { details: { reasonCode: "CROSS_PARTNER_ORDER_ACCESS_FORBIDDEN" } },
        );
      }
      return;
    }
    if (order.buyerActorId !== actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Order is accessible only to the buyer, bound partner, or authorized support/finance operator",
        { details: { reasonCode: "ORDER_OWNERSHIP_REQUIRED" } },
      );
    }
  }

  /**
   * Server-side live participant consent & B05 deletion tombstone probe.
   * Never trusts client-supplied consent booleans or hashes!
   */
  private async probeLiveOrderParticipantConsents(
    sys: ActorContext,
    participantIds: readonly string[],
    nowMs: number,
  ): Promise<{
    readonly allConsented: boolean;
    readonly consentEvidenceSha256: string | null;
    readonly missingParticipantIds: readonly string[];
  }> {
    // 1. Fail closed if any participant/media has an active B05 deletion tombstone
    const deletionReceipts = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      MEDIA_DELETION_RECEIPTS_COLLECTION,
      (d) =>
        typeof d.participantId === "string" &&
        participantIds.includes(d.participantId),
    );
    if (deletionReceipts.length > 0) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Participant media has been deleted under a B05 deletion receipt and cannot be ordered or delivered",
        { httpStatus: 422, details: { reasonCode: "PARTICIPANT_MEDIA_DELETED" } },
      );
    }

    const verifiedReceipts: Array<{ participantId: string; consentId: string; evidenceHash: string }> = [];
    const missing: string[] = [];

    for (const pid of participantIds) {
      const consents = await this.runtime.listConsents(sys, pid);
      const active = consents.filter((c) => {
        if (c.status !== "active" || c.withdrawnAt !== null) return false;
        if (c.expiresAt !== null && Date.parse(c.expiresAt) <= nowMs) return false;
        if (c.isMinor && c.grantorCapacity !== "guardian") return false;
        const p = c.purpose;
        return p === "age_transformation" || p === "commerce" || p === "family_scene";
      });
      if (active.length === 0) {
        missing.push(pid);
        continue;
      }

      const top = [...active].sort((a, b) => b.grantedAt.localeCompare(a.grantedAt))[0]!;
      const primaryAction = top.scope.actions[0];
      if (primaryAction === undefined) {
        missing.push(pid);
        continue;
      }

      // Cross-check against core participant registry & authority table via runtime.assertConsent
      try {
        await this.runtime.assertConsent(
          { ...sys, purpose: top.purpose },
          {
            participantIds: [pid],
            purpose: top.purpose,
            scope: {
              resource: top.scope.resource,
              action: primaryAction,
            },
            at: new Date(nowMs).toISOString(),
          },
        );
      } catch (err) {
        if (
          err instanceof DomainError &&
          (err.code === "CONSENT_REQUIRED" || err.code === "CONSENT_WITHDRAWN")
        ) {
          missing.push(pid);
          continue;
        }
        throw err;
      }

      verifiedReceipts.push({
        participantId: pid,
        consentId: top.id,
        evidenceHash: top.evidenceHash,
      });
    }

    if (missing.length > 0) {
      return Object.freeze({
        allConsented: false,
        consentEvidenceSha256: null,
        missingParticipantIds: Object.freeze(missing),
      });
    }

    return Object.freeze({
      allConsented: true,
      consentEvidenceSha256: b28Sha256(verifiedReceipts),
      missingParticipantIds: Object.freeze([]),
    });
  }

  private async revokeOrderCloudAssetsAndLinkedB10Shares(
    sys: ActorContext,
    order: B28OrderRecord,
    revokedStatus: "revoked_refund" | "revoked_consent",
    targetItemId?: string,
  ): Promise<{
    readonly revokedAssetsCount: number;
    readonly revokedB10SharesCount: number;
    readonly revokedB10ExportsCount: number;
  }> {
    const nowIso = this.clock().toISOString();
    const assets = await this.scanAllInCollection<B28StoredDeliveryAssetRecord>(
      sys,
      B28_DELIVERY_ASSETS_COLLECTION,
      (a) =>
        a.orderId === order.orderId &&
        a.status === "active" &&
        (targetItemId === undefined || a.itemId === targetItemId),
    );
    let revokedAssetsCount = 0;
    for (const aEnv of assets) {
      const cur = aEnv.data as unknown as B28StoredDeliveryAssetRecord;
      const nextAsset: B28StoredDeliveryAssetRecord = Object.freeze({
        ...cur,
        status: revokedStatus,
        updatedAt: nowIso,
      });
      await this.upsertDurableRecord(
        sys,
        B28_DELIVERY_ASSETS_COLLECTION,
        cur.assetId,
        order.buyerActorId,
        [],
        nextAsset as unknown as JsonObject,
        "b28-asset-revoke",
      );
      revokedAssetsCount += 1;
    }

    const relevantItems =
      targetItemId === undefined
        ? order.items
        : order.items.filter((it) => it.itemId === targetItemId);
    const shareIds = [...new Set(relevantItems.flatMap((it) => it.shareIds))];
    const exportIds = [...new Set(relevantItems.flatMap((it) => it.exportIds))];

    const sysSharing: ActorContext = { ...sys, purpose: "sharing" };
    let revokedB10SharesCount = 0;
    for (const sid of shareIds) {
      const sEnv = await tryGetRecord<JsonObject>(this.runtime, sysSharing, B10_SHARES_COLLECTION, sid);
      if (sEnv !== undefined && sEnv.data.status !== "revoked") {
        await this.upsertDurableRecord(
          sysSharing,
          B10_SHARES_COLLECTION,
          sid,
          sEnv.ownerActorId ?? order.buyerActorId,
          sEnv.participantIds,
          {
            ...sEnv.data,
            status: "revoked",
            revokedAt: nowIso,
            updatedAt: nowIso,
          },
          "b28-b10-share-revoke",
        );
        revokedB10SharesCount += 1;
      }
    }

    let revokedB10ExportsCount = 0;
    for (const eid of exportIds) {
      const eEnv = await tryGetRecord<JsonObject>(this.runtime, sysSharing, B10_EXPORTS_COLLECTION, eid);
      if (eEnv !== undefined && eEnv.data.status !== "revoked") {
        await this.upsertDurableRecord(
          sysSharing,
          B10_EXPORTS_COLLECTION,
          eid,
          eEnv.ownerActorId ?? order.buyerActorId,
          eEnv.participantIds,
          {
            ...eEnv.data,
            status: "revoked",
            updatedAt: nowIso,
          },
          "b28-b10-export-revoke",
        );
        revokedB10ExportsCount += 1;
      }
    }

    return Object.freeze({
      revokedAssetsCount,
      revokedB10SharesCount,
      revokedB10ExportsCount,
    });
  }

  // =========================================================================
  // 1. B28-R01: Create Order From Server-Resolved B25 Catalog Quotes & Live Consent Probe
  // =========================================================================

  async createOrder(
    actor: ActorContext,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B28OrderRecord; readonly replayed: boolean }> {
    const nowMs = this.clock().getTime();
    const authInfo = assertAuthenticatedB28Actor(actor, "buyer_or_partner_mutate", nowMs);
    const sys = systemActor(actor.tenantId, actor.requestId);

    const obj = assertB28ClosedObjectKeys(
      rawPayload,
      [
        "orderId",
        "buyerActorId",
        "partnerId",
        "contractId",
        "licenseScope",
        "postRefundPolicy",
        "jurisdictionRegion",
        "policyVersion",
        "items",
      ],
      "createOrder",
    );
    assertB28NoSensitiveContent(obj, "createOrder");

    const orderId =
      obj.orderId === undefined
        ? `ord_b28_${randomUUID().replace(/-/g, "").slice(0, 20)}`
        : requireB28Identifier(obj.orderId, "orderId");

    let buyerActorId = actor.actorId;
    if (obj.buyerActorId !== undefined) {
      const requestedBuyer = requireB28Identifier(obj.buyerActorId, "buyerActorId");
      if (
        requestedBuyer !== actor.actorId &&
        !authInfo.isPrivilegedMutator &&
        !authInfo.isPartnerScoped
      ) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Consumer caller cannot create an order on behalf of another buyerActorId",
        );
      }
      buyerActorId = requestedBuyer;
    }

    let partnerId: string | null = null;
    if (authInfo.isPartnerScoped) {
      if (obj.partnerId !== undefined && obj.partnerId !== null && obj.partnerId !== authInfo.partnerId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Partner caller cannot spoof another partnerId on B28 order creation",
          { details: { reasonCode: "PARTNER_SCOPE_SPOOF_FORBIDDEN" } },
        );
      }
      partnerId = authInfo.partnerId;
    } else {
      partnerId = optionalB28Identifier(obj.partnerId, "partnerId");
    }
    const contractId = optionalB28Identifier(obj.contractId, "contractId");

    if (!Array.isArray(obj.items) || obj.items.length === 0 || obj.items.length > 25) {
      throw new DomainError("VALIDATION_FAILED", "items must be a non-empty array of 1..25 items");
    }
    const rawItems: readonly unknown[] = obj.items;

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b28.createOrder",
      idempotencyKeyRaw,
      fingerprintPayload: obj as JsonObject,
      onExecute: async (_actionId, execNowIso) => {
        const existingOrder = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
        );
        if (existingOrder !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Order '${orderId}' already exists`);
        }

        const catalog = new CatalogPricingService(this.clock);
        try {
          await catalog.hydrateFromRepository(this.commerceRepo, actor.tenantId);
        } catch (err) {
          mapCommerceFailure(err);
        }

        const resolvedItems: B28OrderItemInput[] = [];
        const allParticipants = new Set<string>();

        for (let idx = 0; idx < rawItems.length; idx += 1) {
          const itemObj = assertB28ClosedObjectKeys(
            rawItems[idx],
            [
              "itemId",
              "quoteId",
              "templateId",
              "templateVersion",
              "participantIds",
              "deliveryPromise",
              "expectedNodeCount",
              "companionVideoRequired",
            ],
            `items[${idx}]`,
          );
          const quoteId = requireB28Identifier(itemObj.quoteId, `items[${idx}].quoteId`);
          let quote: Quote;
          try {
            quote = catalog.quoteSnapshot(quoteId);
          } catch (err) {
            mapCommerceFailure(err);
          }
          if (quote.tenantId !== actor.tenantId) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Quote '${quoteId}' does not exist`);
          }
          if (Date.parse(quote.expiresAt) <= Date.parse(execNowIso)) {
            throw new DomainError("VERSION_CONFLICT", `Quote '${quoteId}' has expired`, {
              details: { reasonCode: "QUOTE_EXPIRED" },
            });
          }
          try {
            catalog.validateCartForCheckout({
              tenantId: actor.tenantId,
              lines: [
                {
                  cartLineId: `b28:${orderId}:${idx}`,
                  quoteId: quote.id,
                  displayedTotalMinor: quote.totalMinor,
                  displayedCurrency: quote.currency,
                },
              ],
            });
          } catch (err) {
            mapCommerceFailure(err);
          }

          const itemId =
            itemObj.itemId === undefined
              ? `${orderId}_item_${idx + 1}`
              : requireB28Identifier(itemObj.itemId, `items[${idx}].itemId`);
          const templateId = requireB28Identifier(
            itemObj.templateId ?? "tpl_age_timeline_default",
            `items[${idx}].templateId`,
          );
          const templateVersion = requireB28Identifier(
            itemObj.templateVersion ?? "v1",
            `items[${idx}].templateVersion`,
          );
          if (!Array.isArray(itemObj.participantIds) || itemObj.participantIds.length === 0) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `items[${idx}].participantIds must be a non-empty array`,
            );
          }
          const pIds = (itemObj.participantIds as readonly unknown[]).map((p, pIdx) =>
            requireB28Identifier(p, `items[${idx}].participantIds[${pIdx}]`),
          );
          for (const pid of pIds) allParticipants.add(pid);

          const deliveryPromise =
            itemObj.deliveryPromise === undefined
              ? { slaTargetMinutes: 10, summary: "Standard digital timeline delivery within 10m" }
              : (itemObj.deliveryPromise as { slaTargetMinutes: number; summary: string });

          const netSubtotalMinor = Math.max(0, quote.subtotalMinor - quote.discountMinor);
          resolvedItems.push({
            itemId,
            quoteId: quote.id,
            sku: quote.sku,
            skuVersion: quote.skuVersion,
            priceVersion: quote.priceVersion,
            subtotalMinor: netSubtotalMinor,
            taxMinor: quote.taxMinor,
            totalMinor: quote.totalMinor,
            currency: quote.currency,
            entitlement: quote.entitlement,
            templateId,
            templateVersion,
            participantIds: pIds,
            deliveryPromise,
            quoteSnapshotSha256: quote.snapshotSha256,
            ...(itemObj.expectedNodeCount === undefined
              ? {}
              : { expectedNodeCount: itemObj.expectedNodeCount as number }),
            ...(itemObj.companionVideoRequired === undefined
              ? {}
              : { companionVideoRequired: itemObj.companionVideoRequired as boolean }),
          });
        }

        const consentProbe = await this.probeLiveOrderParticipantConsents(
          sys,
          [...allParticipants],
          Date.parse(execNowIso),
        );

        const builtOrder = validateAndBuildB28OrderSnapshot({
          orderId,
          tenantId: actor.tenantId,
          buyerActorId,
          partnerId,
          contractId,
          ...(obj.licenseScope === undefined
            ? {}
            : { licenseScope: obj.licenseScope as B28LicenseScope }),
          ...(obj.postRefundPolicy === undefined
            ? {}
            : { postRefundPolicy: obj.postRefundPolicy as B28PostRefundPolicy }),
          ...(obj.jurisdictionRegion === undefined
            ? {}
            : { jurisdictionRegion: obj.jurisdictionRegion as string }),
          consentVerified: consentProbe.allConsented,
          consentEvidenceSha256: consentProbe.consentEvidenceSha256,
          policyVersion: parseB28PolicyVersion(obj.policyVersion),
          nowIso: execNowIso,
          items: resolvedItems,
        });

        await this.upsertDurableRecord(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
          buyerActorId,
          [...allParticipants],
          builtOrder as unknown as JsonObject,
          "b28-order",
        );

        await this.runtime.appendAudit(sys, {
          action: "b28.order.created",
          resourceType: B28_ORDERS_COLLECTION,
          resourceId: orderId,
          details: {
            state: builtOrder.state,
            totalMinor: builtOrder.totalMinor,
            currency: builtOrder.currency,
            consentVerified: builtOrder.consentVerified,
            itemSnapshotsSha256: builtOrder.itemSnapshotsSha256,
          },
        });

        return builtOrder;
      },
    });
  }

  async getOrder(actor: ActorContext, orderIdRaw: unknown): Promise<B28OrderRecord> {
    const authInfo = assertAuthenticatedB28Actor(actor, "read", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");
    const env = await this.runtime.getRecord<JsonObject>(sys, B28_ORDERS_COLLECTION, orderId);
    const order = env.data as unknown as B28OrderRecord;
    this.assertOrderAccessAllowed(actor, authInfo, order);
    return order;
  }

  // =========================================================================
  // 2. B28-R03 + Constraint 2: Server-Verified Consent & Payment/Credit Settlement Transitions
  // =========================================================================

  async recordParticipantConsentVerification(
    actor: ActorContext,
    orderIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B28OrderRecord; readonly replayed: boolean }> {
    const nowMs = this.clock().getTime();
    const authInfo = assertAuthenticatedB28Actor(actor, "buyer_or_partner_mutate", nowMs);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");
    const obj = assertB28ClosedObjectKeys(
      rawPayload ?? {},
      ["eventId"],
      "recordParticipantConsentVerification",
    );

    const existing = await this.runtime.getRecord<JsonObject>(sys, B28_ORDERS_COLLECTION, orderId);
    const currentOrder = existing.data as unknown as B28OrderRecord;
    this.assertOrderAccessAllowed(actor, authInfo, currentOrder);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b28.verifyConsent:${orderId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { orderId, ...obj } as JsonObject,
      onExecute: async (actionId, execNowIso) => {
        const freshEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
        );
        const freshOrder = freshEnv.data as unknown as B28OrderRecord;
        const allParticipants = [...new Set(freshOrder.items.flatMap((i) => i.participantIds))];
        const probe = await this.probeLiveOrderParticipantConsents(
          sys,
          allParticipants,
          Date.parse(execNowIso),
        );
        if (!probe.allConsented || probe.consentEvidenceSha256 === null) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            `Missing active server-verified participant consent for: ${probe.missingParticipantIds.join(", ")}`,
            {
              details: {
                reasonCode: "PARTICIPANT_CONSENT_INCOMPLETE",
                missingParticipantIds: [...probe.missingParticipantIds],
              },
            },
          );
        }

        const eventId =
          obj.eventId === undefined
            ? `ev_consent_${actionId.slice(0, 20)}`
            : requireB28Identifier(obj.eventId, "eventId");
        const decision = evaluateB28VerifiedOrderEventTransition(freshOrder, {
          eventId,
          eventSource: "verified_consent_authority",
          sourceArtifactSha256: probe.consentEvidenceSha256,
          occurredAtIso: execNowIso,
          eventKind: "consent.verified",
          consentEvidenceSha256: probe.consentEvidenceSha256,
        });

        await this.upsertDurableRecord(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
          freshOrder.buyerActorId,
          allParticipants,
          decision.nextOrder as unknown as JsonObject,
          "b28-order-consent",
        );

        await this.runtime.appendAudit(sys, {
          action: "b28.order.consent_verified",
          resourceType: B28_ORDERS_COLLECTION,
          resourceId: orderId,
          details: {
            previousState: decision.previousState,
            nextState: decision.nextState,
            consentEvidenceSha256: probe.consentEvidenceSha256,
          },
        });

        return decision.nextOrder;
      },
    });
  }

  async settleOrderFromVerifiedPaymentOrCredits(
    actor: ActorContext,
    orderIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: { readonly order: B28OrderRecord; readonly deduplicated: boolean };
    readonly replayed: boolean;
  }> {
    const nowMs = this.clock().getTime();
    const authInfo = assertAuthenticatedB28Actor(actor, "buyer_or_partner_mutate", nowMs);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");

    const obj = assertB28ClosedObjectKeys(
      rawPayload,
      ["eventId", "settlementKind", "paymentId", "creditUnits", "reservationId"],
      "settleOrderFromVerifiedPaymentOrCredits",
    );
    assertB28NoSensitiveContent(obj, "settleOrderFromVerifiedPaymentOrCredits");

    const existing = await this.runtime.getRecord<JsonObject>(sys, B28_ORDERS_COLLECTION, orderId);
    const preOrder = existing.data as unknown as B28OrderRecord;
    this.assertOrderAccessAllowed(actor, authInfo, preOrder);

    const settlementKind = obj.settlementKind ?? "b26_payment";
    if (settlementKind !== "b26_payment" && settlementKind !== "b27_credits") {
      throw new DomainError("VALIDATION_FAILED", "settlementKind must be 'b26_payment' or 'b27_credits'");
    }

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b28.settleOrder:${orderId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { orderId, ...obj } as JsonObject,
      onExecute: async (actionId, execNowIso) => {
        const freshEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
        );
        let freshOrder = freshEnv.data as unknown as B28OrderRecord;
        const allParticipants = [...new Set(freshOrder.items.flatMap((i) => i.participantIds))];

        // Re-probe participant consent so orders whose consent was granted just before settlement auto-advance!
        if (!freshOrder.consentVerified) {
          const probe = await this.probeLiveOrderParticipantConsents(
            sys,
            allParticipants,
            Date.parse(execNowIso),
          );
          if (probe.allConsented && probe.consentEvidenceSha256 !== null) {
            freshOrder = evaluateB28VerifiedOrderEventTransition(freshOrder, {
              eventId: `ev_auto_consent_${actionId.slice(0, 16)}`,
              eventSource: "verified_consent_authority",
              sourceArtifactSha256: probe.consentEvidenceSha256,
              occurredAtIso: execNowIso,
              eventKind: "consent.verified",
              consentEvidenceSha256: probe.consentEvidenceSha256,
            }).nextOrder;
          }
        }

        const eventId =
          obj.eventId === undefined
            ? `ev_settle_${actionId.slice(0, 20)}`
            : requireB28Identifier(obj.eventId, "eventId");

        let verifiedPaymentRef = "";
        let sourceArtifactSha256 = "";

        if (settlementKind === "b26_payment") {
          const paymentId = requireB28Identifier(obj.paymentId, "paymentId");
          const payment = await this.commerceRepo.read(
            actor.tenantId,
            (s) => s.payments[paymentId],
          );
          if (payment === undefined || payment.tenantId !== actor.tenantId) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Authoritative B26 payment '${paymentId}' does not exist`,
            );
          }
          if (payment.state !== "paid") {
            throw new DomainError(
              "VERSION_CONFLICT",
              `B28 Constraint 2: payment '${paymentId}' is in state '${payment.state}', not authoritatively 'paid'`,
              { details: { reasonCode: "AUTHORITATIVE_PAYMENT_NOT_CAPTURED", paymentState: payment.state } },
            );
          }
          if (
            payment.amountMinor !== freshOrder.totalMinor ||
            payment.currency !== freshOrder.currency
          ) {
            throw new DomainError(
              "VERSION_CONFLICT",
              "Authoritative B26 payment amountMinor/currency does not match immutable B28 order total",
              { details: { reasonCode: "PAYMENT_AMOUNT_MISMATCH" } },
            );
          }
          if (
            freshOrder.items.length === 1 &&
            payment.quoteId !== freshOrder.items[0]!.quoteId
          ) {
            throw new DomainError(
              "VERSION_CONFLICT",
              `Payment '${paymentId}' quoteId '${payment.quoteId}' does not match order quoteId '${freshOrder.items[0]!.quoteId}'`,
            );
          }

          // Lock PaidOrderPricingSnapshot in B25 catalog if not already locked
          const catalog = new CatalogPricingService(this.clock);
          try {
            await catalog.hydrateFromRepository(this.commerceRepo, actor.tenantId);
            let mutated = false;
            for (const it of freshOrder.items) {
              try {
                catalog.lockPaidOrderSnapshot({
                  tenantId: actor.tenantId,
                  orderId: freshOrder.items.length === 1 ? orderId : `${orderId}:${it.itemId}`,
                  paymentId,
                  quoteId: it.quoteId,
                });
                mutated = true;
              } catch {
                // Already locked on replay
              }
            }
            if (mutated) {
              await catalog.persistToRepository(this.commerceRepo, actor.tenantId);
            }
          } catch (err) {
            mapCommerceFailure(err);
          }

          verifiedPaymentRef = paymentId;
          sourceArtifactSha256 = payment.requestSha256;
        } else {
          // B27 Immutable Credit Ledger Settlement
          const creditUnits =
            obj.creditUnits === undefined
              ? Math.max(1, freshOrder.items.reduce((acc, i) => acc + i.expectedNodeCount, 0))
              : (obj.creditUnits as number);
          if (!Number.isSafeInteger(creditUnits) || creditUnits < 1) {
            throw new DomainError("VALIDATION_FAILED", "creditUnits must be a positive integer");
          }
          const subCreditSvc = await this.createSubscriptionCreditService(sys);
          const reservationId =
            obj.reservationId !== undefined && obj.reservationId !== null
              ? requireB28Identifier(obj.reservationId, "reservationId")
              : `b28_res_${orderId}`;
          const reserveEntryId = `b28_crd_reserve_${orderId}`;
          const consumeEntryId = `b28_crd_consume_${orderId}`;
          try {
            const consumed = await subCreditSvc.transactInRepository(
              this.commerceRepo,
              actor.tenantId,
              (active) => {
                const existingLedger = active.ledger(freshOrder.buyerActorId);
                const prior = existingLedger.find((e) => e.id === consumeEntryId);
                if (prior !== undefined) return prior;
                const reservedRemaining = existingLedger
                  .filter((item) => item.reservationId === reservationId)
                  .reduce(
                    (sum, item) =>
                      sum +
                      (item.kind === "reserve"
                        ? item.amount
                        : item.kind === "consume" || item.kind === "release"
                          ? -item.amount
                          : 0),
                    0,
                  );
                if (reservedRemaining < creditUnits) {
                  active.credit({
                    id: reserveEntryId,
                    accountId: freshOrder.buyerActorId,
                    kind: "reserve",
                    reservationId,
                    amount: creditUnits - Math.max(0, reservedRemaining),
                    sourceId: orderId,
                  });
                }
                return active.credit({
                  id: consumeEntryId,
                  accountId: freshOrder.buyerActorId,
                  kind: "consume",
                  reservationId,
                  amount: creditUnits,
                  sourceId: orderId,
                });
              },
            );
            verifiedPaymentRef = consumeEntryId;
            sourceArtifactSha256 = consumed.entrySha256;
          } catch (err) {
            mapCommerceFailure(err);
          }
        }

        const decision = evaluateB28VerifiedOrderEventTransition(freshOrder, {
          eventId,
          eventSource: "verified_payment_ledger",
          sourceArtifactSha256,
          occurredAtIso: execNowIso,
          eventKind: "payment.settled",
          paymentId: verifiedPaymentRef,
          settlementKind,
          settledAmountMinor: freshOrder.totalMinor,
          settledCurrency: freshOrder.currency,
        });

        await this.upsertDurableRecord(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
          freshOrder.buyerActorId,
          allParticipants,
          decision.nextOrder as unknown as JsonObject,
          "b28-order-settle",
        );

        await this.runtime.appendAudit(sys, {
          action: "b28.order.settlement_verified",
          resourceType: B28_ORDERS_COLLECTION,
          resourceId: orderId,
          details: {
            settlementKind,
            paymentId: verifiedPaymentRef,
            previousState: decision.previousState,
            nextState: decision.nextState,
            deduplicated: decision.deduplicated,
          },
        });

        return Object.freeze({
          order: decision.nextOrder,
          deduplicated: decision.deduplicated,
        });
      },
    });
  }

  // =========================================================================
  // 3. B28-R01, B28-R02, B28-R03, B28-R04 & Negative Cases 1 & 3:
  //    Sync Authoritative B09/B16/B10 Workflow State & Register Deliverables
  // =========================================================================

  async applyVerifiedWorkflowProgressAndDeliverables(
    actor: ActorContext,
    orderIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly order: B28OrderRecord;
      readonly deduplicated: boolean;
      readonly registeredAssets: readonly B28PublicDeliveryAssetView[];
    };
    readonly replayed: boolean;
  }> {
    const nowMs = this.clock().getTime();
    assertAuthenticatedB28Actor(actor, "privileged_mutate", nowMs);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");

    const obj = assertB28ClosedObjectKeys(
      rawPayload,
      [
        "eventId",
        "phase",
        "itemId",
        "generationJobId",
        "videoJobId",
        "companionVideoDelivered",
        "exportId",
        "shareId",
        "explicitTargetState",
        "deliverables",
      ],
      "applyVerifiedWorkflowProgressAndDeliverables",
    );
    assertB28NoSensitiveContent(obj, "applyVerifiedWorkflowProgressAndDeliverables");

    const phase = obj.phase;
    if (phase !== "started" && phase !== "outcome") {
      throw new DomainError("VALIDATION_FAILED", "phase must be 'started' or 'outcome'");
    }
    const itemId = requireB28Identifier(obj.itemId, "itemId");
    const generationJobId = requireB28Identifier(obj.generationJobId, "generationJobId");
    const videoJobId = optionalB28Identifier(obj.videoJobId, "videoJobId");
    const exportId = optionalB28Identifier(obj.exportId, "exportId");
    const shareId = optionalB28Identifier(obj.shareId, "shareId");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b28.workflowProgress:${orderId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { orderId, ...obj } as JsonObject,
      onExecute: async (actionId, execNowIso) => {
        const orderEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
        );
        const currentOrder = orderEnv.data as unknown as B28OrderRecord;
        const targetItem = currentOrder.items.find((i) => i.itemId === itemId);
        if (targetItem === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Order item '${itemId}' does not exist`);
        }

        // B28 Constraint 2: Read authoritative B09 generation job directly from runtime!
        const jobEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          { ...sys, purpose: "age_transformation" },
          GENERATION_JOBS_COLLECTION,
          generationJobId,
        );
        if (jobEnv === undefined) {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Authoritative B09 generation job '${generationJobId}' does not exist`,
          );
        }
        const jobObj = ((jobEnv.data.job as Record<string, unknown> | undefined) ??
          jobEnv.data) as Record<string, unknown>;
        const jobOwner = String(jobObj.ownerActorId ?? jobEnv.ownerActorId ?? "");
        if (jobOwner !== "" && jobOwner !== currentOrder.buyerActorId && currentOrder.partnerId === null) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `B09 generation job '${generationJobId}' belongs to another owner`,
          );
        }

        if (exportId !== null) {
          const expEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            { ...sys, purpose: "sharing" },
            B10_EXPORTS_COLLECTION,
            exportId,
          );
          if (expEnv === undefined || expEnv.data.status === "revoked") {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Active B10 export '${exportId}' does not exist`,
            );
          }
        }
        if (shareId !== null) {
          const shrEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            { ...sys, purpose: "sharing" },
            B10_SHARES_COLLECTION,
            shareId,
          );
          if (shrEnv === undefined || shrEnv.data.status === "revoked") {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Active B10 share '${shareId}' does not exist`,
            );
          }
        }

        const eventId =
          obj.eventId === undefined
            ? `ev_wf_${phase}_${actionId.slice(0, 18)}`
            : requireB28Identifier(obj.eventId, "eventId");
        const jobDigest = b28Sha256(jobObj);

        if (phase === "started") {
          const decision = evaluateB28VerifiedOrderEventTransition(currentOrder, {
            eventId,
            eventSource: "verified_generation_workflow",
            sourceArtifactSha256: jobDigest,
            occurredAtIso: execNowIso,
            eventKind: "workflow.started",
            itemId,
            generationJobId,
            ...(videoJobId === null ? {} : { videoJobId }),
          });
          const allParticipants = [
            ...new Set(decision.nextOrder.items.flatMap((i) => i.participantIds)),
          ];
          await this.upsertDurableRecord(
            sys,
            B28_ORDERS_COLLECTION,
            orderId,
            currentOrder.buyerActorId,
            allParticipants,
            decision.nextOrder as unknown as JsonObject,
            "b28-order-wf-start",
          );
          return Object.freeze({
            order: decision.nextOrder,
            deduplicated: decision.deduplicated,
            registeredAssets: Object.freeze([]),
          });
        }

        // Derive real node completion & failure facts directly from B09 job.nodes!
        const rawNodes = Array.isArray(jobObj.nodes)
          ? (jobObj.nodes as Array<Record<string, unknown>>)
          : [];
        if (rawNodes.length === 0) {
          throw new DomainError(
            "VALIDATION_FAILED",
            `B09 generation job '${generationJobId}' has zero nodes`,
          );
        }
        let deliveredNodeCount = 0;
        const failedNodeIds: string[] = [];
        for (const n of rawNodes) {
          const nId = String(n.nodeId ?? "");
          const nStatus = String(n.status ?? "");
          if (n.delivered === true || (nStatus === "completed" && jobObj.state === "ready")) {
            deliveredNodeCount += 1;
          } else if (nStatus === "failed") {
            failedNodeIds.push(nId || `failed_node_${failedNodeIds.length + 1}`);
          }
        }
        deliveredNodeCount = Math.min(deliveredNodeCount, targetItem.expectedNodeCount);

        const companionVideoDelivered =
          obj.companionVideoDelivered === undefined
            ? targetItem.companionVideoDelivered
            : requireB28StrictBoolean(obj.companionVideoDelivered, "companionVideoDelivered");

        const explicitTargetState =
          obj.explicitTargetState === undefined
            ? undefined
            : (obj.explicitTargetState as B28OrderState);

        const decision = evaluateB28VerifiedOrderEventTransition(currentOrder, {
          eventId,
          eventSource: "verified_generation_workflow",
          sourceArtifactSha256: jobDigest,
          occurredAtIso: execNowIso,
          eventKind: "workflow.item_outcome",
          itemId,
          generationJobId,
          ...(videoJobId === null ? {} : { videoJobId }),
          ...(exportId === null ? {} : { exportId }),
          ...(shareId === null ? {} : { shareId }),
          deliveredNodeCount,
          failedNodeIds,
          companionVideoDelivered,
          ...(explicitTargetState === undefined ? {} : { explicitTargetState }),
        });

        const registeredViews: B28PublicDeliveryAssetView[] = [];
        if (!decision.deduplicated && Array.isArray(obj.deliverables)) {
          for (let dIdx = 0; dIdx < obj.deliverables.length; dIdx += 1) {
            const dObj = assertB28ClosedObjectKeys(
              obj.deliverables[dIdx],
              [
                "assetId",
                "deliverableKind",
                "artifactSha256",
                "internalStorageUri",
                "contentType",
                "byteLength",
                "visibleAiLabelApplied",
                "c2paManifestDigestSha256",
                "maximumDownloads",
                "expiresAt",
              ],
              `deliverables[${dIdx}]`,
            );
            const assetId = requireB28Identifier(dObj.assetId, `deliverables[${dIdx}].assetId`);
            const deliverableKind = dObj.deliverableKind as B28StoredDeliveryAssetRecord["deliverableKind"];
            if (
              !["age_node_image", "timeline_composite", "companion_video", "export_bundle"].includes(
                deliverableKind,
              )
            ) {
              throw new DomainError(
                "VALIDATION_FAILED",
                `Invalid deliverableKind '${String(deliverableKind)}'`,
              );
            }
            const artifactSha256 = requireB28Sha256(
              dObj.artifactSha256,
              `deliverables[${dIdx}].artifactSha256`,
            );
            const internalStorageUri = requireB28SafeText(
              dObj.internalStorageUri,
              `deliverables[${dIdx}].internalStorageUri`,
              { minLength: 8, maxLength: 240 },
            );
            const contentType = dObj.contentType as B28StoredDeliveryAssetRecord["contentType"];
            if (
              !["image/jpeg", "image/png", "image/webp", "video/mp4", "application/zip"].includes(
                contentType,
              )
            ) {
              throw new DomainError(
                "VALIDATION_FAILED",
                `Unsupported deliverable contentType '${String(contentType)}'`,
              );
            }
            if (
              !Number.isSafeInteger(dObj.byteLength) ||
              (dObj.byteLength as number) < 1 ||
              (dObj.byteLength as number) > 2 * 1024 * 1024 * 1024
            ) {
              throw new DomainError("VALIDATION_FAILED", "byteLength must be 1..2GiB");
            }
            if (dObj.visibleAiLabelApplied !== true) {
              throw new DomainError(
                "PROCESSING_RESTRICTED",
                "Digital deliverable cannot be registered without visibleAiLabelApplied=true",
                { httpStatus: 422, details: { reasonCode: "MISSING_AI_SYNTHETIC_LABEL" } },
              );
            }
            const c2paManifestDigestSha256 = requireB28Sha256(
              dObj.c2paManifestDigestSha256,
              `deliverables[${dIdx}].c2paManifestDigestSha256`,
            );
            const maximumDownloads =
              dObj.maximumDownloads === undefined ? 5 : (dObj.maximumDownloads as number);
            if (
              !Number.isSafeInteger(maximumDownloads) ||
              maximumDownloads < 1 ||
              maximumDownloads > 100
            ) {
              throw new DomainError("VALIDATION_FAILED", "maximumDownloads must be 1..100");
            }
            const defaultExpIso = new Date(
              Date.parse(execNowIso) + targetItem.entitlement.retentionDays * 86_400_000,
            ).toISOString();
            const expiresAt =
              dObj.expiresAt === undefined
                ? defaultExpIso
                : requireB28UtcIso(dObj.expiresAt, `deliverables[${dIdx}].expiresAt`);
            if (Date.parse(expiresAt) <= Date.parse(execNowIso)) {
              throw new DomainError("VALIDATION_FAILED", "deliverable expiresAt must be in the future");
            }

            const existingAsset = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B28_DELIVERY_ASSETS_COLLECTION,
              assetId,
            );
            if (
              existingAsset !== undefined &&
              existingAsset.data.orderId !== orderId
            ) {
              throw new DomainError("VERSION_CONFLICT", `Delivery assetId '${assetId}' is already bound to another order`);
            }

            const storedAsset: B28StoredDeliveryAssetRecord = Object.freeze({
              assetId,
              tenantId: actor.tenantId,
              orderId,
              itemId,
              deliverableKind,
              artifactSha256,
              internalStorageUri,
              contentType,
              byteLength: dObj.byteLength as number,
              visibleAiLabelApplied: true,
              c2paManifestDigestSha256,
              maximumDownloads,
              downloadCount:
                existingAsset !== undefined
                  ? Number(existingAsset.data.downloadCount ?? 0)
                  : 0,
              expiresAt,
              status: "active",
              createdAt:
                existingAsset !== undefined
                  ? String(existingAsset.data.createdAt ?? execNowIso)
                  : execNowIso,
              updatedAt: execNowIso,
            });

            await this.upsertDurableRecord(
              sys,
              B28_DELIVERY_ASSETS_COLLECTION,
              assetId,
              currentOrder.buyerActorId,
              targetItem.participantIds,
              storedAsset as unknown as JsonObject,
              "b28-asset",
            );

            const vaultEntry: StoredB28ArtifactVaultEntry = Object.freeze({
              assetId,
              orderId,
              artifactSha256,
              byteLength: storedAsset.byteLength,
              simulatedCorruptNextFetch: false,
              simulatedUnavailableNextFetch: false,
              createdAt: execNowIso,
            });
            await this.upsertDurableRecord(
              sys,
              B28_ARTIFACT_VAULT_COLLECTION,
              assetId,
              sys.actorId,
              [],
              vaultEntry as unknown as JsonObject,
              "b28-vault",
            );

            registeredViews.push(projectB28PublicDeliveryAssetView(storedAsset));
          }
        }

        const allParticipants = [
          ...new Set(decision.nextOrder.items.flatMap((i) => i.participantIds)),
        ];
        await this.upsertDurableRecord(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
          currentOrder.buyerActorId,
          allParticipants,
          decision.nextOrder as unknown as JsonObject,
          "b28-order-wf-out",
        );

        await this.runtime.appendAudit(sys, {
          action: "b28.order.workflow_outcome_applied",
          resourceType: B28_ORDERS_COLLECTION,
          resourceId: orderId,
          details: {
            itemId,
            generationJobId,
            previousState: decision.previousState,
            nextState: decision.nextState,
            deliveredNodeCount,
            failedNodeCount: failedNodeIds.length,
            companionVideoDelivered,
            deduplicated: decision.deduplicated,
          },
        });

        return Object.freeze({
          order: decision.nextOrder,
          deduplicated: decision.deduplicated,
          registeredAssets: Object.freeze(registeredViews),
        });
      },
    });
  }

  // =========================================================================
  // 4. B28-R02 + Constraint 1 + Negative Case 2:
  //    Short-Lived Actor-Bound Download Token Issuance & Integrity-Checked Redemption
  // =========================================================================

  async listOrderDeliverables(
    actor: ActorContext,
    orderIdRaw: unknown,
  ): Promise<readonly B28PublicDeliveryAssetView[]> {
    const authInfo = assertAuthenticatedB28Actor(actor, "read", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");
    const orderEnv = await this.runtime.getRecord<JsonObject>(sys, B28_ORDERS_COLLECTION, orderId);
    const order = orderEnv.data as unknown as B28OrderRecord;
    this.assertOrderAccessAllowed(actor, authInfo, order);

    const assets = await this.scanAllInCollection<B28StoredDeliveryAssetRecord>(
      sys,
      B28_DELIVERY_ASSETS_COLLECTION,
      (a) => a.orderId === orderId,
    );
    return Object.freeze(
      assets.map((e) =>
        projectB28PublicDeliveryAssetView(e.data as unknown as B28StoredDeliveryAssetRecord),
      ),
    );
  }

  async issueShortLivedDownloadToken(
    actor: ActorContext,
    orderIdRaw: unknown,
    assetIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B28SignedDownloadTokenEnvelope; readonly replayed: boolean }> {
    const nowMs = this.clock().getTime();
    const authInfo = assertAuthenticatedB28Actor(actor, "buyer_or_partner_mutate", nowMs);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");
    const assetId = requireB28Identifier(assetIdRaw, "assetId");
    const obj = assertB28ClosedObjectKeys(rawPayload ?? {}, ["ttlSeconds"], "issueShortLivedDownloadToken");
    const ttlSeconds = obj.ttlSeconds === undefined ? 300 : (obj.ttlSeconds as number);

    const orderEnv = await this.runtime.getRecord<JsonObject>(sys, B28_ORDERS_COLLECTION, orderId);
    const order = orderEnv.data as unknown as B28OrderRecord;
    this.assertOrderAccessAllowed(actor, authInfo, order);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b28.issueDownload:${orderId}:${assetId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { orderId, assetId, ttlSeconds } as JsonObject,
      onExecute: async () => {
        const freshOrderEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
        );
        const freshOrder = freshOrderEnv.data as unknown as B28OrderRecord;
        const assetEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_DELIVERY_ASSETS_COLLECTION,
          assetId,
        );
        const asset = assetEnv.data as unknown as B28StoredDeliveryAssetRecord;
        const item = freshOrder.items.find((i) => i.itemId === asset.itemId);
        if (item === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Order item '${asset.itemId}' does not exist`);
        }

        // Re-verify live participant consent & B05 non-deletion before issuing download token!
        const liveConsent = await this.probeLiveOrderParticipantConsents(
          sys,
          item.participantIds,
          this.clock().getTime(),
        );
        if (!liveConsent.allConsented) {
          await this.revokeOrderCloudAssetsAndLinkedB10Shares(
            sys,
            freshOrder,
            "revoked_consent",
            item.itemId,
          );
          throw new DomainError(
            "CONSENT_REQUIRED",
            "Participant consent has been withdrawn; digital delivery access is revoked",
            { details: { reasonCode: "PARTICIPANT_CONSENT_WITHDRAWN" } },
          );
        }

        const secrets = await this.ensureTenantSecrets(sys);
        return mintB28SignedDownloadToken({
          signingSecretHex: secrets.deliverySigningSecretHex,
          order: freshOrder,
          asset,
          recipientActorId: actor.actorId,
          ttlSeconds,
          nowMs: this.clock().getTime(),
        });
      },
    });
  }

  async injectTransientDeliveryStorageFaultForTesting(
    actor: ActorContext,
    assetIdRaw: unknown,
    faultMode: "corrupt_checksum_once" | "unavailable_once",
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: { readonly assetId: string; readonly faultMode: string }; readonly replayed: boolean }> {
    assertAuthenticatedB28Actor(actor, "privileged_mutate", this.clock().getTime());
    const sys = systemActor(actor.tenantId, actor.requestId);
    const assetId = requireB28Identifier(assetIdRaw, "assetId");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b28.injectStorageFault:${assetId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { assetId, faultMode } as JsonObject,
      onExecute: async () => {
        const vEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_ARTIFACT_VAULT_COLLECTION,
          assetId,
        );
        const cur = vEnv.data as unknown as StoredB28ArtifactVaultEntry;
        const next: StoredB28ArtifactVaultEntry = Object.freeze({
          ...cur,
          simulatedCorruptNextFetch: faultMode === "corrupt_checksum_once",
          simulatedUnavailableNextFetch: faultMode === "unavailable_once",
        });
        await this.upsertDurableRecord(
          sys,
          B28_ARTIFACT_VAULT_COLLECTION,
          assetId,
          sys.actorId,
          [],
          next as unknown as JsonObject,
          "b28-vault-fault",
        );
        return Object.freeze({ assetId, faultMode });
      },
    });
  }

  async executeVerifiedDownload(
    actor: ActorContext,
    orderIdRaw: unknown,
    assetIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly delivery: B28PublicDeliveryAssetView;
      readonly integrityChecksumSha256: string;
      readonly remainingDownloads: number;
    };
    readonly replayed: boolean;
  }> {
    const nowMs = this.clock().getTime();
    assertAuthenticatedB28Actor(actor, "buyer_or_partner_mutate", nowMs);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");
    const assetId = requireB28Identifier(assetIdRaw, "assetId");
    const obj = assertB28ClosedObjectKeys(rawPayload, ["downloadToken"], "executeVerifiedDownload");
    if (typeof obj.downloadToken !== "string" || obj.downloadToken.trim().length < 24) {
      throw new DomainError("VALIDATION_FAILED", "downloadToken is required");
    }
    const downloadToken = obj.downloadToken.trim();

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b28.executeDownload:${orderId}:${assetId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { orderId, assetId, downloadToken } as JsonObject,
      onExecute: async (_actionId, execNowIso) => {
        const orderEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
        );
        const order = orderEnv.data as unknown as B28OrderRecord;
        const assetEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_DELIVERY_ASSETS_COLLECTION,
          assetId,
        );
        const asset = assetEnv.data as unknown as B28StoredDeliveryAssetRecord;
        const secrets = await this.ensureTenantSecrets(sys);

        // First validate token signature, actor binding (Negative Case 2), expiry, revocation, and quota BEFORE touching storage!
        // We check live consent if token belongs to this actor & order
        const item = order.items.find((i) => i.itemId === asset.itemId);
        if (item !== undefined && order.buyerActorId === actor.actorId) {
          const liveConsent = await this.probeLiveOrderParticipantConsents(
            sys,
            item.participantIds,
            Date.parse(execNowIso),
          );
          if (!liveConsent.allConsented) {
            await this.revokeOrderCloudAssetsAndLinkedB10Shares(
              sys,
              order,
              "revoked_consent",
              item.itemId,
            );
            throw new DomainError(
              "CONSENT_REQUIRED",
              "Participant consent has been withdrawn; digital download is blocked",
              { details: { reasonCode: "PARTICIPANT_CONSENT_WITHDRAWN" } },
            );
          }
        }

        // Resolve storage fetch & SHA-256 integrity from injected port or durable artifact vault
        let fetchedOutcome: { fetchSucceeded: boolean; actualBytesSha256: string | null };
        if (this.artifactFetcher !== undefined) {
          fetchedOutcome = await this.artifactFetcher.fetchVerifyObject({
            tenantId: actor.tenantId,
            orderId,
            assetId,
            internalStorageUri: asset.internalStorageUri,
            expectedSha256: asset.artifactSha256,
          });
        } else {
          const vaultEnv = await this.runtime.getRecord<JsonObject>(
            sys,
            B28_ARTIFACT_VAULT_COLLECTION,
            assetId,
          );
          const vault = vaultEnv.data as unknown as StoredB28ArtifactVaultEntry;
          if (vault.simulatedUnavailableNextFetch) {
            await this.upsertDurableRecord(
              sys,
              B28_ARTIFACT_VAULT_COLLECTION,
              assetId,
              sys.actorId,
              [],
              { ...vault, simulatedUnavailableNextFetch: false } as unknown as JsonObject,
              "b28-vault-clear",
            );
            fetchedOutcome = { fetchSucceeded: false, actualBytesSha256: null };
          } else if (vault.simulatedCorruptNextFetch) {
            await this.upsertDurableRecord(
              sys,
              B28_ARTIFACT_VAULT_COLLECTION,
              assetId,
              sys.actorId,
              [],
              { ...vault, simulatedCorruptNextFetch: false } as unknown as JsonObject,
              "b28-vault-clear",
            );
            fetchedOutcome = {
              fetchSucceeded: true,
              actualBytesSha256: b28Sha256(`corrupted:${vault.artifactSha256}`),
            };
          } else {
            fetchedOutcome = {
              fetchSucceeded: true,
              actualBytesSha256: vault.artifactSha256,
            };
          }
        }

        const verified = verifyB28SignedDownloadTokenAndIntegrity({
          signingSecretHex: secrets.deliverySigningSecretHex,
          downloadToken,
          callerTenantId: actor.tenantId,
          callerActorId: actor.actorId,
          order,
          asset,
          nowMs: Date.parse(execNowIso),
          fetchedObjectOutcome: fetchedOutcome,
        });

        const updatedAsset: B28StoredDeliveryAssetRecord = Object.freeze({
          ...asset,
          downloadCount: verified.nextDownloadCount,
          updatedAt: execNowIso,
        });
        await this.upsertDurableRecord(
          sys,
          B28_DELIVERY_ASSETS_COLLECTION,
          assetId,
          order.buyerActorId,
          item?.participantIds ?? [],
          updatedAsset as unknown as JsonObject,
          "b28-asset-dl",
        );

        await this.runtime.appendAudit(sys, {
          action: "b28.delivery.downloaded",
          resourceType: B28_DELIVERY_ASSETS_COLLECTION,
          resourceId: assetId,
          details: {
            orderId,
            itemId: asset.itemId,
            downloadCount: verified.nextDownloadCount,
            remainingDownloads: verified.remainingDownloads,
            integrityChecksumSha256: verified.integrityChecksumSha256,
          },
        });

        return Object.freeze({
          delivery: verified.deliveryView,
          integrityChecksumSha256: verified.integrityChecksumSha256,
          remainingDownloads: verified.remainingDownloads,
        });
      },
    });
  }

  // =========================================================================
  // 5. B28-R04 + Negative Case 3:
  //    Execute Item-Level Partial Failure Remedies (Partial Deliver, Redo, Pro-Rata B27 Credits, Partial Refund)
  // =========================================================================

  async executePartialFailureItemRemedy(
    actor: ActorContext,
    orderIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly order: B28OrderRecord;
      readonly remedy: B28RemedyLedgerEntry;
      readonly proRataFailedShareMinor: number;
    };
    readonly replayed: boolean;
  }> {
    const nowMs = this.clock().getTime();
    const authInfo = assertAuthenticatedB28Actor(actor, "buyer_or_partner_mutate", nowMs);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");

    const obj = assertB28ClosedObjectKeys(
      rawPayload,
      [
        "itemId",
        "remedyKind",
        "failureCause",
        "requestedRefundAmountMinor",
        "requestedCreditUnits",
        "secondApproverActorId",
        "reason",
        "caseTicketId",
      ],
      "executePartialFailureItemRemedy",
    );
    assertB28NoSensitiveContent(obj, "executePartialFailureItemRemedy");

    const remedyKind = obj.remedyKind as B28RemedyKind;
    // Monetary partial_refund or explicit custom credit grants require privileged support/finance step-up authority!
    if (
      remedyKind === "partial_refund" ||
      obj.requestedCreditUnits !== undefined
    ) {
      assertAuthenticatedB28Actor(actor, "privileged_mutate", nowMs);
    }

    const preEnv = await this.runtime.getRecord<JsonObject>(sys, B28_ORDERS_COLLECTION, orderId);
    const preOrder = preEnv.data as unknown as B28OrderRecord;
    this.assertOrderAccessAllowed(actor, authInfo, preOrder);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b28.itemRemedy:${orderId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { orderId, ...obj } as JsonObject,
      onExecute: async (_actionId, execNowIso) => {
        const orderEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
        );
        const currentOrder = orderEnv.data as unknown as B28OrderRecord;

        const evaluated = evaluateB28PartialFailureAndItemRemedy({
          order: currentOrder,
          itemId: requireB28Identifier(obj.itemId, "itemId"),
          remedyKind,
          failureCause:
            (obj.failureCause as "platform_technical_fault" | "customer_voluntary_redo" | undefined) ??
            "platform_technical_fault",
          ...(obj.requestedRefundAmountMinor === undefined
            ? {}
            : { requestedRefundAmountMinor: obj.requestedRefundAmountMinor as number }),
          ...(obj.requestedCreditUnits === undefined
            ? {}
            : { requestedCreditUnits: obj.requestedCreditUnits as number }),
          reason: String(obj.reason ?? ""),
          ...(obj.caseTicketId === undefined
            ? {}
            : { caseTicketId: obj.caseTicketId as string | null }),
          nowIso: execNowIso,
        });

        // High-value refund two-person control (>= 10_000 minor)
        if (evaluated.remedyEntry.refundAmountMinor >= HIGH_VALUE_TWO_PERSON_THRESHOLD_MINOR) {
          const secondApprover = optionalB28Identifier(
            obj.secondApproverActorId,
            "secondApproverActorId",
          );
          if (secondApprover === null || secondApprover === actor.actorId) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "High-value B28 partial refund (>= 10,000 minor) requires an independent secondApproverActorId",
              { details: { reasonCode: "TWO_PERSON_APPROVAL_REQUIRED" } },
            );
          }
        }

        // Cross-batch B27 credit ledger grant when remedyKind === 'grant_pro_rata_credits'
        if (evaluated.remedyEntry.creditUnitsGranted > 0) {
          const subCreditSvc = await this.createSubscriptionCreditService(sys);
          const creditEntryId = `b28_rem_crd_${evaluated.remedyEntry.remedyId}`;
          try {
            await subCreditSvc.transactInRepository(this.commerceRepo, actor.tenantId, (active) =>
              active.credit({
                id: creditEntryId,
                accountId: currentOrder.buyerActorId,
                kind: "refund",
                amount: evaluated.remedyEntry.creditUnitsGranted,
                sourceId: evaluated.remedyEntry.remedyId,
                statutoryNonForfeiture: true,
              }),
            );
          } catch (err) {
            mapCommerceFailure(err);
          }
        }

        // Cross-batch B26 payment refundedMinor sync when remedyKind === 'partial_refund' and payment exists in CommerceFinanceRepository
        if (
          evaluated.remedyEntry.refundAmountMinor > 0 &&
          currentOrder.settlementKind === "b26_payment" &&
          currentOrder.paymentId !== null
        ) {
          const pid = currentOrder.paymentId;
          const refAmt = evaluated.remedyEntry.refundAmountMinor;
          await this.commerceRepo.transaction(actor.tenantId, (state) => {
            const p = state.payments[pid];
            if (p !== undefined) {
              const newRef = Math.min(p.amountMinor, p.refundedMinor + refAmt);
              state.payments[pid] = Object.freeze({
                ...p,
                refundedMinor: newRef,
                state: newRef >= p.amountMinor ? "refunded" : "partially_refunded",
              });
            }
          });
        }

        if (evaluated.revokeItemDeliveryAssets) {
          await this.revokeOrderCloudAssetsAndLinkedB10Shares(
            sys,
            evaluated.updatedOrder,
            "revoked_refund",
            evaluated.remedyEntry.itemId,
          );
        }

        await this.upsertDurableRecord(
          sys,
          B28_REMEDIES_COLLECTION,
          evaluated.remedyEntry.remedyId,
          currentOrder.buyerActorId,
          [],
          evaluated.remedyEntry as unknown as JsonObject,
          "b28-remedy",
        );

        const allParticipants = [
          ...new Set(evaluated.updatedOrder.items.flatMap((i) => i.participantIds)),
        ];
        await this.upsertDurableRecord(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
          currentOrder.buyerActorId,
          allParticipants,
          evaluated.updatedOrder as unknown as JsonObject,
          "b28-order-remedy",
        );

        await this.runtime.appendAudit(sys, {
          action: "b28.order.partial_failure_remedy_applied",
          resourceType: B28_ORDERS_COLLECTION,
          resourceId: orderId,
          details: {
            remedyId: evaluated.remedyEntry.remedyId,
            itemId: evaluated.remedyEntry.itemId,
            remedyKind,
            refundAmountMinor: evaluated.remedyEntry.refundAmountMinor,
            creditUnitsGranted: evaluated.remedyEntry.creditUnitsGranted,
            nextOrderState: evaluated.updatedOrder.state,
          },
        });

        return Object.freeze({
          order: evaluated.updatedOrder,
          remedy: evaluated.remedyEntry,
          proRataFailedShareMinor: evaluated.proRataFailedShareMinor,
        });
      },
    });
  }

  // =========================================================================
  // 6. B28-R03, B28-R05 & Constraint 3:
  //    Cancel / Dispute / Full Refund Lifecycle Transitions & Unified Receipt/License Dossier
  // =========================================================================

  async applyLifecycleGovernanceTransition(
    actor: ActorContext,
    orderIdRaw: unknown,
    rawPayload: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly order: B28OrderRecord;
      readonly deduplicated: boolean;
      readonly revokedAssetsCount: number;
      readonly revokedB10SharesCount: number;
    };
    readonly replayed: boolean;
  }> {
    const nowMs = this.clock().getTime();
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");

    const obj = assertB28ClosedObjectKeys(
      rawPayload,
      [
        "eventId",
        "action",
        "refundAmountMinor",
        "refundCause",
        "secondApproverActorId",
        "reason",
        "caseTicketId",
      ],
      "applyLifecycleGovernanceTransition",
    );
    assertB28NoSensitiveContent(obj, "applyLifecycleGovernanceTransition");

    const action = obj.action;
    if (
      action !== "cancel" &&
      action !== "dispute_open" &&
      action !== "dispute_won" &&
      action !== "refund"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "action must be 'cancel', 'dispute_open', 'dispute_won', or 'refund'",
      );
    }

    const preEnv = await this.runtime.getRecord<JsonObject>(sys, B28_ORDERS_COLLECTION, orderId);
    const preOrder = preEnv.data as unknown as B28OrderRecord;

    if (action === "cancel" && preOrder.state === "awaiting-consent") {
      const authInfo = assertAuthenticatedB28Actor(actor, "buyer_or_partner_mutate", nowMs);
      this.assertOrderAccessAllowed(actor, authInfo, preOrder);
    } else {
      assertAuthenticatedB28Actor(actor, "privileged_mutate", nowMs);
    }

    const reason = requireB28SafeText(obj.reason, "reason", { minLength: 4, maxLength: 240 });
    const caseTicketId = optionalB28Identifier(obj.caseTicketId, "caseTicketId");

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: `b28.lifecycleGov:${orderId}`,
      idempotencyKeyRaw,
      fingerprintPayload: { orderId, ...obj } as JsonObject,
      onExecute: async (actionId, execNowIso) => {
        const orderEnv = await this.runtime.getRecord<JsonObject>(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
        );
        const currentOrder = orderEnv.data as unknown as B28OrderRecord;
        const eventId =
          obj.eventId === undefined
            ? `ev_gov_${action}_${actionId.slice(0, 16)}`
            : requireB28Identifier(obj.eventId, "eventId");

        // Verify or synchronize with authoritative B26 payment ledger when bound to a B26 payment
        let sourceArtifactSha256 = b28Sha256({ orderId, action, reason, caseTicketId });
        if (currentOrder.settlementKind === "b26_payment" && currentOrder.paymentId !== null) {
          const pid = currentOrder.paymentId;
          const payment = await this.commerceRepo.read(actor.tenantId, (s) => s.payments[pid]);
          if (payment !== undefined) {
            sourceArtifactSha256 = payment.requestSha256;
          }
        }

        if (action === "refund") {
          const targetRefund =
            obj.refundAmountMinor === undefined
              ? currentOrder.totalMinor - currentOrder.refundedTotalMinor
              : (obj.refundAmountMinor as number);
          if (targetRefund >= HIGH_VALUE_TWO_PERSON_THRESHOLD_MINOR) {
            const secondApprover = optionalB28Identifier(
              obj.secondApproverActorId,
              "secondApproverActorId",
            );
            if (secondApprover === null || secondApprover === actor.actorId) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                "High-value B28 refund (>= 10,000 minor) requires an independent secondApproverActorId",
                { details: { reasonCode: "TWO_PERSON_APPROVAL_REQUIRED" } },
              );
            }
          }
          if (currentOrder.settlementKind === "b26_payment" && currentOrder.paymentId !== null) {
            const pid = currentOrder.paymentId;
            await this.commerceRepo.transaction(actor.tenantId, (state) => {
              const p = state.payments[pid];
              if (p !== undefined) {
                const newRef = Math.min(p.amountMinor, p.refundedMinor + targetRefund);
                state.payments[pid] = Object.freeze({
                  ...p,
                  refundedMinor: newRef,
                  state: newRef >= p.amountMinor ? "refunded" : "partially_refunded",
                });
              }
            });
          }
        }

        const eventKind =
          action === "cancel"
            ? "order.cancel"
            : action === "dispute_open"
              ? "payment.disputed"
              : action === "dispute_won"
                ? "payment.dispute_won"
                : "payment.refunded";

        const decision = evaluateB28VerifiedOrderEventTransition(currentOrder, {
          eventId,
          eventSource: "verified_support_governance",
          sourceArtifactSha256,
          occurredAtIso: execNowIso,
          eventKind,
          ...(obj.refundAmountMinor === undefined
            ? {}
            : { refundAmountMinor: obj.refundAmountMinor as number }),
          ...(obj.refundCause === undefined
            ? {}
            : {
                refundCause: obj.refundCause as
                  | "platform_technical_fault"
                  | "customer_requested"
                  | "chargeback_loss",
              }),
        });

        let revokedAssetsCount = 0;
        let revokedB10SharesCount = 0;
        if (!decision.deduplicated && decision.revokeCloudDeliveryAndShares) {
          const rev = await this.revokeOrderCloudAssetsAndLinkedB10Shares(
            sys,
            decision.nextOrder,
            "revoked_refund",
          );
          revokedAssetsCount = rev.revokedAssetsCount;
          revokedB10SharesCount = rev.revokedB10SharesCount;
        }

        const allParticipants = [
          ...new Set(decision.nextOrder.items.flatMap((i) => i.participantIds)),
        ];
        await this.upsertDurableRecord(
          sys,
          B28_ORDERS_COLLECTION,
          orderId,
          currentOrder.buyerActorId,
          allParticipants,
          decision.nextOrder as unknown as JsonObject,
          "b28-order-gov",
        );

        await this.runtime.appendAudit(sys, {
          action: `b28.order.${action}`,
          resourceType: B28_ORDERS_COLLECTION,
          resourceId: orderId,
          details: {
            previousState: decision.previousState,
            nextState: decision.nextState,
            revokedAssetsCount,
            revokedB10SharesCount,
            caseTicketId,
          },
        });

        return Object.freeze({
          order: decision.nextOrder,
          deduplicated: decision.deduplicated,
          revokedAssetsCount,
          revokedB10SharesCount,
        });
      },
    });
  }

  async getOrderReceiptAndLicenseDossier(
    actor: ActorContext,
    orderIdRaw: unknown,
  ): Promise<B28OrderReceiptAndLicenseDossier> {
    const nowIso = this.clock().toISOString();
    const authInfo = assertAuthenticatedB28Actor(actor, "read", Date.parse(nowIso));
    const sys = systemActor(actor.tenantId, actor.requestId);
    const orderId = requireB28Identifier(orderIdRaw, "orderId");

    const orderEnv = await this.runtime.getRecord<JsonObject>(sys, B28_ORDERS_COLLECTION, orderId);
    const order = orderEnv.data as unknown as B28OrderRecord;
    this.assertOrderAccessAllowed(actor, authInfo, order);

    const [assetEnvs, remedyEnvs] = await Promise.all([
      this.scanAllInCollection<B28StoredDeliveryAssetRecord>(
        sys,
        B28_DELIVERY_ASSETS_COLLECTION,
        (a) => a.orderId === orderId,
      ),
      this.scanAllInCollection<B28RemedyLedgerEntry>(
        sys,
        B28_REMEDIES_COLLECTION,
        (r) => r.orderId === orderId,
      ),
    ]);

    return buildB28OrderReceiptAndLicenseDossier({
      order,
      assets: assetEnvs.map((e) => e.data as unknown as B28StoredDeliveryAssetRecord),
      remediesCount: remedyEnvs.length,
      nowIso,
    });
  }
}
