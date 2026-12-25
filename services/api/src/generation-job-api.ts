import { createHash, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  CommerceError,
  SubscriptionCreditGiftService,
  type CommerceFinanceRepository,
} from "@ltm/commerce-platform";
import {
  canonicalJson,
  DomainError,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import { mapCommerceError } from "./commerce-api.js";
import {
  GENERATION_JOB_STATES,
  applyJobCommand,
  createGenerationJob,
  generationRequestFingerprint,
  normalizeTargetAges,
  projectJobView,
  type ActorKind,
  type GenerationJob,
  type GenerationJobState,
  type JobCommand,
} from "./generation-job-state.js";

/**
 * B09 generation-job controller.
 * - Uses dedicated server-managed collections (`generation.job-workflows` and `generation.job-actions`)
 *   fenced in `dispatch.ts` and disjoint from capability `B09` (`generation.jobs`).
 * - Verifies live B04 participant consent (`action: "transform"`), B07 photo intake integrity, and absence
 *   of B05 `media.deletion-receipts` on both `submit` and `retry`.
 * - Enforces pre-ledger claim locking + unique per-attempt credit reservation references + `try/catch`
 *   credit release rollback on `submit` and `retry_job` so concurrent bursts and write failures never
 *   leak credits, wedge jobs, or bypass request-fingerprint conflict checks.
 */
export const GENERATION_JOBS_COLLECTION = "generation.job-workflows";
export const GENERATION_JOB_ACTIONS_COLLECTION = "generation.job-actions";
const MEDIA_INTAKE_RESULTS_COLLECTION = "media.intake-results";
const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";

const MAX_CAS_RETRIES = 5;
const MAX_SCAN_PAGES = 50;
const PAGE_SIZE = 200;
const USER_ERROR_CODE = /^[A-Z][A-Z0-9_]{2,63}$/u;
const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
const JOB_ROUTE = new RegExp(
  `^/v1/generation/jobs/(${ID})(?:/(cancel|retry|progress|support-trace|events))?$`,
  "u",
);

interface StoredJob {
  readonly job: GenerationJob;
  readonly settlementSyncedVersion: number;
}

export interface GenerationJobHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly commerceRepository: CommerceFinanceRepository;
  readonly paymentWebhookSecret?: string;
  readonly now?: () => Date;
}

export type GenerationJobHttpResult = Readonly<{
  status: number;
  data?: unknown;
  sse?: string;
}>;

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function plainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function allowKeys(record: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function assertNoQueryParams(url: URL, label: string): void {
  for (const key of url.searchParams.keys()) {
    throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}' on ${label}`);
  }
}

function parsePositiveIntParam(raw: string, min: number, max: number, label: string): number {
  if (!/^[1-9]\d*$/u.test(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer between ${min} and ${max}`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

function str(record: Record<string, unknown>, key: string, max = 200): string {
  const value = record[key];
  if (typeof value !== "string" || value.trim() === "" || value.length > max) {
    throw new DomainError("VALIDATION_FAILED", `${key} must be a non-empty string`);
  }
  return value.trim();
}

function stringArray(value: unknown, label: string): readonly string[] {
  if (
    !Array.isArray(value) ||
    value.length > 50 ||
    value.some((item) => typeof item !== "string" || item.trim() === "" || item.length > 128)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an array of non-empty identifiers`);
  }
  return value.map((item) => String(item).trim());
}

function hasRole(context: ActorContext, ...roles: readonly string[]): boolean {
  return context.roles.some((role) => roles.includes(role));
}

function systemActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "b09-generation-job-controller",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: ["record:create", "record:read", "record:update", "record:list", "audit:append"],
    purpose: "product_operation",
    requestId,
    stepUp: true,
  };
}

function isStoredJobEnvelope(envelope: RecordEnvelope): boolean {
  const data = envelope.data as Record<string, unknown>;
  return (
    data !== null &&
    typeof data === "object" &&
    !Array.isArray(data) &&
    data.job !== null &&
    typeof data.job === "object" &&
    !Array.isArray(data.job) &&
    typeof (data.job as Record<string, unknown>).id === "string" &&
    typeof data.settlementSyncedVersion === "number"
  );
}

function asStored(envelope: RecordEnvelope): StoredJob {
  if (!isStoredJobEnvelope(envelope)) {
    throw new DomainError("INTERNAL_ERROR", `Corrupt generation job record '${envelope.id}'`);
  }
  return envelope.data as unknown as StoredJob;
}

function toRecordData(stored: StoredJob): JsonObject {
  return JSON.parse(canonicalJson(stored)) as JsonObject;
}

function requireKey(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 200) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..200 chars) is required for generation job mutations",
    );
  }
  return key.trim();
}

function formatJobSseStream(job: GenerationJob): string {
  const view = projectJobView(job, "owner") as Record<string, unknown>;
  const pollMs = typeof view.pollAfterMs === "number" ? view.pollAfterMs : 5_000;
  return [
    `retry: ${pollMs}`,
    `id: v${job.version}`,
    `event: milestone`,
    `data: ${JSON.stringify({ job: view })}`,
    "",
    "",
  ].join("\n");
}

export async function handleGenerationJobRequest(
  input: GenerationJobHttpInput,
): Promise<GenerationJobHttpResult | undefined> {
  const { method, path, context, runtime } = input;
  if (path !== "/v1/generation/jobs" && !path.startsWith("/v1/generation/jobs/")) return undefined;

  const isSupportTraceRoute =
    method === "GET" &&
    /^\/v1\/generation\/jobs\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\/support-trace$/u.test(path);
  const isWorkerRoute =
    method === "POST" &&
    (path === "/v1/generation/jobs/expire-due" ||
      /^\/v1\/generation\/jobs\/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\/progress$/u.test(path));
  const allowedPurposes = isSupportTraceRoute
    ? ["age_transformation", "customer_support", "product_operation"]
    : isWorkerRoute
      ? ["age_transformation", "product_operation"]
      : ["age_transformation"];
  if (!allowedPurposes.includes(context.purpose)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: '${path}' requires purpose ${allowedPurposes.join(" | ")}, received '${context.purpose}'`,
    );
  }

  const clock = input.now ?? (() => new Date());
  const sys = systemActor(context.tenantId, context.requestId ?? "b09");

  const consumerRoles = ["consumer", "studio_operator", "partner_admin"];
  const supportRoles = ["support_agent", "platform_admin"];
  const isWorker = hasRole(context, "service_account");
  const isSupport = hasRole(context, ...supportRoles);

  function pepper(): string {
    if (typeof input.paymentWebhookSecret !== "string" || input.paymentWebhookSecret.length < 32) {
      throw new DomainError(
        "EXTERNAL_ADAPTER_UNAVAILABLE",
        "Credit ledger pepper is not configured on this API instance",
      );
    }
    return sha256(`ltm-b27-gift-pepper-v1:${input.paymentWebhookSecret}`);
  }

  async function ledger<T>(work: (svc: SubscriptionCreditGiftService) => T): Promise<T> {
    const svc = new SubscriptionCreditGiftService(pepper(), clock);
    try {
      return await svc.transactInRepository(input.commerceRepository, context.tenantId, (active) => work(active));
    } catch (error) {
      if (error instanceof CommerceError && /balance is insufficient/u.test(error.message)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          "CREDIT_BALANCE_INSUFFICIENT: not enough credits to reserve this generation job",
        );
      }
      return mapCommerceError(error);
    }
  }

  async function tryGet(jobId: string): Promise<RecordEnvelope | undefined> {
    return tryGet2(runtime, sys, GENERATION_JOBS_COLLECTION, jobId);
  }

  async function loadOwnerJob(jobId: string): Promise<RecordEnvelope> {
    const envelope = await tryGet(jobId);
    if (envelope === undefined || asStored(envelope).job.ownerActorId !== context.actorId) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Generation job does not exist");
    }
    return envelope;
  }

  async function loadInternalJob(jobId: string): Promise<RecordEnvelope> {
    const envelope = await tryGet(jobId);
    if (envelope === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Generation job does not exist");
    }
    return envelope;
  }

  /**
   * Verifies live B07 photo intake ownership & integrity, absence of B05 deletion receipts,
   * and live B04 participant consent (`action: "transform"`). Called on both `submit` and `retry`.
   */
  async function assertEligibleSourceAsset(sourceAssetId: string): Promise<void> {
    const deletionReceipt = await tryGet2(runtime, sys, MEDIA_DELETION_RECEIPTS_COLLECTION, sourceAssetId);
    if (deletionReceipt !== undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `SOURCE_ASSET_DELETED: source asset '${sourceAssetId}' has been deleted and cannot be used for generation`,
      );
    }
    const intake = await tryGet2(runtime, sys, MEDIA_INTAKE_RESULTS_COLLECTION, sourceAssetId);
    if (
      intake === undefined ||
      intake.ownerActorId !== context.actorId ||
      intake.data.executionState !== "persisted" ||
      intake.data.malwareState !== "clean" ||
      intake.data.magicVerified !== true
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "sourceAssetId must be a clean, signature-verified B07 accepted photo intake owned by the caller",
      );
    }
    const rawParticipants = Array.isArray(intake.data.participantIds)
      ? intake.data.participantIds
      : intake.participantIds;
    if (
      !Array.isArray(rawParticipants) ||
      rawParticipants.length === 0 ||
      rawParticipants.some((id) => typeof id !== "string" || id.trim() === "")
    ) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        "sourceAssetId intake is missing verifiable participant bindings",
      );
    }
    await runtime.assertConsent(context, {
      participantIds: rawParticipants as string[],
      purpose: "age_transformation",
      scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
    });
  }

  async function scanAllWorkflowJobs(): Promise<RecordEnvelope[]> {
    const all: RecordEnvelope[] = [];
    let cursor: string | undefined;
    for (let pageIndex = 0; pageIndex < MAX_SCAN_PAGES; pageIndex += 1) {
      const page = await runtime.scanRecordPage(sys, {
        collection: GENERATION_JOBS_COLLECTION,
        limit: PAGE_SIZE,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (isStoredJobEnvelope(rec)) all.push(rec);
      }
      if (page.nextCursor === undefined) return all;
      cursor = page.nextCursor;
    }
    throw new DomainError("DEPENDENCY_UNAVAILABLE", "Generation job scan exceeded bounded page safety limit");
  }

  /** Idempotent ledger settlement: one consume per delivered node, one release per compensation intent. */
  async function settle(job: GenerationJob): Promise<void> {
    if (job.reservation.kind !== "credit") return;
    const reference = job.reservation.reference;
    const sourceId = `generation-job:${job.id}`;
    await ledger((svc) => {
      for (const node of job.nodes) {
        if (node.delivered === true) {
          svc.credit({
            id: `consume:${reference}:${node.nodeId}`,
            accountId: job.ownerActorId,
            kind: "consume",
            amount: 1,
            reservationId: reference,
            sourceId,
          });
        }
      }
      for (const intent of job.compensationIntents) {
        if (intent.reservationReference === reference) {
          svc.credit({
            id: `release:${intent.id}`,
            accountId: job.ownerActorId,
            kind: "release",
            amount: intent.units,
            reservationId: reference,
            sourceId,
          });
        }
      }
    });
  }

  async function ensureSettled(envelope: RecordEnvelope): Promise<RecordEnvelope> {
    const stored = asStored(envelope);
    if (stored.settlementSyncedVersion >= stored.job.version) return envelope;
    await settle(stored.job);
    try {
      const updated = await runtime.updateRecord(sys, {
        collection: GENERATION_JOBS_COLLECTION,
        id: envelope.id,
        expectedVersion: envelope.version,
        ownerActorId: stored.job.ownerActorId,
        data: toRecordData({ job: stored.job, settlementSyncedVersion: stored.job.version }),
        idempotencyKey: `b09-sync:${envelope.id}:${stored.job.version}`,
      });
      return updated.value;
    } catch (error) {
      if (
        error instanceof DomainError &&
        (error.code === "VERSION_CONFLICT" || error.code === "IDEMPOTENCY_CONFLICT")
      ) {
        return (await tryGet(envelope.id)) ?? envelope;
      }
      throw error;
    }
  }

  async function mutateInternal(
    jobId: string,
    loader: (id: string) => Promise<RecordEnvelope>,
    step: (job: GenerationJob) => GenerationJob,
    label: string,
  ): Promise<GenerationJob> {
    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const envelope = await loader(jobId);
      const stored = asStored(envelope);
      const next = step(stored.job);
      if (next === stored.job) {
        await ensureSettled(envelope);
        return stored.job;
      }
      try {
        const updated = await runtime.updateRecord(sys, {
          collection: GENERATION_JOBS_COLLECTION,
          id: jobId,
          expectedVersion: envelope.version,
          ownerActorId: stored.job.ownerActorId,
          data: toRecordData({ job: next, settlementSyncedVersion: stored.settlementSyncedVersion }),
          idempotencyKey: `b09-job:${jobId}:v${next.version}`,
        });
        await runtime.appendAudit(sys, {
          action: `generation.job.${label}`,
          resourceType: GENERATION_JOBS_COLLECTION,
          resourceId: jobId,
          details: { actorId: context.actorId, from: stored.job.state, to: next.state, version: next.version },
        });
        await ensureSettled(updated.value);
        return next;
      } catch (error) {
        if (
          error instanceof DomainError &&
          (error.code === "VERSION_CONFLICT" || error.code === "IDEMPOTENCY_CONFLICT") &&
          attempt < MAX_CAS_RETRIES - 1
        ) {
          continue;
        }
        throw error;
      }
    }
    throw new DomainError("VERSION_CONFLICT", "Generation job changed concurrently; retry the request");
  }

  async function runDurableJobAction(
    scope: string,
    key: string,
    payload: unknown,
    associatedJobId: string | null,
    execute: () => Promise<GenerationJobHttpResult>,
  ): Promise<GenerationJobHttpResult> {
    const actionId = `act_${sha256(`${context.tenantId}\u0000${context.actorId}\u0000${scope}\u0000${key}`).slice(0, 44)}`;
    const fingerprint = sha256(canonicalJson(payload));
    const claimNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    let ownsClaim = false;

    const replayCompleted = async (env: RecordEnvelope): Promise<GenerationJobHttpResult> => {
      if (env.data.fingerprint !== fingerprint) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different generation job action payload",
        );
      }
      if (associatedJobId !== null) {
        const jobEnv = await tryGet(associatedJobId);
        if (jobEnv !== undefined) await ensureSettled(jobEnv);
      }
      return env.data.response as unknown as GenerationJobHttpResult;
    };

    const existing = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, actionId);
    if (existing !== undefined) {
      if (existing.data.fingerprint !== fingerprint) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different generation job action payload",
        );
      }
      if (existing.data.status === "completed") {
        return replayCompleted(existing);
      }
      if (existing.data.status === "failed_rolled_back") {
        try {
          await runtime.updateRecord(sys, {
            collection: GENERATION_JOB_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            ownerActorId: context.actorId,
            data: { fingerprint, status: "in_flight", claimNonce },
            idempotencyKey: `b09-act-reclaim:${actionId}:${claimNonce}`,
          });
          ownsClaim = true;
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
        }
      }
    } else {
      try {
        await runtime.createRecord(sys, {
          collection: GENERATION_JOB_ACTIONS_COLLECTION,
          id: actionId,
          processingPurpose: "product_operation",
          ownerActorId: context.actorId,
          participantIds: [],
          data: { fingerprint, status: "in_flight", claimNonce },
          idempotencyKey: `b09-act-claim:${actionId}`,
        });
        ownsClaim = true;
      } catch (error) {
        if (
          !(
            error instanceof DomainError &&
            (error.code === "VERSION_CONFLICT" || error.code === "IDEMPOTENCY_CONFLICT")
          )
        ) {
          throw error;
        }
      }
    }

    if (!ownsClaim) {
      for (let poll = 0; poll < 40; poll += 1) {
        const current = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, actionId);
        if (current !== undefined) {
          if (current.data.fingerprint !== fingerprint) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              "Idempotency-Key was reused with a different generation job action payload",
            );
          }
          if (current.data.status === "completed") {
            return replayCompleted(current);
          }
          if (current.data.status === "failed_rolled_back") {
            throw new DomainError("VERSION_CONFLICT", "Concurrent generation job action rolled back; retry the request");
          }
        }
        await delay(15);
      }
      const finalEnv = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, actionId);
      if (finalEnv?.data.status === "completed") return replayCompleted(finalEnv);
      throw new DomainError("VERSION_CONFLICT", "Generation job action is currently in flight; retry shortly");
    }

    try {
      const response = await execute();
      const claimEnv = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined) {
        await runtime.updateRecord(sys, {
          collection: GENERATION_JOB_ACTIONS_COLLECTION,
          id: actionId,
          expectedVersion: claimEnv.version,
          ownerActorId: context.actorId,
          data: {
            fingerprint,
            status: "completed",
            response: JSON.parse(canonicalJson(response)) as JsonObject,
          },
          idempotencyKey: `b09-act-done:${actionId}:${claimNonce}`,
        });
      }
      return response;
    } catch (error) {
      const claimEnv = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined && claimEnv.data.status === "in_flight") {
        try {
          await runtime.updateRecord(sys, {
            collection: GENERATION_JOB_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: claimEnv.version,
            ownerActorId: context.actorId,
            data: { fingerprint, status: "failed_rolled_back", claimNonce },
            idempotencyKey: `b09-act-rb:${actionId}:${claimNonce}`,
          });
        } catch {
          // Best-effort status transition; underlying error is rethrown
        }
      }
      throw error;
    }
  }

  function parseWorkerCommand(body: Record<string, unknown>): JobCommand {
    const type = str(body, "command", 40);
    const errorCode = (): string => {
      const code = str(body, "userErrorCode", 64);
      if (!USER_ERROR_CODE.test(code)) {
        throw new DomainError("VALIDATION_FAILED", "userErrorCode must be a stable upper-case code");
      }
      return code;
    };
    switch (type) {
      case "begin_preflight":
      case "preflight_passed":
      case "generation_finished":
      case "timeout":
        allowKeys(body, ["command"], "progress body");
        return { type };
      case "preflight_failed":
        allowKeys(body, ["command", "userErrorCode"], "progress body");
        return { type, userErrorCode: errorCode() };
      case "node_completed":
        allowKeys(body, ["command", "nodeId", "providerOperationId"], "progress body");
        return {
          type,
          nodeId: str(body, "nodeId", 64),
          providerOperationId: str(body, "providerOperationId", 200),
        };
      case "node_failed":
        allowKeys(body, ["command", "nodeId", "userErrorCode"], "progress body");
        return { type, nodeId: str(body, "nodeId", 64), userErrorCode: errorCode() };
      case "quality_result":
        allowKeys(body, ["command", "passedNodeIds", "rejectedNodeIds"], "progress body");
        return {
          type,
          passedNodeIds: stringArray(body.passedNodeIds, "passedNodeIds"),
          rejectedNodeIds: stringArray(body.rejectedNodeIds, "rejectedNodeIds"),
        };
      default:
        throw new DomainError("VALIDATION_FAILED", `Unsupported worker command '${type}'`);
    }
  }

  // ---- POST /v1/generation/jobs : idempotent submit with pre-ledger claim lock & rollback -----------------
  if (method === "POST" && path === "/v1/generation/jobs") {
    assertNoQueryParams(input.url, "POST /v1/generation/jobs");
    if (!hasRole(context, ...consumerRoles)) {
      throw new DomainError("AUTH_FORBIDDEN", "Generation jobs are submitted by the account owner");
    }
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "generation job body");
    allowKeys(body, ["sourceAssetId", "targetAges"], "generation job body");
    const sourceAssetId = str(body, "sourceAssetId");
    if (!Array.isArray(body.targetAges)) {
      throw new DomainError("VALIDATION_FAILED", "targetAges must be an array of ages");
    }
    const targetAges = normalizeTargetAges(body.targetAges as number[]);
    const fingerprint = generationRequestFingerprint(sourceAssetId, targetAges);
    const jobId = `gjob_${sha256(`${context.tenantId}\u0000${context.actorId}\u0000${key}`).slice(0, 40)}`;
    const claimId = `submit_${jobId}`;

    const replayExisting = async (env: RecordEnvelope): Promise<GenerationJobHttpResult> => {
      const stored = asStored(env);
      if (stored.job.requestFingerprint !== fingerprint) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different generation request",
        );
      }
      const settled = await ensureSettled(env);
      return { status: 200, data: { job: projectJobView(asStored(settled).job, "owner"), replayed: true } };
    };

    const existing = await tryGet(jobId);
    if (existing !== undefined) {
      return replayExisting(existing);
    }

    // Validate live consent, B07 photo integrity, and B05 deletion state before claiming or reserving credits
    await assertEligibleSourceAsset(sourceAssetId);

    const attemptNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    const reference = `${jobId}:init:${attemptNonce}`;
    let ownsSubmitClaim = false;

    const existingClaim = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, claimId);
    if (existingClaim !== undefined) {
      if (existingClaim.data.fingerprint !== fingerprint) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different generation request",
        );
      }
      if (existingClaim.data.status === "failed_rolled_back") {
        try {
          await runtime.updateRecord(sys, {
            collection: GENERATION_JOB_ACTIONS_COLLECTION,
            id: claimId,
            expectedVersion: existingClaim.version,
            ownerActorId: context.actorId,
            data: { fingerprint, status: "in_flight", reference },
            idempotencyKey: `b09-reclaim:${claimId}:${attemptNonce}`,
          });
          ownsSubmitClaim = true;
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
        }
      }
    } else {
      try {
        await runtime.createRecord(sys, {
          collection: GENERATION_JOB_ACTIONS_COLLECTION,
          id: claimId,
          processingPurpose: "product_operation",
          ownerActorId: context.actorId,
          participantIds: [],
          data: { fingerprint, status: "in_flight", reference },
          idempotencyKey: `b09-claim:${claimId}`,
        });
        ownsSubmitClaim = true;
      } catch (error) {
        if (
          !(
            error instanceof DomainError &&
            (error.code === "VERSION_CONFLICT" || error.code === "IDEMPOTENCY_CONFLICT")
          )
        ) {
          throw error;
        }
      }
    }

    if (!ownsSubmitClaim) {
      const racedClaim = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, claimId);
      if (racedClaim !== undefined && racedClaim.data.fingerprint !== fingerprint) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different generation request",
        );
      }
      for (let poll = 0; poll < 25; poll += 1) {
        const racedJob = await tryGet(jobId);
        if (racedJob !== undefined) {
          return replayExisting(racedJob);
        }
        const claimNow = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, claimId);
        if (claimNow?.data.status === "failed_rolled_back") {
          throw new DomainError("VERSION_CONFLICT", "Concurrent generation submission rolled back; retry the request");
        }
        await delay(15);
      }
      const finalCheck = await tryGet(jobId);
      if (finalCheck !== undefined) return replayExisting(finalCheck);
      throw new DomainError("VERSION_CONFLICT", "Generation job submission is currently in flight; retry shortly");
    }

    const markClaimRolledBack = async (): Promise<void> => {
      const claimEnv = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, claimId);
      if (claimEnv !== undefined && claimEnv.data.status === "in_flight") {
        try {
          await runtime.updateRecord(sys, {
            collection: GENERATION_JOB_ACTIONS_COLLECTION,
            id: claimId,
            expectedVersion: claimEnv.version,
            ownerActorId: context.actorId,
            data: { fingerprint, status: "failed_rolled_back", reference },
            idempotencyKey: `b09-claim-rb:${claimId}:${attemptNonce}`,
          });
        } catch {
          // Best-effort status transition; reservation rollback still runs deterministically
        }
      }
    };

    try {
      await ledger((svc) =>
        svc.credit({
          id: `reserve:${reference}`,
          accountId: context.actorId,
          kind: "reserve",
          amount: targetAges.length,
          reservationId: reference,
          sourceId: `generation-job:${jobId}`,
        }),
      );
    } catch (error) {
      await markClaimRolledBack();
      throw error;
    }

    try {
      const job = createGenerationJob({
        id: jobId,
        ownerActorId: context.actorId,
        idempotencyKey: key,
        sourceAssetId,
        targetAges,
        reservation: { kind: "credit", reference },
        traceId: `trace_${sha256(jobId).slice(0, 24)}`,
        now: clock(),
      });
      await runtime.createRecord(sys, {
        collection: GENERATION_JOBS_COLLECTION,
        id: jobId,
        processingPurpose: "product_operation",
        ownerActorId: context.actorId,
        participantIds: [],
        data: toRecordData({ job, settlementSyncedVersion: job.version }),
        idempotencyKey: `b09-create:${jobId}:${attemptNonce}`,
      });
      const claimEnv = await tryGet2(runtime, sys, GENERATION_JOB_ACTIONS_COLLECTION, claimId);
      if (claimEnv !== undefined) {
        try {
          await runtime.updateRecord(sys, {
            collection: GENERATION_JOB_ACTIONS_COLLECTION,
            id: claimId,
            expectedVersion: claimEnv.version,
            ownerActorId: context.actorId,
            data: { fingerprint, status: "committed", reference },
            idempotencyKey: `b09-claim-ok:${claimId}:${attemptNonce}`,
          });
        } catch {
          // Job record itself is already durably committed
        }
      }
      await runtime.appendAudit(sys, {
        action: "generation.job.submitted",
        resourceType: GENERATION_JOBS_COLLECTION,
        resourceId: jobId,
        details: { actorId: context.actorId, nodes: targetAges.length },
      });
      return { status: 201, data: { job: projectJobView(job, "owner"), replayed: false } };
    } catch (error) {
      const persisted = await tryGet(jobId);
      if (persisted !== undefined && asStored(persisted).job.reservation.reference === reference) {
        return replayExisting(persisted);
      }
      await ledger((svc) =>
        svc.credit({
          id: `release:${reference}:submit-failed`,
          accountId: context.actorId,
          kind: "release",
          amount: targetAges.length,
          reservationId: reference,
          sourceId: `generation-job:${jobId}`,
        }),
      );
      await markClaimRolledBack();
      if (persisted !== undefined) {
        return replayExisting(persisted);
      }
      throw error;
    }
  }

  // ---- GET /v1/generation/jobs : owner cross-device recovery across all cursor pages ----------------------
  if (method === "GET" && path === "/v1/generation/jobs") {
    if (!hasRole(context, ...consumerRoles)) {
      throw new DomainError("AUTH_FORBIDDEN", "Only account owners may list their generation jobs");
    }
    for (const key of input.url.searchParams.keys()) {
      if (key !== "state" && key !== "limit") {
        throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}'`);
      }
    }
    const rawState = input.url.searchParams.get("state");
    if (
      rawState !== null &&
      !(GENERATION_JOB_STATES as readonly string[]).includes(rawState)
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Invalid state filter '${rawState}'; expected one of ${GENERATION_JOB_STATES.join(", ")}`,
      );
    }
    const stateFilter = rawState as GenerationJobState | null;
    const rawLimit = input.url.searchParams.get("limit");
    const limit = rawLimit === null ? 20 : parsePositiveIntParam(rawLimit, 1, 50, "limit");

    const envelopes = await scanAllWorkflowJobs();
    const ownerEnvelopes = envelopes.filter((env) => asStored(env).job.ownerActorId === context.actorId);
    const settledJobs: GenerationJob[] = [];
    for (const env of ownerEnvelopes) {
      const settled = await ensureSettled(env);
      const job = asStored(settled).job;
      if (stateFilter === null || job.state === stateFilter) {
        settledJobs.push(job);
      }
    }
    settledJobs.sort((a, b) => (a.updatedAt < b.updatedAt ? 1 : a.updatedAt > b.updatedAt ? -1 : 0));
    return {
      status: 200,
      data: { jobs: settledJobs.slice(0, limit).map((j) => projectJobView(j, "owner")) },
    };
  }

  // ---- POST /v1/generation/jobs/expire-due : paginated worker sweep & lost-settlement recovery ------------
  if (method === "POST" && path === "/v1/generation/jobs/expire-due") {
    assertNoQueryParams(input.url, "POST /v1/generation/jobs/expire-due");
    if (!isWorker) throw new DomainError("AUTH_FORBIDDEN", "Expiry sweeps require a service account");
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "expire-due body");
    allowKeys(body, [], "expire-due body");

    return runDurableJobAction("expire-due", key, body, null, async () => {
      const records = await scanAllWorkflowJobs();
      const timedOut: string[] = [];
      const expired: string[] = [];
      for (const record of records) {
        const stored = asStored(record);
        const job = stored.job;
        const nowIso = clock().toISOString();
        if (
          (["queued", "preflight", "running", "quality-review"] as readonly string[]).includes(job.state) &&
          nowIso >= job.deadlineAt
        ) {
          try {
            const after = await mutateInternal(
              job.id,
              loadInternalJob,
              (current) =>
                (["queued", "preflight", "running", "quality-review"] as readonly string[]).includes(current.state) &&
                clock().toISOString() >= current.deadlineAt
                  ? applyJobCommand(current, { type: "timeout" }, { now: clock(), actorKind: "system" })
                  : current,
              "timeout",
            );
            if (after.version > job.version) timedOut.push(job.id);
          } catch (error) {
            if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
          }
        } else if (job.state !== "expired" && job.state !== "cancelled" && nowIso >= job.retentionUntil) {
          try {
            const after = await mutateInternal(
              job.id,
              loadInternalJob,
              (current) =>
                current.state !== "expired" &&
                current.state !== "cancelled" &&
                clock().toISOString() >= current.retentionUntil
                  ? applyJobCommand(current, { type: "expire" }, { now: clock(), actorKind: "system" })
                  : current,
              "expire",
            );
            if (after.state === "expired") expired.push(job.id);
          } catch (error) {
            if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
          }
        } else if (stored.settlementSyncedVersion < job.version) {
          try {
            await ensureSettled(record);
          } catch (error) {
            if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
          }
        }
      }
      return { status: 200, data: { timedOut, expired } };
    });
  }

  const match = JOB_ROUTE.exec(path);
  if (match === null) throw new DomainError("RESOURCE_NOT_FOUND", "Generation job route was not found");
  const jobId = match[1]!;
  const action = match[2];

  // ---- GET /v1/generation/jobs/:id (strictly owner-scoped polling + deep-link resume) ---------------------
  if (method === "GET" && action === undefined) {
    for (const key of input.url.searchParams.keys()) {
      if (key !== "sinceVersion") {
        throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}'`);
      }
    }
    const rawSince = input.url.searchParams.get("sinceVersion");
    const sinceVersion =
      rawSince === null ? null : parsePositiveIntParam(rawSince, 1, 1_000_000_000, "sinceVersion");
    const settled = await ensureSettled(await loadOwnerJob(jobId));
    const job = asStored(settled).job;
    if (sinceVersion !== null && sinceVersion === job.version) {
      return {
        status: 200,
        data: {
          changed: false,
          version: job.version,
          pollAfterMs: (projectJobView(job, "owner") as { pollAfterMs: number | null }).pollAfterMs,
        },
      };
    }
    return { status: 200, data: { changed: true, job: projectJobView(job, "owner") } };
  }

  // ---- GET /v1/generation/jobs/:id/events (SSE milestone push degradable to polling) ----------------------
  if (method === "GET" && action === "events") {
    assertNoQueryParams(input.url, "GET /v1/generation/jobs/:id/events");
    const settled = await ensureSettled(await loadOwnerJob(jobId));
    const job = asStored(settled).job;
    return { status: 200, sse: formatJobSseStream(job) };
  }

  // ---- GET /v1/generation/jobs/:id/support-trace (support/admin only, always audited) ---------------------
  if (method === "GET" && action === "support-trace") {
    assertNoQueryParams(input.url, "GET /v1/generation/jobs/:id/support-trace");
    if (!isSupport) {
      throw new DomainError("AUTH_FORBIDDEN", "Support traces require support_agent or platform_admin authority");
    }
    const job = asStored(await ensureSettled(await loadInternalJob(jobId))).job;
    await runtime.appendAudit(sys, {
      action: "generation.job.support_trace_viewed",
      resourceType: GENERATION_JOBS_COLLECTION,
      resourceId: jobId,
      details: { actorId: context.actorId, ownerActorId: job.ownerActorId },
    });
    return { status: 200, data: { job: projectJobView(job, "support") } };
  }

  if (
    method !== "POST" ||
    action === undefined ||
    action === "support-trace" ||
    action === "events"
  ) {
    throw new DomainError("RESOURCE_NOT_FOUND", "Generation job route was not found");
  }
  assertNoQueryParams(input.url, `POST ${path}`);
  const key = requireKey(input.idempotencyKey);

  // ---- POST /v1/generation/jobs/:id/progress : idempotent workflow milestones -----------------------------
  if (action === "progress") {
    if (!isWorker) {
      throw new DomainError("AUTH_FORBIDDEN", "Progress milestones may only be reported by the generation workflow");
    }
    const rawBody = plainObject(await input.readBody(), "progress body");
    const command = parseWorkerCommand(rawBody);
    return runDurableJobAction(`progress:${jobId}`, key, rawBody, jobId, async () => {
      const job = await mutateInternal(
        jobId,
        loadInternalJob,
        (current) => applyJobCommand(current, command, { now: clock(), actorKind: "worker" }),
        command.type,
      );
      return { status: 200, data: { job: projectJobView(job, "support") } };
    });
  }

  // ---- owner actions (cancel | retry) ---------------------------------------------------------------------
  const actorKind: ActorKind = "consumer";

  if (action === "cancel") {
    const rawBody = plainObject(await input.readBody(), "cancel body");
    allowKeys(rawBody, [], "cancel body");
    await loadOwnerJob(jobId);
    return runDurableJobAction(`cancel:${jobId}`, key, rawBody, jobId, async () => {
      const job = await mutateInternal(
        jobId,
        loadOwnerJob,
        (job0) => applyJobCommand(job0, { type: "cancel" }, { now: clock(), actorKind }),
        "cancel",
      );
      return { status: 200, data: { job: projectJobView(job, "owner") } };
    });
  }

  // action === "retry"
  const rawBody = plainObject(await input.readBody(), "retry body");
  allowKeys(rawBody, ["nodeIds"], "retry body");
  const nodeIds = rawBody.nodeIds === undefined ? undefined : stringArray(rawBody.nodeIds, "nodeIds");
  await loadOwnerJob(jobId);

  return runDurableJobAction(`retry:${jobId}`, key, rawBody, jobId, async () => {
    const envelope = await loadOwnerJob(jobId);
    const current = asStored(envelope).job;

    if (current.state !== "partial" && current.state !== "failed") {
      throw new DomainError("VERSION_CONFLICT", `A ${current.state} job cannot be retried`);
    }

    // Mandatory Spec §9 & §10: re-verify live participant consent and non-deleted source asset before any retry
    await assertEligibleSourceAsset(current.sourceAssetId);

    if (current.state === "partial") {
      const job = await mutateInternal(
        jobId,
        loadOwnerJob,
        (job0) =>
          applyJobCommand(
            job0,
            { type: "retry_failed", ...(nodeIds === undefined ? {} : { nodeIds }) },
            { now: clock(), actorKind },
          ),
        "retry_failed",
      );
      return { status: 200, data: { job: projectJobView(job, "owner") } };
    }

    // current.state === "failed"
    if (nodeIds !== undefined) {
      throw new DomainError("VALIDATION_FAILED", "nodeIds may only be specified when retrying a partial job");
    }
    const attemptNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    const reference = `${jobId}:retry:${attemptNonce}`;
    const command: JobCommand = { type: "retry_job", reservationReference: reference };
    // Dry-run state machine validation (RETRY_LIMIT, retentionUntil) before touching credits
    applyJobCommand(current, command, { now: clock(), actorKind });

    await ledger((svc) =>
      svc.credit({
        id: `reserve:${reference}`,
        accountId: context.actorId,
        kind: "reserve",
        amount: current.nodes.length,
        reservationId: reference,
        sourceId: `generation-job:${jobId}`,
      }),
    );

    try {
      const job = await mutateInternal(
        jobId,
        loadOwnerJob,
        (job0) =>
          job0.state === "queued" && job0.reservation.reference === reference
            ? job0
            : applyJobCommand(job0, command, { now: clock(), actorKind }),
        "retry_job",
      );
      return { status: 200, data: { job: projectJobView(job, "owner") } };
    } catch (error) {
      const latest = await tryGet(jobId);
      if (latest === undefined || asStored(latest).job.reservation.reference !== reference) {
        await ledger((svc) =>
          svc.credit({
            id: `release:${reference}:retry-rollback`,
            accountId: context.actorId,
            kind: "release",
            amount: current.nodes.length,
            reservationId: reference,
            sourceId: `generation-job:${jobId}`,
          }),
        );
      }
      throw error;
    }
  });
}

async function tryGet2(
  runtime: LifeTimeMachineRuntimePort,
  sys: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope | undefined> {
  try {
    return await runtime.getRecord(sys, collection, id);
  } catch (error) {
    if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") return undefined;
    throw error;
  }
}
