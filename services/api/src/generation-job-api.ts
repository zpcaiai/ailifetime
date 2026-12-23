import { createHash } from "node:crypto";
import {
  CommerceError,
  SubscriptionCreditGiftService,
  type CommerceFinanceRepository,
} from "@ltm/commerce-platform";
import {
  DomainError,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import { mapCommerceError } from "./commerce-api.js";
import {
  applyJobCommand,
  createGenerationJob,
  generationRequestFingerprint,
  normalizeTargetAges,
  projectJobView,
  type ActorKind,
  type GenerationJob,
  type JobCommand,
} from "./generation-job-state.js";

/**
 * B09 generation-job controller. Job state lives in tenant-scoped runtime records; every unit of work is paid
 * for through the B27 hash-chained credit ledger. Ledger movements use deterministic entry ids derived from the
 * job and node ids, so replays, double submits and crash-retries can never charge or refund twice.
 */
export const GENERATION_JOBS_COLLECTION = "generation.jobs";
const MAX_CAS_RETRIES = 4;
const USER_ERROR_CODE = /^[A-Z][A-Z0-9_]{2,63}$/u;
const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
const JOB_ROUTE = new RegExp(`^/v1/generation/jobs/(${ID})(?:/(cancel|retry|progress|support-trace))?$`, "u");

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

type HttpResult = Readonly<{ status: number; data: unknown }>;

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
    if (!allowed.includes(key)) throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
  }
}

function str(record: Record<string, unknown>, key: string, max = 200): string {
  const value = record[key];
  if (typeof value !== "string" || value.trim() === "" || value.length > max) {
    throw new DomainError("VALIDATION_FAILED", `${key} must be a non-empty string`);
  }
  return value.trim();
}

function stringArray(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value) || value.length > 50 || value.some((item) => typeof item !== "string" || item.trim() === "" || item.length > 128)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an array of non-empty identifiers`);
  }
  return value.map((item) => String(item));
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

function asStored(envelope: RecordEnvelope): StoredJob {
  return envelope.data as unknown as StoredJob;
}

function toRecordData(stored: StoredJob): JsonObject {
  return stored as unknown as JsonObject;
}

function requireKey(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 200) {
    throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key header (8..200 chars) is required for generation job mutations");
  }
  return key.trim();
}

export async function handleGenerationJobRequest(input: GenerationJobHttpInput): Promise<HttpResult | undefined> {
  const { method, path, context, runtime } = input;
  if (path !== "/v1/generation/jobs" && !path.startsWith("/v1/generation/jobs/")) return undefined;
  const clock = input.now ?? (() => new Date());
  const sys = systemActor(context.tenantId, context.requestId ?? "b09");

  const consumerRoles = ["consumer", "studio_operator", "partner_admin"];
  const supportRoles = ["support_agent", "platform_admin"];
  const isWorker = hasRole(context, "service_account");
  const isSupport = hasRole(context, ...supportRoles);

  function pepper(): string {
    if (typeof input.paymentWebhookSecret !== "string" || input.paymentWebhookSecret.length < 32) {
      throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", "Credit ledger pepper is not configured on this API instance");
    }
    return sha256(`ltm-b27-gift-pepper-v1:${input.paymentWebhookSecret}`);
  }

  async function ledger<T>(work: (svc: SubscriptionCreditGiftService) => T): Promise<T> {
    const svc = new SubscriptionCreditGiftService(pepper(), clock);
    try {
      return await svc.transactInRepository(input.commerceRepository, context.tenantId, (active) => work(active));
    } catch (error) {
      if (error instanceof CommerceError && /balance is insufficient/u.test(error.message)) {
        throw new DomainError("PROCESSING_RESTRICTED", "CREDIT_BALANCE_INSUFFICIENT: not enough credits to reserve this generation job");
      }
      return mapCommerceError(error);
    }
  }

  async function tryGet(jobId: string): Promise<RecordEnvelope | undefined> {
    try {
      return await runtime.getRecord(sys, GENERATION_JOBS_COLLECTION, jobId);
    } catch (error) {
      if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") return undefined;
      throw error;
    }
  }

  /** Owners and internal readers may see a job; everyone else gets 404 so ids cannot be enumerated. */
  function visible(job: GenerationJob): boolean {
    return job.ownerActorId === context.actorId || isSupport || isWorker;
  }

  async function load(jobId: string): Promise<RecordEnvelope> {
    const envelope = await tryGet(jobId);
    if (envelope === undefined || !visible(asStored(envelope).job)) throw new DomainError("RESOURCE_NOT_FOUND", "Generation job does not exist");
    return envelope;
  }

  /** Idempotent ledger settlement: one consume per delivered node, one release per compensation intent. */
  async function settle(job: GenerationJob): Promise<void> {
    if (job.reservation.kind !== "credit") return;
    const reference = job.reservation.reference;
    const sourceId = `generation-job:${job.id}`;
    await ledger((svc) => {
      for (const node of job.nodes) {
        if (node.delivered === true) {
          svc.credit({ id: `consume:${reference}:${node.nodeId}`, accountId: job.ownerActorId, kind: "consume", amount: 1, reservationId: reference, sourceId });
        }
      }
      for (const intent of job.compensationIntents) {
        if (intent.reservationReference === reference) {
          svc.credit({ id: `release:${intent.id}`, accountId: job.ownerActorId, kind: "release", amount: intent.units, reservationId: reference, sourceId });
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
      if (error instanceof DomainError && (error.code === "VERSION_CONFLICT" || error.code === "IDEMPOTENCY_CONFLICT")) return (await tryGet(envelope.id)) ?? envelope;
      throw error;
    }
  }

  async function mutate(jobId: string, step: (job: GenerationJob) => GenerationJob, label: string): Promise<GenerationJob> {
    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const envelope = await load(jobId);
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
        if (error instanceof DomainError && (error.code === "VERSION_CONFLICT" || error.code === "IDEMPOTENCY_CONFLICT") && attempt < MAX_CAS_RETRIES - 1) continue;
        throw error;
      }
    }
    throw new DomainError("VERSION_CONFLICT", "Generation job changed concurrently; retry the request");
  }

  const ownerView = (job: GenerationJob) => projectJobView(job, isSupport && job.ownerActorId !== context.actorId ? "support" : "owner");

  function parseWorkerCommand(body: Record<string, unknown>): JobCommand {
    const type = str(body, "command", 40);
    const errorCode = (): string => {
      const code = str(body, "userErrorCode", 64);
      if (!USER_ERROR_CODE.test(code)) throw new DomainError("VALIDATION_FAILED", "userErrorCode must be a stable upper-case code");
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
        return { type, nodeId: str(body, "nodeId", 64), providerOperationId: str(body, "providerOperationId", 200) };
      case "node_failed":
        allowKeys(body, ["command", "nodeId", "userErrorCode"], "progress body");
        return { type, nodeId: str(body, "nodeId", 64), userErrorCode: errorCode() };
      case "quality_result":
        allowKeys(body, ["command", "passedNodeIds", "rejectedNodeIds"], "progress body");
        return { type, passedNodeIds: stringArray(body.passedNodeIds, "passedNodeIds"), rejectedNodeIds: stringArray(body.rejectedNodeIds, "rejectedNodeIds") };
      default:
        throw new DomainError("VALIDATION_FAILED", `Unsupported worker command '${type}'`);
    }
  }

  // ---- POST /v1/generation/jobs : idempotent submit -------------------------------------------------------
  if (method === "POST" && path === "/v1/generation/jobs") {
    if (!hasRole(context, ...consumerRoles)) throw new DomainError("AUTH_FORBIDDEN", "Generation jobs are submitted by the account owner");
    const key = requireKey(input.idempotencyKey);
    const body = plainObject(await input.readBody(), "generation job body");
    allowKeys(body, ["sourceAssetId", "targetAges"], "generation job body");
    const sourceAssetId = str(body, "sourceAssetId");
    if (!Array.isArray(body.targetAges)) throw new DomainError("VALIDATION_FAILED", "targetAges must be an array of ages");
    const targetAges = normalizeTargetAges(body.targetAges as number[]);
    const fingerprint = generationRequestFingerprint(sourceAssetId, targetAges);
    const jobId = `gjob_${sha256(`${context.tenantId}\u0000${context.actorId}\u0000${key}`).slice(0, 40)}`;

    const existing = await tryGet(jobId);
    if (existing !== undefined) {
      const stored = asStored(existing);
      if (stored.job.requestFingerprint !== fingerprint) throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key was reused with a different generation request");
      const settled = await ensureSettled(existing);
      return { status: 200, data: { job: projectJobView(asStored(settled).job, "owner"), replayed: true } };
    }

    const intake = await tryGet2(runtime, sys, "media.intake-results", sourceAssetId);
    if (intake === undefined || intake.ownerActorId !== context.actorId || intake.data.executionState !== "persisted") {
      throw new DomainError("VALIDATION_FAILED", "sourceAssetId must be an accepted photo intake owned by the caller");
    }

    const reference = jobId;
    await ledger((svc) =>
      svc.credit({ id: `reserve:${reference}`, accountId: context.actorId, kind: "reserve", amount: targetAges.length, reservationId: reference, sourceId: `generation-job:${jobId}` }),
    );
    try {
      const job = createGenerationJob({ id: jobId, ownerActorId: context.actorId, idempotencyKey: key, sourceAssetId, targetAges, reservation: { kind: "credit", reference }, traceId: `trace_${sha256(jobId).slice(0, 24)}`, now: clock() });
      await runtime.createRecord(sys, {
        collection: GENERATION_JOBS_COLLECTION,
        id: jobId,
        processingPurpose: "product_operation",
        ownerActorId: context.actorId,
        participantIds: [],
        data: toRecordData({ job, settlementSyncedVersion: job.version }),
        idempotencyKey: `b09-create:${jobId}`,
      });
      await runtime.appendAudit(sys, { action: "generation.job.submitted", resourceType: GENERATION_JOBS_COLLECTION, resourceId: jobId, details: { actorId: context.actorId, nodes: targetAges.length } });
      return { status: 201, data: { job: projectJobView(job, "owner"), replayed: false } };
    } catch (error) {
      const raced = await tryGet(jobId);
      if (raced !== undefined) return { status: 200, data: { job: projectJobView(asStored(raced).job, "owner"), replayed: true } };
      await ledger((svc) => svc.credit({ id: `release:${reference}:submit-failed`, accountId: context.actorId, kind: "release", amount: targetAges.length, reservationId: reference, sourceId: `generation-job:${jobId}` }));
      throw error;
    }
  }

  // ---- GET /v1/generation/jobs : recover jobs across devices ----------------------------------------------
  if (method === "GET" && path === "/v1/generation/jobs") {
    if (!hasRole(context, ...consumerRoles, ...supportRoles)) throw new DomainError("AUTH_FORBIDDEN", "Principal cannot list generation jobs");
    for (const key of input.url.searchParams.keys()) if (key !== "state" && key !== "limit") throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}'`);
    const stateFilter = input.url.searchParams.get("state");
    const limit = Math.min(50, Math.max(1, Number(input.url.searchParams.get("limit") ?? 20) || 20));
    const records = await runtime.listRecords(sys, { collection: GENERATION_JOBS_COLLECTION, limit: 200 });
    const jobs = records
      .map((record) => asStored(record).job)
      .filter((job) => (job.ownerActorId === context.actorId || (isSupport && !hasRole(context, ...consumerRoles))) && (stateFilter === null || job.state === stateFilter))
      .sort((a, b) => (a.updatedAt < b.updatedAt ? 1 : a.updatedAt > b.updatedAt ? -1 : 0))
      .slice(0, limit);
    return { status: 200, data: { jobs: jobs.map(ownerView) } };
  }

  // ---- POST /v1/generation/jobs/expire-due : worker sweep --------------------------------------------------
  if (method === "POST" && path === "/v1/generation/jobs/expire-due") {
    if (!isWorker) throw new DomainError("AUTH_FORBIDDEN", "Expiry sweeps require a service account");
    requireKey(input.idempotencyKey);
    const records = await runtime.listRecords(sys, { collection: GENERATION_JOBS_COLLECTION, limit: 200 });
    const timedOut: string[] = [];
    const expired: string[] = [];
    for (const record of records) {
      const job = asStored(record).job;
      const nowIso = clock().toISOString();
      if ((job.state === "queued" || job.state === "preflight" || job.state === "running") && nowIso >= job.deadlineAt) {
        await mutate(job.id, (current) => (nowIso >= current.deadlineAt ? applyJobCommand(current, { type: "timeout" }, { now: clock(), actorKind: "system" }) : current), "timeout");
        timedOut.push(job.id);
      } else if (job.state !== "expired" && job.state !== "cancelled" && nowIso >= job.retentionUntil) {
        await mutate(job.id, (current) => applyJobCommand(current, { type: "expire" }, { now: clock(), actorKind: "system" }), "expire");
        expired.push(job.id);
      }
    }
    return { status: 200, data: { timedOut, expired } };
  }

  const match = JOB_ROUTE.exec(path);
  if (match === null) throw new DomainError("RESOURCE_NOT_FOUND", "Generation job route was not found");
  const jobId = match[1]!;
  const action = match[2];

  // ---- GET /v1/generation/jobs/:id (polling + deep-link resume) -------------------------------------------
  if (method === "GET" && action === undefined) {
    for (const key of input.url.searchParams.keys()) if (key !== "sinceVersion") throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}'`);
    const settled = await ensureSettled(await load(jobId));
    const job = asStored(settled).job;
    const since = input.url.searchParams.get("sinceVersion");
    if (since !== null && Number(since) === job.version) {
      return { status: 200, data: { changed: false, version: job.version, pollAfterMs: (projectJobView(job, "owner") as { pollAfterMs: number | null }).pollAfterMs } };
    }
    return { status: 200, data: { changed: true, job: ownerView(job) } };
  }

  if (method === "GET" && action === "support-trace") {
    if (!isSupport) throw new DomainError("AUTH_FORBIDDEN", "Support traces require support or platform authority");
    const job = asStored(await ensureSettled(await load(jobId))).job;
    return { status: 200, data: { job: projectJobView(job, "support") } };
  }

  if (method !== "POST" || action === undefined || action === "support-trace") throw new DomainError("RESOURCE_NOT_FOUND", "Generation job route was not found");
  requireKey(input.idempotencyKey);

  // ---- POST /v1/generation/jobs/:id/progress : workflow milestones ----------------------------------------
  if (action === "progress") {
    if (!isWorker) throw new DomainError("AUTH_FORBIDDEN", "Progress milestones may only be reported by the generation workflow");
    const command = parseWorkerCommand(plainObject(await input.readBody(), "progress body"));
    const job = await mutate(jobId, (current) => applyJobCommand(current, command, { now: clock(), actorKind: "worker" }), command.type);
    return { status: 200, data: { job: projectJobView(job, "support") } };
  }

  // ---- owner actions ----------------------------------------------------------------------------------------
  const envelope = await load(jobId);
  const current = asStored(envelope).job;
  if (current.ownerActorId !== context.actorId) throw new DomainError("RESOURCE_NOT_FOUND", "Generation job does not exist");
  const actorKind: ActorKind = "consumer";

  if (action === "cancel") {
    plainObject(await input.readBody(), "cancel body");
    const job = await mutate(jobId, (job0) => applyJobCommand(job0, { type: "cancel" }, { now: clock(), actorKind }), "cancel");
    return { status: 200, data: { job: projectJobView(job, "owner") } };
  }

  // retry
  const body = plainObject(await input.readBody(), "retry body");
  allowKeys(body, ["nodeIds"], "retry body");
  if (current.state === "partial") {
    const nodeIds = body.nodeIds === undefined ? undefined : stringArray(body.nodeIds, "nodeIds");
    const job = await mutate(jobId, (job0) => applyJobCommand(job0, { type: "retry_failed", ...(nodeIds === undefined ? {} : { nodeIds }) }, { now: clock(), actorKind }), "retry_failed");
    return { status: 200, data: { job: projectJobView(job, "owner") } };
  }
  if (current.state === "failed") {
    const attempt = Math.max(...current.nodes.map((n) => n.attempts)) + 1;
    const reference = `${jobId}:r${attempt}`;
    const command: JobCommand = { type: "retry_job", reservationReference: reference };
    applyJobCommand(current, command, { now: clock(), actorKind }); // dry run: reject before any credit is reserved
    await ledger((svc) => svc.credit({ id: `reserve:${reference}`, accountId: context.actorId, kind: "reserve", amount: current.nodes.length, reservationId: reference, sourceId: `generation-job:${jobId}` }));
    const job = await mutate(
      jobId,
      (job0) => (job0.state === "queued" && job0.reservation.reference === reference ? job0 : applyJobCommand(job0, command, { now: clock(), actorKind })),
      "retry_job",
    );
    return { status: 200, data: { job: projectJobView(job, "owner") } };
  }
  throw new DomainError("VERSION_CONFLICT", `A ${current.state} job cannot be retried`);
}

async function tryGet2(runtime: LifeTimeMachineRuntimePort, sys: ActorContext, collection: string, id: string): Promise<RecordEnvelope | undefined> {
  try {
    return await runtime.getRecord(sys, collection, id);
  } catch (error) {
    if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") return undefined;
    throw error;
  }
}
