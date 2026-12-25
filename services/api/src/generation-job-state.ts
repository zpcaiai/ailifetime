import { createHash } from "node:crypto";
import { DomainError, canonicalJson } from "@ltm/core";

/**
 * B09 generation-job state machine. Pure and persistence-agnostic: every operation takes an immutable job
 * snapshot and returns the next snapshot (or throws), so the HTTP/PostgreSQL layer can apply it under
 * optimistic concurrency. Progress is derived only from real node/milestone facts, and every terminal state
 * carries a reservation settlement that is checked by `assertJobConsistent` after each transition.
 */

export const GENERATION_JOB_STATES = ["queued", "preflight", "running", "quality-review", "ready", "partial", "failed", "cancelled", "expired"] as const;
export type GenerationJobState = (typeof GENERATION_JOB_STATES)[number];
export const JOB_MILESTONES = ["accepted", "inputs_verified", "provider_started", "outputs_received", "quality_checked", "complete"] as const;
export type JobMilestone = (typeof JOB_MILESTONES)[number];
export const MAX_NODE_ATTEMPTS = 3;
export const MAX_JOB_NODES = 21;
const MAX_EVENTS = 200;

const TRANSITIONS: Readonly<Record<GenerationJobState, readonly GenerationJobState[]>> = Object.freeze({
  queued: ["preflight", "cancelled", "failed", "expired"],
  preflight: ["running", "failed", "cancelled", "expired"],
  running: ["quality-review", "partial", "failed", "cancelled", "expired"],
  "quality-review": ["ready", "partial", "failed", "cancelled", "expired"],
  ready: ["expired"],
  partial: ["running", "cancelled", "expired"],
  failed: ["queued", "expired"],
  cancelled: [],
  expired: [],
});

export type NodeStatus = "pending" | "completed" | "failed";
export interface JobNode {
  readonly nodeId: string;
  readonly targetAge: number;
  readonly status: NodeStatus;
  readonly attempts: number;
  /** True once the node passed quality review: only delivered nodes are ever charged. */
  readonly delivered?: boolean;
  readonly providerOperationId?: string;
  readonly userErrorCode?: string;
}

export type ReservationKind = "credit" | "payment";
export interface JobReservation {
  readonly kind: ReservationKind;
  readonly reference: string;
  readonly units: number;
  readonly committedUnits: number;
  readonly heldUnits: number;
  readonly releasedUnits: number;
}

export interface CompensationIntent {
  readonly id: string;
  readonly action: "release_credits" | "refund_payment";
  readonly reservationReference: string;
  readonly units: number;
  readonly reason: string;
  readonly at: string;
}

export interface JobEvent {
  readonly seq: number;
  readonly at: string;
  readonly from: GenerationJobState | null;
  readonly to: GenerationJobState;
  readonly milestone: JobMilestone;
  readonly reason: string;
  readonly actorKind: ActorKind;
}

export type ActorKind = "consumer" | "worker" | "system" | "support";

export interface GenerationJob {
  readonly id: string;
  readonly ownerActorId: string;
  readonly idempotencyKey: string;
  readonly requestFingerprint: string;
  readonly sourceAssetId: string;
  readonly state: GenerationJobState;
  readonly milestone: JobMilestone;
  readonly nodes: readonly JobNode[];
  readonly reservation: JobReservation;
  readonly compensationIntents: readonly CompensationIntent[];
  readonly traceId: string;
  readonly userErrorCode?: string;
  readonly deadlineAt: string;
  readonly retentionUntil: string;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly version: number;
  readonly events: readonly JobEvent[];
}

export interface CreateJobInput {
  readonly id: string;
  readonly ownerActorId: string;
  readonly idempotencyKey: string;
  readonly sourceAssetId: string;
  readonly targetAges: readonly number[];
  readonly reservation: { readonly kind: ReservationKind; readonly reference: string };
  readonly traceId: string;
  readonly now: Date;
  readonly deadlineMs?: number;
  readonly retentionMs?: number;
}

export type JobCommand =
  | { readonly type: "begin_preflight" }
  | { readonly type: "preflight_passed" }
  | { readonly type: "preflight_failed"; readonly userErrorCode: string }
  | { readonly type: "node_completed"; readonly nodeId: string; readonly providerOperationId: string }
  | { readonly type: "node_failed"; readonly nodeId: string; readonly userErrorCode: string }
  | { readonly type: "generation_finished" }
  | { readonly type: "quality_result"; readonly passedNodeIds: readonly string[]; readonly rejectedNodeIds: readonly string[] }
  | { readonly type: "cancel" }
  | { readonly type: "retry_failed"; readonly nodeIds?: readonly string[] }
  | { readonly type: "retry_job"; readonly reservationReference: string }
  | { readonly type: "timeout" }
  | { readonly type: "expire" };

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function conflict(message: string): never {
  throw new DomainError("VERSION_CONFLICT", message);
}

function invalid(message: string): never {
  throw new DomainError("VALIDATION_FAILED", message);
}

export function normalizeTargetAges(ages: readonly number[]): readonly number[] {
  if (!Array.isArray(ages) || ages.length === 0 || ages.length > MAX_JOB_NODES) invalid(`targetAges must contain 1..${MAX_JOB_NODES} ages`);
  for (const age of ages) {
    if (!Number.isInteger(age) || age < 0 || age > 100) invalid("every target age must be an integer from 0 through 100");
  }
  const unique = [...new Set(ages)].sort((a, b) => a - b);
  if (unique.length !== ages.length) invalid("targetAges must not contain duplicates");
  return unique;
}

export function generationRequestFingerprint(sourceAssetId: string, targetAges: readonly number[]): string {
  return sha256(canonicalJson({ sourceAssetId, targetAges: normalizeTargetAges(targetAges) }));
}

function isoPlus(now: Date, ms: number): string {
  return new Date(now.getTime() + ms).toISOString();
}

function appendEvent(job: GenerationJob, to: GenerationJobState, milestone: JobMilestone, reason: string, actorKind: ActorKind, now: Date): readonly JobEvent[] {
  const next: JobEvent = Object.freeze({ seq: (job.events.at(-1)?.seq ?? 0) + 1, at: now.toISOString(), from: job.state, to, milestone, reason, actorKind });
  return Object.freeze([...job.events, next].slice(-MAX_EVENTS));
}

export function createGenerationJob(input: CreateJobInput): GenerationJob {
  for (const [label, value] of [["job id", input.id], ["owner", input.ownerActorId], ["idempotency key", input.idempotencyKey], ["source asset", input.sourceAssetId], ["reservation reference", input.reservation.reference], ["trace id", input.traceId]] as const) {
    if (typeof value !== "string" || value.trim() === "" || value.length > 200) invalid(`${label} is required`);
  }
  if (input.reservation.kind !== "credit" && input.reservation.kind !== "payment") invalid("reservation kind must be credit or payment");
  const ages = normalizeTargetAges(input.targetAges);
  const nodes = ages.map((targetAge): JobNode => Object.freeze({ nodeId: `age-${targetAge}`, targetAge, status: "pending", attempts: 1 }));
  const deadlineMs = input.deadlineMs ?? 30 * 60_000;
  const retentionMs = input.retentionMs ?? 30 * 86_400_000;
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs < 1_000 || !Number.isSafeInteger(retentionMs) || retentionMs < deadlineMs) invalid("deadline and retention must be positive and retention must not be shorter than the deadline");
  const created: GenerationJob = {
    id: input.id,
    ownerActorId: input.ownerActorId,
    idempotencyKey: input.idempotencyKey,
    requestFingerprint: generationRequestFingerprint(input.sourceAssetId, ages),
    sourceAssetId: input.sourceAssetId,
    state: "queued",
    milestone: "accepted",
    nodes: Object.freeze(nodes),
    reservation: Object.freeze({ kind: input.reservation.kind, reference: input.reservation.reference, units: nodes.length, committedUnits: 0, heldUnits: nodes.length, releasedUnits: 0 }),
    compensationIntents: Object.freeze([]),
    traceId: input.traceId,
    deadlineAt: isoPlus(input.now, deadlineMs),
    retentionUntil: isoPlus(input.now, retentionMs),
    createdAt: input.now.toISOString(),
    updatedAt: input.now.toISOString(),
    version: 1,
    events: Object.freeze([Object.freeze({ seq: 1, at: input.now.toISOString(), from: null, to: "queued", milestone: "accepted", reason: "submitted", actorKind: "consumer" } satisfies JobEvent)]),
  };
  assertJobConsistent(created);
  return Object.freeze(created);
}

function counts(job: GenerationJob): { completed: number; failed: number; pending: number; delivered: number; awaitingReview: number } {
  return {
    completed: job.nodes.filter((n) => n.status === "completed").length,
    failed: job.nodes.filter((n) => n.status === "failed").length,
    pending: job.nodes.filter((n) => n.status === "pending").length,
    delivered: job.nodes.filter((n) => n.delivered === true).length,
    awaitingReview: job.nodes.filter((n) => n.status === "completed" && n.delivered !== true).length,
  };
}

export function assertJobConsistent(job: GenerationJob): void {
  const r = job.reservation;
  const broken = (message: string): never => {
    throw new DomainError("INTERNAL_ERROR", `generation job invariant violated: ${message}`);
  };
  if (r.committedUnits + r.heldUnits + r.releasedUnits !== r.units || [r.committedUnits, r.heldUnits, r.releasedUnits].some((v) => !Number.isInteger(v) || v < 0)) broken("reservation units do not balance");
  const c = counts(job);
  if (r.committedUnits !== c.delivered) broken("committed units must equal the number of delivered nodes");
  if (job.state === "ready" && (r.committedUnits !== r.units || r.heldUnits !== 0 || c.delivered !== job.nodes.length)) broken("ready job must have every node completed and every unit committed");
  if (job.state === "partial" && (c.delivered === 0 || c.failed === 0 || c.pending !== 0 || r.heldUnits !== c.failed)) broken("partial job must commit exactly the delivered nodes and hold exactly the failed nodes");
  if ((job.state === "failed" || job.state === "cancelled" || job.state === "expired") && r.heldUnits !== 0) broken("terminal job must not hold reserved units");
  if (job.state === "failed" && r.committedUnits !== 0) broken("failed job must not commit units");
  if ((job.state === "queued" || job.state === "preflight" || job.state === "running" || job.state === "quality-review") && r.releasedUnits !== 0) broken("in-flight job must hold every undelivered unit and release nothing");
}

function release(job: GenerationJob, reason: string, now: Date): { reservation: JobReservation; intents: readonly CompensationIntent[] } {
  const r = job.reservation;
  if (r.heldUnits === 0) return { reservation: r, intents: job.compensationIntents };
  const intent: CompensationIntent = Object.freeze({
    id: `comp:${job.id}:${job.compensationIntents.length + 1}`,
    action: r.kind === "credit" ? "release_credits" : "refund_payment",
    reservationReference: r.reference,
    units: r.heldUnits,
    reason,
    at: now.toISOString(),
  });
  return { reservation: Object.freeze({ ...r, heldUnits: 0, releasedUnits: r.releasedUnits + r.heldUnits }), intents: Object.freeze([...job.compensationIntents, intent]) };
}

function transitionTo(
  job: GenerationJob,
  target: GenerationJobState,
  patch: Partial<Pick<GenerationJob, "milestone" | "nodes" | "reservation" | "compensationIntents" | "userErrorCode" | "deadlineAt">> & { clearError?: boolean },
  reason: string,
  actorKind: ActorKind,
  now: Date,
): GenerationJob {
  if (!TRANSITIONS[job.state].includes(target)) conflict(`invalid generation transition ${job.state} -> ${target}`);
  const { clearError, ...fields } = patch;
  const milestone = fields.milestone ?? job.milestone;
  const base = { ...job, ...fields } as GenerationJob & { userErrorCode?: string };
  if (clearError === true) delete base.userErrorCode;
  const next: GenerationJob = Object.freeze({ ...base, state: target, milestone, version: job.version + 1, updatedAt: now.toISOString(), events: appendEvent(job, target, milestone, reason, actorKind, now) });
  assertJobConsistent(next);
  return next;
}

function updateNode(job: GenerationJob, nodeId: string, update: (node: JobNode) => JobNode): readonly JobNode[] {
  if (!job.nodes.some((n) => n.nodeId === nodeId)) throw new DomainError("RESOURCE_NOT_FOUND", `generation node '${nodeId}' does not exist`);
  return Object.freeze(job.nodes.map((n) => (n.nodeId === nodeId ? Object.freeze(update(n)) : n)));
}

function pastDeadline(job: GenerationJob, now: Date): boolean {
  return now.toISOString() >= job.deadlineAt;
}

/** Closes the provider phase: review whatever is awaiting quality, otherwise deliver the already-delivered nodes or fail and release. */
function finishGeneration(job: GenerationJob, nodes: readonly JobNode[], reason: string, actorKind: ActorKind, now: Date): GenerationJob {
  const view = { ...job, nodes } as GenerationJob;
  const c = counts(view);
  if (c.awaitingReview > 0) {
    const qrDeadline = new Date(
      Math.min(Date.parse(job.retentionUntil), Math.max(Date.parse(job.deadlineAt), now.getTime() + 5 * 60_000)),
    ).toISOString();
    return transitionTo(job, "quality-review", { milestone: "outputs_received", nodes, deadlineAt: qrDeadline }, `${reason}:outputs_received`, actorKind, now);
  }
  const r = job.reservation;
  if (c.delivered > 0) {
    return transitionTo(job, "partial", { milestone: "outputs_received", nodes, reservation: Object.freeze({ ...r, committedUnits: c.delivered, heldUnits: r.units - r.releasedUnits - c.delivered }) }, `${reason}:partial_delivery`, actorKind, now);
  }
  const compensationReason = reason === "timeout" ? "timeout" : "all_nodes_failed";
  const settled = release(view, compensationReason, now);
  return transitionTo(job, "failed", { milestone: "outputs_received", nodes, reservation: settled.reservation, compensationIntents: settled.intents, userErrorCode: nodes.find((n) => n.userErrorCode !== undefined)?.userErrorCode ?? "GENERATION_FAILED" }, compensationReason, actorKind, now);
}

/** Applies one command. Returns the same snapshot (no version bump) for an idempotent replay. */
export function applyJobCommand(job: GenerationJob, command: JobCommand, ctx: { readonly now: Date; readonly actorKind: ActorKind }): GenerationJob {
  const { now, actorKind } = ctx;
  const c = counts(job);
  switch (command.type) {
    case "begin_preflight":
      if (job.state === "preflight" || job.state === "running" || job.state === "quality-review" || job.state === "ready" || job.state === "partial") return job;
      return transitionTo(job, "preflight", {}, "preflight_started", actorKind, now);

    case "preflight_passed":
      if (job.state === "running" || job.state === "quality-review" || job.state === "ready" || job.state === "partial") return job;
      if (job.state !== "preflight") conflict(`preflight_passed requires state preflight, not ${job.state}`);
      if (pastDeadline(job, now)) conflict("job deadline has passed; apply timeout instead");
      return transitionTo(job, "running", { milestone: "provider_started" }, "inputs_verified", actorKind, now);

    case "preflight_failed": {
      if (job.state === "failed") return job;
      if (job.state !== "preflight") conflict(`preflight_failed requires state preflight, not ${job.state}`);
      const settled = release(job, "preflight_failed", now);
      return transitionTo(job, "failed", { reservation: settled.reservation, compensationIntents: settled.intents, userErrorCode: command.userErrorCode }, "preflight_failed", actorKind, now);
    }

    case "node_completed": {
      if (job.state !== "running") conflict(`node_completed requires state running, not ${job.state}`);
      const node = job.nodes.find((n) => n.nodeId === command.nodeId);
      if (node === undefined) throw new DomainError("RESOURCE_NOT_FOUND", `generation node '${command.nodeId}' does not exist`);
      if (node.status === "completed") {
        if (node.providerOperationId === command.providerOperationId) return job;
        conflict(`node '${command.nodeId}' already completed by a different provider operation`);
      }
      if (command.providerOperationId.trim() === "") invalid("providerOperationId is required");
      const nodes = updateNode(job, command.nodeId, (n) => {
        const { userErrorCode: _cleared, ...rest } = n;
        return { ...rest, status: "completed", providerOperationId: command.providerOperationId };
      });
      const next: GenerationJob = Object.freeze({ ...job, nodes, version: job.version + 1, updatedAt: now.toISOString(), events: appendEvent(job, "running", job.milestone, `node_completed:${command.nodeId}`, actorKind, now) });
      assertJobConsistent(next);
      return next;
    }

    case "node_failed": {
      if (job.state !== "running") conflict(`node_failed requires state running, not ${job.state}`);
      const node = job.nodes.find((n) => n.nodeId === command.nodeId);
      if (node === undefined) throw new DomainError("RESOURCE_NOT_FOUND", `generation node '${command.nodeId}' does not exist`);
      if (node.status === "failed" && node.userErrorCode === command.userErrorCode) return job;
      if (node.status === "completed") conflict(`node '${command.nodeId}' already completed and cannot fail`);
      const nodes = updateNode(job, command.nodeId, (n) => ({ ...n, status: "failed", userErrorCode: command.userErrorCode }));
      const next: GenerationJob = Object.freeze({ ...job, nodes, version: job.version + 1, updatedAt: now.toISOString(), events: appendEvent(job, "running", job.milestone, `node_failed:${command.nodeId}:${command.userErrorCode}`, actorKind, now) });
      assertJobConsistent(next);
      return next;
    }

    case "generation_finished": {
      if (job.state === "quality-review" || job.state === "failed" || job.state === "partial" || job.state === "ready") return job;
      if (job.state !== "running") conflict(`generation_finished requires state running, not ${job.state}`);
      if (c.pending > 0) conflict("generation cannot finish while nodes are still pending");
      return finishGeneration(job, job.nodes, "generation_finished", actorKind, now);
    }

    case "quality_result": {
      if (job.state === "ready" || job.state === "partial" || job.state === "failed") {
        const passedReplay = new Set(command.passedNodeIds);
        const rejectedReplay = new Set(command.rejectedNodeIds);
        const replayMatches =
          passedReplay.size + rejectedReplay.size > 0 &&
          new Set([...command.passedNodeIds, ...command.rejectedNodeIds]).size ===
            command.passedNodeIds.length + command.rejectedNodeIds.length &&
          [...passedReplay].every((id) => job.nodes.some((n) => n.nodeId === id && n.delivered === true)) &&
          [...rejectedReplay].every((id) =>
            job.nodes.some((n) => n.nodeId === id && n.status === "failed" && n.userErrorCode === "QUALITY_REJECTED"),
          );
        if (replayMatches) return job;
      }
      if (job.state !== "quality-review") conflict(`quality_result requires state quality-review, not ${job.state}`);
      const review = job.nodes.filter((n) => n.status === "completed" && n.delivered !== true).map((n) => n.nodeId);
      const decided = [...command.passedNodeIds, ...command.rejectedNodeIds];
      if (new Set(decided).size !== decided.length || decided.length !== review.length || !review.every((id) => decided.includes(id))) {
        invalid("quality_result must classify every completed node awaiting review exactly once");
      }
      const rejected = new Set(command.rejectedNodeIds);
      const passed = new Set(command.passedNodeIds);
      const nodes = Object.freeze(job.nodes.map((n) => {
        if (rejected.has(n.nodeId)) {
          const { providerOperationId: _discarded, ...rest } = n;
          return Object.freeze({ ...rest, status: "failed" as const, userErrorCode: "QUALITY_REJECTED" });
        }
        return passed.has(n.nodeId) ? Object.freeze({ ...n, delivered: true }) : n;
      }));
      const failed = nodes.filter((n) => n.status === "failed").length;
      const delivered = nodes.filter((n) => n.delivered === true).length;
      const r = job.reservation;
      if (failed === 0) {
        return transitionTo(job, "ready", { milestone: "complete", nodes, reservation: Object.freeze({ ...r, committedUnits: r.units, heldUnits: 0 }) }, "quality_passed", actorKind, now);
      }
      if (delivered === 0) {
        const settled = release({ ...job, nodes }, "quality_rejected_all", now);
        return transitionTo(job, "failed", { milestone: "quality_checked", nodes, reservation: settled.reservation, compensationIntents: settled.intents, userErrorCode: "QUALITY_REJECTED" }, "quality_rejected_all", actorKind, now);
      }
      return transitionTo(job, "partial", { milestone: "quality_checked", nodes, reservation: Object.freeze({ ...r, committedUnits: delivered, heldUnits: r.units - r.releasedUnits - delivered }) }, "partial_delivery", actorKind, now);
    }

    case "cancel": {
      if (job.state === "cancelled") return job;
      if (!(["queued", "preflight", "running", "quality-review", "partial"] as readonly GenerationJobState[]).includes(job.state)) conflict(`a ${job.state} job cannot be cancelled`);
      const settled = release(job, "cancelled_by_user", now);
      return transitionTo(job, "cancelled", { reservation: settled.reservation, compensationIntents: settled.intents }, "cancelled_by_user", actorKind, now);
    }

    case "retry_failed": {
      if (job.state !== "partial") conflict(`retry_failed requires state partial, not ${job.state}`);
      if (now.toISOString() >= job.retentionUntil) conflict("the job retention window has ended");
      const failedIds = job.nodes.filter((n) => n.status === "failed").map((n) => n.nodeId);
      const target = command.nodeIds === undefined ? failedIds : [...new Set(command.nodeIds)];
      if (target.length === 0 || !target.every((id) => failedIds.includes(id))) invalid("retry targets must be existing failed nodes");
      const exhausted = job.nodes.filter((n) => target.includes(n.nodeId) && n.attempts >= MAX_NODE_ATTEMPTS);
      if (exhausted.length > 0) conflict(`RETRY_LIMIT: nodes ${exhausted.map((n) => n.nodeId).join(", ")} reached ${MAX_NODE_ATTEMPTS} attempts`);
      const nodes = Object.freeze(job.nodes.map((n) => (target.includes(n.nodeId) ? Object.freeze({ nodeId: n.nodeId, targetAge: n.targetAge, status: "pending" as const, attempts: n.attempts + 1 }) : n)));
      // Delivered nodes stay committed and are never redone; only the held units of the retried nodes are at stake.
      const deadlineAt = new Date(
        Math.min(Date.parse(job.retentionUntil), Math.max(Date.parse(job.deadlineAt), now.getTime() + 10 * 60_000)),
      ).toISOString();
      return transitionTo(job, "running", { milestone: "provider_started", nodes, deadlineAt, clearError: true }, `retry_failed:${target.join(",")}`, actorKind, now);
    }

    case "retry_job": {
      if (job.state !== "failed") conflict(`retry_job requires state failed, not ${job.state}`);
      if (now.toISOString() >= job.retentionUntil) conflict("the job retention window has ended");
      if (command.reservationReference.trim() === "" || command.reservationReference === job.reservation.reference) invalid("retry_job requires a fresh reservation reference");
      const exhausted = job.nodes.filter((n) => n.attempts >= MAX_NODE_ATTEMPTS);
      if (exhausted.length > 0) conflict(`RETRY_LIMIT: nodes ${exhausted.map((n) => n.nodeId).join(", ")} reached ${MAX_NODE_ATTEMPTS} attempts`);
      const nodes = Object.freeze(job.nodes.map((n) => Object.freeze({ nodeId: n.nodeId, targetAge: n.targetAge, status: "pending" as const, attempts: n.attempts + 1 })));
      const reservation: JobReservation = Object.freeze({ kind: job.reservation.kind, reference: command.reservationReference, units: nodes.length, committedUnits: 0, heldUnits: nodes.length, releasedUnits: 0 });
      const deadlineAt = new Date(Math.min(Date.parse(job.retentionUntil), now.getTime() + 30 * 60_000)).toISOString();
      return transitionTo(job, "queued", { milestone: "accepted", nodes, reservation, deadlineAt, clearError: true }, "retry_job", actorKind, now);
    }

    case "timeout": {
      if ((job.state === "failed" || job.state === "partial") && job.events.at(-1)?.reason.startsWith("timeout")) return job;
      if (!(["queued", "preflight", "running", "quality-review"] as readonly GenerationJobState[]).includes(job.state)) conflict(`timeout is not applicable to a ${job.state} job`);
      if (!pastDeadline(job, now)) invalid("the job deadline has not passed");
      if (job.state === "quality-review") {
        const nodes = Object.freeze(
          job.nodes.map((n) => {
            if (n.delivered === true || n.status === "failed") return n;
            const { providerOperationId: _discarded, ...rest } = n;
            return Object.freeze({ ...rest, status: "failed" as const, userErrorCode: "QUALITY_REVIEW_TIMEOUT" });
          }),
        );
        return finishGeneration(job, nodes, "timeout", actorKind, now);
      }
      const nodes = Object.freeze(job.nodes.map((n) => (n.status === "pending" ? Object.freeze({ ...n, status: "failed" as const, userErrorCode: "PROVIDER_TIMEOUT" }) : n)));
      if (job.state === "running") return finishGeneration(job, nodes, "timeout", actorKind, now);
      const settled = release(job, "timeout", now);
      return transitionTo(job, "failed", { reservation: settled.reservation, compensationIntents: settled.intents, userErrorCode: "PROVIDER_TIMEOUT", nodes }, "timeout", actorKind, now);
    }

    case "expire": {
      if (job.state === "expired") return job;
      if (job.state === "cancelled") conflict("a cancelled job cannot expire");
      if (now.toISOString() < job.retentionUntil) invalid("the job retention window has not ended");
      const settled = release(job, "expired", now);
      return transitionTo(job, "expired", { reservation: settled.reservation, compensationIntents: settled.intents }, "retention_expired", actorKind, now);
    }
  }
}

export interface JobProgress {
  readonly milestone: JobMilestone;
  readonly milestoneIndex: number;
  readonly milestonesTotal: number;
  readonly completedNodes: number;
  readonly deliveredNodes: number;
  readonly failedNodes: number;
  readonly totalNodes: number;
  /** null while no real work has produced a measurable result; never reaches 100 before quality passes ('ready'). */
  readonly percent: number | null;
}

export function jobProgress(job: GenerationJob): JobProgress {
  const c = counts(job);
  let percent: number | null = null;
  if (job.state === "ready") {
    percent = 100;
  } else if (job.state === "partial") {
    percent = Math.floor((c.delivered / job.nodes.length) * 100);
  } else if (job.state === "running" || job.state === "quality-review") {
    percent = Math.min(99, Math.floor(((c.completed + c.delivered) / (job.nodes.length * 2)) * 100));
  }
  return Object.freeze({
    milestone: job.milestone,
    milestoneIndex: JOB_MILESTONES.indexOf(job.milestone),
    milestonesTotal: JOB_MILESTONES.length,
    completedNodes: c.completed,
    deliveredNodes: c.delivered,
    failedNodes: c.failed,
    totalNodes: job.nodes.length,
    percent,
  });
}

function pollAfterMs(state: GenerationJobState): number | null {
  switch (state) {
    case "queued":
    case "preflight":
    case "quality-review":
      return 2_000;
    case "running":
      return 3_000;
    case "partial":
      return 15_000;
    default:
      return null;
  }
}

export function projectJobView(job: GenerationJob, audience: "owner" | "support"): Readonly<Record<string, unknown>> {
  const owner = {
    id: job.id,
    state: job.state,
    milestone: job.milestone,
    progress: jobProgress(job),
    nodes: job.nodes.map((n) => ({
      nodeId: n.nodeId,
      targetAge: n.targetAge,
      status:
        n.delivered === true
          ? "completed"
          : job.state === "cancelled"
            ? "cancelled"
            : n.status === "completed"
              ? "awaiting_quality"
              : n.status,
      delivered: n.delivered === true,
      attempts: n.attempts,
      ...(n.userErrorCode === undefined ? {} : { userErrorCode: n.userErrorCode }),
    })),
    ...(job.userErrorCode === undefined ? {} : { userErrorCode: job.userErrorCode }),
    deepLink: `/jobs/${job.id}`,
    pollAfterMs: pollAfterMs(job.state),
    canCancel: (["queued", "preflight", "running", "quality-review", "partial"] as readonly GenerationJobState[]).includes(job.state),
    canRetry: job.state === "partial" || job.state === "failed",
    deadlineAt: job.deadlineAt,
    retentionUntil: job.retentionUntil,
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
    version: job.version,
  };
  if (audience === "owner") return Object.freeze(owner);
  return Object.freeze({
    ...owner,
    traceId: job.traceId,
    requestFingerprint: job.requestFingerprint,
    sourceAssetId: job.sourceAssetId,
    reservation: job.reservation,
    compensationIntents: job.compensationIntents,
    providerOperationIds: job.nodes.filter((n) => n.providerOperationId !== undefined).map((n) => ({ nodeId: n.nodeId, providerOperationId: n.providerOperationId })),
    events: job.events,
  });
}
