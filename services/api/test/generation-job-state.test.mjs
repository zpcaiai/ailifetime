import assert from "node:assert/strict";
import test from "node:test";
import {
  MAX_NODE_ATTEMPTS,
  applyJobCommand,
  assertJobConsistent,
  createGenerationJob,
  generationRequestFingerprint,
  jobProgress,
  normalizeTargetAges,
  projectJobView,
} from "../dist/generation-job-state.js";

const T0 = new Date("2026-10-05T00:00:00.000Z");
const at = (minutes) => new Date(T0.getTime() + minutes * 60_000);
const worker = (now) => ({ now, actorKind: "worker" });
const consumer = (now) => ({ now, actorKind: "consumer" });

function newJob(overrides = {}) {
  return createGenerationJob({
    id: "job-1",
    ownerActorId: "consumer-1",
    idempotencyKey: "idem-job-0001",
    sourceAssetId: "asset-1",
    targetAges: [10, 35, 60],
    reservation: { kind: "credit", reference: "reservation-1" },
    traceId: "trace-1",
    now: T0,
    ...overrides,
  });
}

function running(job = newJob()) {
  let current = applyJobCommand(job, { type: "begin_preflight" }, worker(at(0)));
  current = applyJobCommand(current, { type: "preflight_passed" }, worker(at(1)));
  return current;
}

const complete = (job, nodeId, minute = 2) => applyJobCommand(job, { type: "node_completed", nodeId, providerOperationId: `op-${nodeId}` }, worker(at(minute)));
const fail = (job, nodeId, code = "PROVIDER_ERROR", minute = 2) => applyJobCommand(job, { type: "node_failed", nodeId, userErrorCode: code }, worker(at(minute)));

test("B09-R01 jobs start queued holding the whole reservation and follow only the declared transitions", () => {
  const job = newJob();
  assert.equal(job.state, "queued");
  assert.equal(job.milestone, "accepted");
  assert.deepEqual(job.nodes.map((n) => n.targetAge), [10, 35, 60]);
  assert.deepEqual({ ...job.reservation }, { kind: "credit", reference: "reservation-1", units: 3, committedUnits: 0, heldUnits: 3, releasedUnits: 0 });
  assert.throws(() => applyJobCommand(job, { type: "preflight_passed" }, worker(at(1))), /preflight_passed requires state preflight/);
  assert.throws(() => applyJobCommand(job, { type: "generation_finished" }, worker(at(1))), /requires state running/);
  assert.throws(() => applyJobCommand(job, { type: "quality_result", passedNodeIds: [], rejectedNodeIds: [] }, worker(at(1))), /requires state quality-review/);
  assert.throws(() => applyJobCommand(job, { type: "retry_failed" }, consumer(at(1))), /requires state partial/);

  const preflight = applyJobCommand(job, { type: "begin_preflight" }, worker(at(0)));
  assert.equal(preflight.state, "preflight");
  assert.equal(applyJobCommand(preflight, { type: "begin_preflight" }, worker(at(0))), preflight, "replay is a no-op without a version bump");
  assert.equal(preflight.version, 2);
});

test("B09-R01 happy path commits every unit exactly when quality passes and reaches ready", () => {
  let job = running();
  for (const id of ["age-10", "age-35", "age-60"]) job = complete(job, id);
  job = applyJobCommand(job, { type: "generation_finished" }, worker(at(5)));
  assert.equal(job.state, "quality-review");
  assert.equal(job.reservation.committedUnits, 0, "nothing is charged before quality review");
  assert.equal(jobProgress(job).percent, 50, "quality-review never reports 100 before quality verification passes");
  job = applyJobCommand(job, { type: "quality_result", passedNodeIds: ["age-10", "age-35", "age-60"], rejectedNodeIds: [] }, worker(at(6)));
  assert.equal(
    applyJobCommand(job, { type: "quality_result", passedNodeIds: ["age-10", "age-35", "age-60"], rejectedNodeIds: [] }, worker(at(7))),
    job,
    "duplicate quality_result replay is idempotent",
  );
  assert.equal(job.state, "ready");
  assert.equal(job.milestone, "complete");
  assert.equal(job.reservation.committedUnits, 3);
  assert.equal(job.reservation.heldUnits, 0);
  assert.deepEqual([...job.compensationIntents], []);
  assert.equal(jobProgress(job).percent, 100);
  assert.throws(() => applyJobCommand(job, { type: "cancel" }, consumer(at(7))), /ready job cannot be cancelled/);
  assert.deepEqual(job.events.map((e) => e.to), ["queued", "preflight", "running", "running", "running", "running", "quality-review", "ready"]);
  assert.deepEqual(job.events.map((e) => e.seq), [1, 2, 3, 4, 5, 6, 7, 8]);
});

test("B09-R02 request fingerprints are canonical: order-insensitive, strict about ages, and distinct per asset", () => {
  assert.equal(generationRequestFingerprint("asset-1", [60, 10, 35]), generationRequestFingerprint("asset-1", [10, 35, 60]));
  assert.notEqual(generationRequestFingerprint("asset-1", [10, 35]), generationRequestFingerprint("asset-2", [10, 35]));
  assert.notEqual(generationRequestFingerprint("asset-1", [10, 35]), generationRequestFingerprint("asset-1", [10, 36]));
  assert.deepEqual([...normalizeTargetAges([35, 10])], [10, 35]);
  for (const bad of [[], [10, 10], [101], [-1], [1.5], Array.from({ length: 22 }, (_, i) => i)]) {
    assert.throws(() => normalizeTargetAges(bad), /targetAges|target age/);
  }
  assert.equal(newJob({ targetAges: [60, 10, 35] }).requestFingerprint, newJob().requestFingerprint);
  assert.throws(() => newJob({ reservation: { kind: "coupon", reference: "r" } }), /reservation kind/);
  assert.throws(() => newJob({ id: " " }), /job id is required/);
  assert.throws(() => newJob({ deadlineMs: 10 }), /deadline/);
});

test("B09-R03 progress comes only from real node results; unknown stays null and never animates", () => {
  let job = newJob();
  assert.equal(jobProgress(job).percent, null, "queued work has no measurable progress");
  job = applyJobCommand(job, { type: "begin_preflight" }, worker(at(0)));
  assert.equal(jobProgress(job).percent, null);
  job = applyJobCommand(job, { type: "preflight_passed" }, worker(at(1)));
  assert.equal(jobProgress(job).percent, 0);
  job = complete(job, "age-10");
  assert.deepEqual(
    { ...jobProgress(job) },
    {
      milestone: "provider_started",
      milestoneIndex: 2,
      milestonesTotal: 6,
      completedNodes: 1,
      deliveredNodes: 0,
      failedNodes: 0,
      totalNodes: 3,
      percent: 16,
    },
  );
  job = fail(job, "age-35");
  assert.equal(jobProgress(job).failedNodes, 1);
  assert.equal(jobProgress(job).percent, 16, "a failed node never counts as progress");
  const view = projectJobView(job, "owner");
  assert.equal(view.nodes.find((n) => n.nodeId === "age-10").status, "awaiting_quality");
  assert.equal(view.nodes.find((n) => n.nodeId === "age-10").delivered, false);
  assert.equal(view.pollAfterMs, 3_000);
  assert.equal(view.deepLink, "/jobs/job-1");
  assert.equal(view.canCancel, true);
  assert.equal(projectJobView(newJob(), "owner").pollAfterMs, 2_000);
});

test("B09-R04 node results are idempotent and a different provider operation cannot overwrite a completed node", () => {
  let job = running();
  job = complete(job, "age-10");
  assert.equal(complete(job, "age-10", 9), job, "same operation replays without a version bump");
  assert.throws(() => applyJobCommand(job, { type: "node_completed", nodeId: "age-10", providerOperationId: "op-other" }, worker(at(3))), /different provider operation/);
  assert.throws(() => fail(job, "age-10"), /already completed/);
  assert.throws(() => complete(job, "age-99"), /does not exist/);
  assert.throws(() => applyJobCommand(job, { type: "node_completed", nodeId: "age-35", providerOperationId: " " }, worker(at(3))), /providerOperationId/);
  const failed = fail(job, "age-35", "PROVIDER_ERROR");
  assert.equal(fail(failed, "age-35", "PROVIDER_ERROR"), failed);
  assert.throws(() => applyJobCommand(newJob(), { type: "node_completed", nodeId: "age-10", providerOperationId: "op" }, worker(at(1))), /requires state running/);
  assert.throws(() => applyJobCommand(job, { type: "generation_finished" }, worker(at(4))), /still pending/);
});

test("B09-R04 partial delivery commits delivered nodes, holds failed ones, and supports selective retry with attempt limits", () => {
  let job = running();
  job = complete(job, "age-10");
  job = complete(job, "age-35");
  job = fail(job, "age-60", "PROVIDER_ERROR");
  job = applyJobCommand(job, { type: "generation_finished" }, worker(at(5)));
  job = applyJobCommand(job, { type: "quality_result", passedNodeIds: ["age-10"], rejectedNodeIds: ["age-35"] }, worker(at(6)));
  assert.equal(job.state, "partial");
  assert.deepEqual({ committed: job.reservation.committedUnits, held: job.reservation.heldUnits, released: job.reservation.releasedUnits }, { committed: 1, held: 2, released: 0 });
  assert.equal(job.nodes.find((n) => n.nodeId === "age-35").userErrorCode, "QUALITY_REJECTED");
  assert.equal(jobProgress(job).percent, 33);

  assert.throws(() => applyJobCommand(job, { type: "retry_failed", nodeIds: ["age-10"] }, consumer(at(7))), /existing failed nodes/);
  assert.throws(() => applyJobCommand(job, { type: "retry_failed", nodeIds: [] }, consumer(at(7))), /existing failed nodes/);
  const retrying = applyJobCommand(job, { type: "retry_failed", nodeIds: ["age-60"] }, consumer(at(7)));
  assert.equal(retrying.state, "running");
  assert.equal(retrying.nodes.find((n) => n.nodeId === "age-60").attempts, 2);
  assert.equal(retrying.nodes.find((n) => n.nodeId === "age-35").status, "failed", "only the selected node is retried");
  assert.equal(retrying.nodes.find((n) => n.nodeId === "age-10").status, "completed", "delivered work is never redone");
  assert.equal(retrying.userErrorCode, undefined);
  assert.deepEqual({ committed: retrying.reservation.committedUnits, held: retrying.reservation.heldUnits }, { committed: 1, held: 2 }, "delivered work stays committed while the retry is in flight");

  let again = complete(retrying, "age-60", 8);
  again = applyJobCommand(again, { type: "generation_finished" }, worker(at(9)));
  assert.equal(again.state, "quality-review");
  assert.throws(() => applyJobCommand(again, { type: "quality_result", passedNodeIds: ["age-10"], rejectedNodeIds: [] }, worker(at(10))), /awaiting review exactly once/);
  assert.throws(() => applyJobCommand(again, { type: "quality_result", passedNodeIds: ["age-60", "age-10"], rejectedNodeIds: [] }, worker(at(10))), /awaiting review exactly once/);
  const done = applyJobCommand(again, { type: "quality_result", passedNodeIds: ["age-60"], rejectedNodeIds: [] }, worker(at(10)));
  assert.equal(done.state, "partial", "age-35 is still failed");
  assert.deepEqual({ committed: done.reservation.committedUnits, held: done.reservation.heldUnits }, { committed: 2, held: 1 });

  let exhausted = done;
  for (let attempt = exhausted.nodes.find((n) => n.nodeId === "age-35").attempts; attempt < MAX_NODE_ATTEMPTS; attempt += 1) {
    exhausted = applyJobCommand(exhausted, { type: "retry_failed", nodeIds: ["age-35"] }, consumer(at(11)));
    exhausted = fail(exhausted, "age-35", "PROVIDER_ERROR", 12);
    exhausted = applyJobCommand(exhausted, { type: "generation_finished" }, worker(at(13)));
    assert.equal(exhausted.state, "partial", "nothing new to review, so the already-delivered nodes are re-delivered as partial");
    assert.deepEqual({ committed: exhausted.reservation.committedUnits, held: exhausted.reservation.heldUnits }, { committed: 2, held: 1 });
  }
  assert.equal(exhausted.nodes.find((n) => n.nodeId === "age-35").attempts, MAX_NODE_ATTEMPTS);
  assert.throws(() => applyJobCommand(exhausted, { type: "retry_failed", nodeIds: ["age-35"] }, consumer(at(15))), /RETRY_LIMIT/);
});

test("B09-R04 total failure and rejected output release the whole reservation with an explicit compensation intent", () => {
  let job = running();
  for (const id of ["age-10", "age-35", "age-60"]) job = fail(job, id, "PROVIDER_ERROR");
  job = applyJobCommand(job, { type: "generation_finished" }, worker(at(5)));
  assert.equal(job.state, "failed");
  assert.equal(job.userErrorCode, "PROVIDER_ERROR");
  assert.deepEqual({ committed: job.reservation.committedUnits, held: job.reservation.heldUnits, released: job.reservation.releasedUnits }, { committed: 0, held: 0, released: 3 });
  assert.equal(job.compensationIntents.length, 1);
  assert.deepEqual({ ...job.compensationIntents[0] }, { id: "comp:job-1:1", action: "release_credits", reservationReference: "reservation-1", units: 3, reason: "all_nodes_failed", at: at(5).toISOString() });
  assert.equal(applyJobCommand(job, { type: "generation_finished" }, worker(at(6))), job);

  const payment = running(newJob({ reservation: { kind: "payment", reference: "pay-1" } }));
  let rejected = payment;
  for (const id of ["age-10", "age-35", "age-60"]) rejected = complete(rejected, id);
  rejected = applyJobCommand(rejected, { type: "generation_finished" }, worker(at(5)));
  rejected = applyJobCommand(rejected, { type: "quality_result", passedNodeIds: [], rejectedNodeIds: ["age-10", "age-35", "age-60"] }, worker(at(6)));
  assert.equal(rejected.state, "failed");
  assert.equal(rejected.userErrorCode, "QUALITY_REJECTED");
  assert.equal(rejected.compensationIntents[0].action, "refund_payment", "paid work is refunded, not credit-restored");

  const preflight = applyJobCommand(newJob(), { type: "begin_preflight" }, worker(at(0)));
  const preflightFailed = applyJobCommand(preflight, { type: "preflight_failed", userErrorCode: "SOURCE_UNREADABLE" }, worker(at(1)));
  assert.equal(preflightFailed.state, "failed");
  assert.equal(preflightFailed.reservation.releasedUnits, 3);
  assert.throws(() => applyJobCommand(newJob(), { type: "preflight_failed", userErrorCode: "X" }, worker(at(1))), /requires state preflight/);
});

test("B09-R04 retry_job after total failure needs a fresh reservation and respects attempt limits", () => {
  let job = running();
  for (const id of ["age-10", "age-35", "age-60"]) job = fail(job, id, "PROVIDER_ERROR");
  job = applyJobCommand(job, { type: "generation_finished" }, worker(at(5)));
  assert.throws(() => applyJobCommand(job, { type: "retry_job", reservationReference: "reservation-1" }, consumer(at(6))), /fresh reservation/);
  assert.throws(() => applyJobCommand(job, { type: "retry_job", reservationReference: " " }, consumer(at(6))), /fresh reservation/);
  const requeued = applyJobCommand(job, { type: "retry_job", reservationReference: "reservation-2" }, consumer(at(6)));
  assert.equal(requeued.state, "queued");
  assert.equal(requeued.milestone, "accepted");
  assert.equal(requeued.reservation.reference, "reservation-2");
  assert.equal(requeued.reservation.heldUnits, 3);
  assert.ok(requeued.nodes.every((n) => n.status === "pending" && n.attempts === 2));
  assert.equal(requeued.userErrorCode, undefined);
  assert.equal(requeued.compensationIntents.length, 1, "the earlier compensation stays on record");

  let current = requeued;
  for (let round = 3; round <= MAX_NODE_ATTEMPTS; round += 1) {
    current = running(current);
    for (const id of ["age-10", "age-35", "age-60"]) current = fail(current, id, "PROVIDER_ERROR", 20);
    current = applyJobCommand(current, { type: "generation_finished" }, worker(at(21)));
    current = applyJobCommand(current, { type: "retry_job", reservationReference: `reservation-${round}` }, consumer(at(22)));
  }
  current = running(current);
  for (const id of ["age-10", "age-35", "age-60"]) current = fail(current, id, "PROVIDER_ERROR", 30);
  current = applyJobCommand(current, { type: "generation_finished" }, worker(at(31)));
  assert.throws(() => applyJobCommand(current, { type: "retry_job", reservationReference: "reservation-final" }, consumer(at(32))), /RETRY_LIMIT/);
  const retentionPassed = new Date(T0.getTime() + 31 * 86_400_000);
  assert.throws(() => applyJobCommand(job, { type: "retry_job", reservationReference: "reservation-late" }, consumer(retentionPassed)), /retention window has ended/);
});

test("B09-R04 cancel is safe in every in-flight state, settles consistently, and never refunds delivered work", () => {
  for (const build of [newJob, () => applyJobCommand(newJob(), { type: "begin_preflight" }, worker(at(0))), () => running(), () => complete(running(), "age-10")]) {
    const cancelled = applyJobCommand(build(), { type: "cancel" }, consumer(at(3)));
    assert.equal(cancelled.state, "cancelled");
    assert.equal(cancelled.reservation.heldUnits, 0);
    assert.equal(cancelled.reservation.committedUnits, 0);
    assert.equal(cancelled.reservation.releasedUnits, 3);
    assert.equal(cancelled.compensationIntents[0].reason, "cancelled_by_user");
    assert.equal(applyJobCommand(cancelled, { type: "cancel" }, consumer(at(4))), cancelled, "cancel is idempotent");
    assert.throws(() => applyJobCommand(cancelled, { type: "retry_failed" }, consumer(at(4))), /requires state partial/);
    assert.throws(() => applyJobCommand(cancelled, { type: "expire" }, consumer(at(4))), /cancelled job cannot expire/);
  }

  let partial = running();
  partial = complete(partial, "age-10");
  partial = complete(partial, "age-35");
  partial = fail(partial, "age-60");
  partial = applyJobCommand(partial, { type: "generation_finished" }, worker(at(5)));
  partial = applyJobCommand(partial, { type: "quality_result", passedNodeIds: ["age-10", "age-35"], rejectedNodeIds: [] }, worker(at(6)));
  const cancelledPartial = applyJobCommand(partial, { type: "cancel" }, consumer(at(7)));
  assert.deepEqual({ committed: cancelledPartial.reservation.committedUnits, held: cancelledPartial.reservation.heldUnits, released: cancelledPartial.reservation.releasedUnits }, { committed: 2, held: 0, released: 1 });
  assert.equal(cancelledPartial.compensationIntents[0].units, 1, "only the undelivered unit is compensated");
});

test("B09-R04 provider timeouts are compensated: partial outputs are reviewed, empty jobs fail and release", () => {
  const stalled = running();
  assert.throws(() => applyJobCommand(stalled, { type: "timeout" }, worker(at(5))), /deadline has not passed/);
  const none = applyJobCommand(stalled, { type: "timeout" }, worker(at(31)));
  assert.equal(none.state, "failed");
  assert.equal(none.userErrorCode, "PROVIDER_TIMEOUT");
  assert.ok(none.nodes.every((n) => n.status === "failed" && n.userErrorCode === "PROVIDER_TIMEOUT"));
  assert.equal(none.reservation.releasedUnits, 3);

  const queuedTimeout = applyJobCommand(newJob(), { type: "timeout" }, worker(at(31)));
  assert.equal(queuedTimeout.state, "failed");
  assert.equal(queuedTimeout.compensationIntents[0].reason, "timeout");

  const someDone = complete(stalled, "age-10");
  const reviewed = applyJobCommand(someDone, { type: "timeout" }, worker(at(31)));
  assert.equal(reviewed.state, "quality-review");
  assert.deepEqual(reviewed.nodes.map((n) => n.status), ["completed", "failed", "failed"]);
  const stalledQr = applyJobCommand(reviewed, { type: "timeout" }, worker(at(40)));
  assert.equal(stalledQr.state, "failed", "quality-review stall past grace deadline fails and releases held units");
  assert.equal(stalledQr.reservation.releasedUnits, 3);
  assert.equal(applyJobCommand(stalledQr, { type: "timeout" }, worker(at(41))), stalledQr, "duplicate timeout replay is idempotent");

  const partial = applyJobCommand(reviewed, { type: "quality_result", passedNodeIds: ["age-10"], rejectedNodeIds: [] }, worker(at(32)));
  assert.equal(partial.state, "partial");
  assert.deepEqual({ committed: partial.reservation.committedUnits, held: partial.reservation.heldUnits }, { committed: 1, held: 2 });

  const afterPartial = applyJobCommand(partial, { type: "retry_failed", nodeIds: ["age-35"] }, consumer(at(33)));
  assert.throws(() => applyJobCommand(afterPartial, { type: "timeout" }, worker(at(34))), /deadline has not passed/);
  assert.throws(() => applyJobCommand(applyJobCommand(newJob(), { type: "begin_preflight" }, worker(at(0))), { type: "preflight_passed" }, worker(at(31))), /deadline has passed/);
});

test("B09-R04 retention expiry compensates only undelivered units and is never allowed early", () => {
  const retentionAt = new Date(T0.getTime() + 30 * 86_400_000);
  const queued = newJob();
  assert.throws(() => applyJobCommand(queued, { type: "expire" }, worker(at(60))), /retention window has not ended/);
  const expiredQueued = applyJobCommand(queued, { type: "expire" }, { now: retentionAt, actorKind: "system" });
  assert.equal(expiredQueued.state, "expired");
  assert.equal(expiredQueued.reservation.releasedUnits, 3);

  let ready = running();
  for (const id of ["age-10", "age-35", "age-60"]) ready = complete(ready, id);
  ready = applyJobCommand(ready, { type: "generation_finished" }, worker(at(5)));
  ready = applyJobCommand(ready, { type: "quality_result", passedNodeIds: ["age-10", "age-35", "age-60"], rejectedNodeIds: [] }, worker(at(6)));
  const expiredReady = applyJobCommand(ready, { type: "expire" }, { now: retentionAt, actorKind: "system" });
  assert.equal(expiredReady.state, "expired");
  assert.equal(expiredReady.reservation.committedUnits, 3, "delivered work stays charged");
  assert.equal(expiredReady.compensationIntents.length, 0);
  assert.equal(applyJobCommand(expiredReady, { type: "expire" }, { now: retentionAt, actorKind: "system" }), expiredReady);
});

test("B09 invariants reject any snapshot whose reservation does not match its node results", () => {
  const job = running();
  assert.throws(() => assertJobConsistent({ ...job, reservation: { ...job.reservation, heldUnits: 2 } }), /reservation units do not balance/);
  assert.throws(() => assertJobConsistent({ ...job, state: "ready" }), /ready job must have every node completed/);
  assert.throws(() => assertJobConsistent({ ...job, state: "failed", reservation: { ...job.reservation } }), /must not hold reserved units/);
  assert.throws(() => assertJobConsistent({ ...job, reservation: { ...job.reservation, committedUnits: 1, heldUnits: 2 } }), /committed units must equal the number of delivered nodes/);
  assert.throws(() => assertJobConsistent({ ...job, reservation: { ...job.reservation, heldUnits: 2, releasedUnits: 1 } }), /in-flight job must hold every undelivered unit and release nothing/);
  const delivered = { ...job, nodes: job.nodes.map((n, i) => (i === 0 ? { ...n, status: "completed", delivered: true } : n)), reservation: { ...job.reservation, committedUnits: 1, heldUnits: 2 } };
  assert.doesNotThrow(() => assertJobConsistent(delivered), "a retry in flight keeps delivered nodes committed");
});

test("B09-R05 owner views hide trace and provider data while support views expose the diagnosable trail", () => {
  let job = running();
  job = complete(job, "age-10");
  job = fail(job, "age-35", "PROVIDER_ERROR");
  const owner = projectJobView(job, "owner");
  for (const hidden of ["traceId", "requestFingerprint", "providerOperationIds", "reservation", "events", "compensationIntents", "sourceAssetId"]) assert.equal(owner[hidden], undefined, `owner view must not expose ${hidden}`);
  assert.equal(owner.nodes.find((n) => n.nodeId === "age-35").userErrorCode, "PROVIDER_ERROR");
  assert.equal(JSON.stringify(owner).includes("op-age-10"), false);

  const support = projectJobView(job, "support");
  assert.equal(support.traceId, "trace-1");
  assert.deepEqual(support.providerOperationIds, [{ nodeId: "age-10", providerOperationId: "op-age-10" }]);
  assert.equal(support.reservation.heldUnits, 3);
  assert.ok(support.events.length >= 5);
  assert.equal(support.sourceAssetId, "asset-1");
  assert.equal(support.state, owner.state, "both audiences see the same state");
});
