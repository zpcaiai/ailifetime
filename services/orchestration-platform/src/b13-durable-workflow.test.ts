import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  COMMERCIAL_SAGA_DEFINITIONS,
  DurableWorkflowEngine,
  IdempotentActivityExecutor,
  InMemoryMessageJournalStore,
  InMemoryWorkflowRepository,
  OrchestrationError,
  OutboxInboxRuntime,
  ScopedRateLimiter,
  VirtualClock,
  WorkflowHistoryLedger,
  createResourceConsentReplayGuard,
  type WorkflowActivityRunner,
  type WorkflowDefinition,
  type WorkflowInstance,
  type WorkflowRepository,
} from "./index.js";

const sha = (value: string): string => createHash("sha256").update(value).digest("hex");

test("B13-R01/R02 Negative Case: worker 崩溃在外部调用后 — recovery worker resumes stale running intent without duplicating external side effects", async () => {
  const clock = new VirtualClock("2026-08-29T00:00:00.000Z");
  const baseRepository = new InMemoryWorkflowRepository();

  let crashOnNextCompletionSave = true;
  const crashInjectingRepository: WorkflowRepository = {
    load: (id) => baseRepository.load(id),
    findByIdempotency: (defId, key) => baseRepository.findByIdempotency(defId, key),
    async save(expectedSha, next: WorkflowInstance) {
      // Simulate worker process crash AFTER external call succeeded, right before saving activity completion!
      if (
        crashOnNextCompletionSave &&
        next.activities[0]?.state === "completed"
      ) {
        crashOnNextCompletionSave = false;
        throw new Error("SIMULATED_WORKER_1_CRASH_AFTER_EXTERNAL_CALL");
      }
      await baseRepository.save(expectedSha, next);
    },
  };

  const externalSideEffects: string[] = [];
  const rawRunner: WorkflowActivityRunner = {
    async run({ activityId, idempotencyKey, heartbeat }) {
      await heartbeat();
      externalSideEffects.push(`${activityId}:${idempotencyKey}`);
      return {
        succeeded: true,
        retryable: false,
        resultSha256: sha(`external-result:${activityId}:${idempotencyKey}`),
      };
    },
    async compensate({ compensationId, idempotencyKey }) {
      return {
        succeeded: true,
        receiptSha256: sha(`comp:${compensationId}:${idempotencyKey}`),
      };
    },
  };

  // Shared external idempotency ledger representing provider/payment side-effect deduplication
  const idempotentRunner = new IdempotentActivityExecutor(rawRunner);

  const definition = {
    id: "crash-recovery-saga",
    version: 1,
    activities: [
      {
        id: "charge-external-gateway",
        timeoutMs: 5_000,
        heartbeatMs: 1_000,
        maxAttempts: 3,
        initialBackoffMs: 100,
        compensationId: "refund-external-gateway",
        nonRetryableErrorCodes: ["AUTHORIZATION_DENIED"],
      },
      {
        id: "grant-order-entitlement",
        timeoutMs: 5_000,
        heartbeatMs: 1_000,
        maxAttempts: 3,
        initialBackoffMs: 100,
        compensationId: "revoke-order-entitlement",
        nonRetryableErrorCodes: ["POLICY_DENIED"],
      },
    ],
  } as const;

  const worker1 = new DurableWorkflowEngine(crashInjectingRepository, idempotentRunner, clock.now);
  worker1.register(definition);
  await worker1.start({
    id: "wf-crash-after-call-1",
    tenantId: "tenant-b13",
    traceId: "trace-crash-1",
    definitionId: "crash-recovery-saga",
    definitionVersion: 1,
    codeVersion: "git:v1",
    payload: { orderId: "order-99", amountMinor: 9_900 },
    idempotencyKey: "idem-wf-crash-after-call-1",
  });

  // Worker 1 persists intent ('running'), executes external side effect, and CRASHES before persisting 'completed'
  await assert.rejects(
    () => worker1.step("wf-crash-after-call-1"),
    /SIMULATED_WORKER_1_CRASH_AFTER_EXTERNAL_CALL/,
  );
  assert.equal(externalSideEffects.length, 1);
  const persistedAfterCrash = await baseRepository.load("wf-crash-after-call-1");
  assert.equal(persistedAfterCrash?.activities[0]?.state, "running");
  assert.equal(persistedAfterCrash?.activities[0]?.attempts, 1);
  const originalIdempotencyKey = persistedAfterCrash?.activities[0]?.idempotencyKey;
  assert.ok(originalIdempotencyKey);

  // Worker 2 attempts step BEFORE heartbeat expires -> fenced (no duplicate execution while lease is still active)
  const worker2 = new DurableWorkflowEngine(baseRepository, idempotentRunner, clock.now);
  worker2.register(definition);
  clock.advance(500);
  const fencedWhileLeaseLive = await worker2.step("wf-crash-after-call-1");
  assert.equal(fencedWhileLeaseLive.activities[0]?.attempts, 1);
  assert.equal(externalSideEffects.length, 1);

  // Advance virtual clock past heartbeatMs (1_000ms) -> Worker 2 takes over stale running intent with SAME idempotencyKey
  clock.advance(600);
  const recoveredStep1 = await worker2.step("wf-crash-after-call-1");
  assert.equal(recoveredStep1.activities[0]?.state, "completed");
  assert.equal(recoveredStep1.activities[0]?.attempts, 2);
  assert.equal(recoveredStep1.activities[0]?.recoveredFromCrashCount, 1);
  assert.equal(recoveredStep1.activities[0]?.idempotencyKey, originalIdempotencyKey);
  // External side effect was NOT duplicated!
  assert.equal(externalSideEffects.length, 1);

  // Worker 2 executes second activity and completes workflow
  clock.advance(100);
  await worker2.step("wf-crash-after-call-1");
  clock.advance(100);
  const finished = await worker2.step("wf-crash-after-call-1");
  assert.equal(finished.state, "completed");
  assert.equal(externalSideEffects.length, 2);
});

test("B13-R01/R04 rejects non-deterministic workflow payloads, enforces idempotent receipt-backed saga compensation on crash, and never resurrects revoked consent or deleted assets", async () => {
  const clock = new VirtualClock("2026-08-29T01:00:00.000Z");
  const baseRepository = new InMemoryWorkflowRepository();
  let compensationExternalCalls = 0;
  let crashDuringCompensationSave = true;

  const repositoryWithCompCrash: WorkflowRepository = {
    load: (id) => baseRepository.load(id),
    findByIdempotency: (defId, key) => baseRepository.findByIdempotency(defId, key),
    async save(expectedSha, next) {
      if (
        crashDuringCompensationSave &&
        next.activities.some((a) => a.state === "compensated" && a.id === "persist-payment-intent")
      ) {
        crashDuringCompensationSave = false;
        throw new Error("SIMULATED_CRASH_AFTER_EXTERNAL_COMPENSATION");
      }
      await baseRepository.save(expectedSha, next);
    },
  };

  const runner = new IdempotentActivityExecutor({
    async run({ activityId, heartbeat }) {
      await heartbeat();
      if (activityId === "authorize-payment") {
        return {
          succeeded: false,
          retryable: true,
          resultSha256: sha("consent-revoked-error"),
          errorCode: "CONSENT_REVOKED",
        };
      }
      return { succeeded: true, retryable: false, resultSha256: sha(`ok:${activityId}`) };
    },
    async compensate({ compensationId }) {
      compensationExternalCalls += 1;
      return { succeeded: true, receiptSha256: sha(`compensated:${compensationId}`) };
    },
  });

  const engine = new DurableWorkflowEngine(repositoryWithCompCrash, runner, clock.now);
  for (const saga of COMMERCIAL_SAGA_DEFINITIONS) {
    engine.register(saga);
  }

  // Non-deterministic Date object in workflow decision payload fails closed
  await assert.rejects(
    () =>
      engine.start({
        id: "wf-nondeterministic",
        tenantId: "tenant-b13",
        traceId: "trace-nd",
        definitionId: "payment-saga",
        definitionVersion: 1,
        codeVersion: "git:v1",
        payload: { now: new Date() },
        idempotencyKey: "idem-nondeterministic-1",
      }),
    (err) => err instanceof OrchestrationError && err.code === "VALIDATION_FAILED",
  );

  // Start payment-saga: activity 0 succeeds, activity 1 hits non-retryable CONSENT_REVOKED -> immediately enters compensating
  await engine.start({
    id: "wf-payment-comp-1",
    tenantId: "tenant-b13",
    traceId: "trace-pay-1",
    definitionId: "payment-saga",
    definitionVersion: 1,
    codeVersion: "git:v1",
    payload: { orderId: "order-101" },
    idempotencyKey: "idem-payment-comp-1",
  });
  await engine.step("wf-payment-comp-1"); // activity 0 completed
  const failedStep = await engine.step("wf-payment-comp-1"); // activity 1 CONSENT_REVOKED (non-retryable despite retryable=true!)
  assert.equal(failedStep.state, "compensating");
  assert.equal(failedStep.activities[1]?.attempts, 1);

  // Crash after external compensation call before saving 'compensated'
  await assert.rejects(
    () => engine.step("wf-payment-comp-1"),
    /SIMULATED_CRASH_AFTER_EXTERNAL_COMPENSATION/,
  );
  assert.equal(compensationExternalCalls, 1);

  // Recovery step completes compensation idempotently with receipt digest and 0 duplicate external compensation calls
  const compStep = await engine.step("wf-payment-comp-1");
  assert.equal(compStep.activities[0]?.state, "compensated");
  assert.match(compStep.activities[0]?.compensationReceiptSha256 ?? "", /^[a-f0-9]{64}$/);
  assert.equal(compensationExternalCalls, 1);

  const terminal = await engine.step("wf-payment-comp-1");
  assert.equal(terminal.state, "compensated");

  // Verify deletion-saga never calls external resurrection on revoked consent or deleted primary data
  let deletionExternalCompCalls = 0;
  const deletionEngine = new DurableWorkflowEngine(
    baseRepository,
    {
      async run({ activityId, heartbeat }) {
        await heartbeat();
        if (activityId === "delete-downstream") {
          return { succeeded: false, retryable: false, resultSha256: sha("downstream-fail"), errorCode: "PERMANENT" };
        }
        return { succeeded: true, retryable: false, resultSha256: sha(`del:${activityId}`) };
      },
      async compensate() {
        deletionExternalCompCalls += 1;
        return { succeeded: true, receiptSha256: sha("unexpected-resurrection") };
      },
    },
    clock.now,
  );
  for (const saga of COMMERCIAL_SAGA_DEFINITIONS) deletionEngine.register(saga);
  await deletionEngine.start({
    id: "wf-deletion-no-resurrect",
    tenantId: "tenant-b13",
    traceId: "trace-del-1",
    definitionId: "deletion-saga",
    definitionVersion: 1,
    codeVersion: "git:v1",
    payload: { assetId: "asset-del-1" },
    idempotencyKey: "idem-deletion-no-resurrect",
  });
  await deletionEngine.step("wf-deletion-no-resurrect"); // revoke-access completed
  await deletionEngine.step("wf-deletion-no-resurrect"); // delete-primary completed
  const delFailed = await deletionEngine.step("wf-deletion-no-resurrect"); // delete-downstream failed -> compensating
  assert.equal(delFailed.state, "compensating");
  await deletionEngine.step("wf-deletion-no-resurrect"); // noop-deletion-is-irreversible
  await deletionEngine.step("wf-deletion-no-resurrect"); // noop-never-restore-revoked-consent
  const delCompensated = await deletionEngine.step("wf-deletion-no-resurrect");
  assert.equal(delCompensated.state, "compensated");
  assert.equal(deletionExternalCompCalls, 0, "revoked consent and deleted primary assets must never be resurrected");
});

test("B13-R03 Negative Case: 事件重复乱序 — handles duplicate deliveries, out-of-order stale revisions, sequence gaps, scoped rate limiting, and current-state dead-letter replay", async () => {
  const clock = new VirtualClock("2026-08-29T02:00:00.000Z");
  const store = new InMemoryMessageJournalStore();
  const limiter = new ScopedRateLimiter({ tenant: 10, partner: 2, provider: 2 }, 60_000);
  const runtime = new OutboxInboxRuntime(store, limiter, clock.now);

  let consentLive = true;
  let orderLive = true;
  let assetLive = true;
  const guard = createResourceConsentReplayGuard(() => ({
    consentActive: consentLive,
    orderActive: orderLive,
    assetAvailable: assetLive,
  }));

  const appliedRevisions: number[] = [];
  const makeEvent = async (revision: number, requiresSequentialRevision = true) =>
    runtime.enqueue({
      tenantId: "tenant-b13",
      kind: "order.state.changed",
      aggregateId: "order:ord-500",
      requiresSequentialRevision,
      idempotencyKey: `idem-ord-500-rev-${revision}`,
      payloadSha256: sha(`payload-rev-${revision}`),
      consentArtifactSha256: sha("consent-500"),
      resourceRevision: revision,
      partnerId: "partner-1",
      providerId: "provider-1",
      request: { orderId: "ord-500", revision },
    });

  const rev1 = await makeEvent(1);
  const rev2 = await makeEvent(2);
  const rev3 = await makeEvent(3);

  // 1. Out-of-order causal gap: rev 3 arrives BEFORE rev 1 and rev 2 -> quarantined to dead_letters (OUT_OF_ORDER_SEQUENCE_GAP)
  const gapOutcome = await runtime.consume(rev3.envelope, guard, async (env) => {
    appliedRevisions.push(env.resourceRevision);
    return { succeeded: true, retryable: false };
  });
  assert.equal(gapOutcome, "DEAD_LETTER");
  assert.equal((await store.getDeadLetter(rev3.envelope.id))?.reasonCode, "OUT_OF_ORDER_SEQUENCE_GAP");
  assert.deepEqual<number[]>(appliedRevisions, []);

  // 2. rev 1 and rev 2 arrive in order -> PROCESSED
  assert.equal(
    await runtime.consume(rev1.envelope, guard, async (env) => {
      appliedRevisions.push(env.resourceRevision);
      return { succeeded: true, retryable: false };
    }),
    "PROCESSED",
  );
  assert.equal(
    await runtime.consume(rev2.envelope, guard, async (env) => {
      appliedRevisions.push(env.resourceRevision);
      return { succeeded: true, retryable: false };
    }),
    "PROCESSED",
  );
  assert.deepEqual(appliedRevisions, [1, 2]);

  // 3. Exact duplicate of rev 2 -> DUPLICATE (0 side effects)
  assert.equal(
    await runtime.consume(rev2.envelope, guard, async (env) => {
      appliedRevisions.push(env.resourceRevision);
      return { succeeded: true, retryable: false };
    }),
    "DUPLICATE",
  );
  assert.deepEqual(appliedRevisions, [1, 2]);

  // 4. Delayed stale event with new message id but older revision (rev 1 re-emitted under new key) -> STALE_OUT_OF_ORDER
  const delayedStaleRev1 = await runtime.enqueue({
    tenantId: "tenant-b13",
    kind: "order.state.changed",
    aggregateId: "order:ord-500",
    requiresSequentialRevision: false,
    idempotencyKey: "idem-ord-500-delayed-stale-rev-1",
    payloadSha256: sha("payload-stale-rev-1"),
    consentArtifactSha256: sha("consent-500"),
    resourceRevision: 1,
    partnerId: "partner-1",
    providerId: "provider-1",
    request: { orderId: "ord-500", revision: 1, delayed: true },
  });
  assert.equal(
    await runtime.consume(delayedStaleRev1.envelope, guard, async (env) => {
      appliedRevisions.push(env.resourceRevision);
      return { succeeded: true, retryable: false };
    }),
    "STALE_OUT_OF_ORDER",
  );
  assert.deepEqual(appliedRevisions, [1, 2]);

  // 5. Dead-letter replay of rev 3 fails closed if consent was withdrawn or order refunded!
  consentLive = false;
  await assert.rejects(
    () =>
      runtime.replay(
        {
          deadLetterId: rev3.envelope.id,
          actorId: "replay-op-1",
          actorRoles: ["workflow_replay_operator"],
          ticketId: "OPS-500",
          stepUpArtifactSha256: sha("step-up-500"),
        },
        guard,
      ),
    /CONSENT_REVOKED/,
  );

  orderLive = false;
  consentLive = true;
  await assert.rejects(
    () =>
      runtime.replay(
        {
          deadLetterId: rev3.envelope.id,
          actorId: "replay-op-1",
          actorRoles: ["workflow_replay_operator"],
          ticketId: "OPS-500",
          stepUpArtifactSha256: sha("step-up-500"),
        },
        guard,
      ),
    /ORDER_CANCELLED_OR_REFUNDED/,
  );

  // Once consent, order, and asset are verified live AND rev 2 is applied, replay of rev 3 succeeds!
  orderLive = true;
  assetLive = true;
  const replayedOutbox = await runtime.replay(
    {
      deadLetterId: rev3.envelope.id,
      actorId: "replay-op-1",
      actorRoles: ["workflow_replay_operator"],
      ticketId: "OPS-500",
      stepUpArtifactSha256: sha("step-up-500"),
    },
    guard,
  );
  assert.equal(
    await runtime.consume(replayedOutbox.envelope, guard, async (env) => {
      appliedRevisions.push(env.resourceRevision);
      return { succeeded: true, retryable: false };
    }),
    "PROCESSED",
  );
  assert.deepEqual(appliedRevisions, [1, 2, 3]);

  // 6. Partner/provider rate limiter throttles excess bursts until virtual clock window advances
  const relays1 = await runtime.relay(async (env) => ({
    delivered: true,
    retryable: false,
    receiptSha256: sha(`delivered:${env.id}`),
  }));
  assert.equal(relays1.length, 2, "partner/provider limit=2 throttles remaining due items");
  clock.advance(60_001);
  const relays2 = await runtime.relay(async (env) => ({
    delivered: true,
    retryable: false,
    receiptSha256: sha(`delivered:${env.id}`),
  }));
  assert.ok(relays2.length >= 2);
});

test("B13-R05 Negative Case: 工作流代码版本升级 — upgraded worker completes in-flight v1 instances alongside v2 and fails closed on non-deterministic replay divergence", async () => {
  const clock = new VirtualClock("2026-08-29T03:00:00.000Z");
  const repository = new InMemoryWorkflowRepository();
  const executedSteps: string[] = [];
  const runner: WorkflowActivityRunner = {
    async run({ workflowId, activityId, heartbeat }) {
      await heartbeat();
      executedSteps.push(`${workflowId}:${activityId}`);
      return { succeeded: true, retryable: false, resultSha256: sha(`${workflowId}:${activityId}`) };
    },
    async compensate({ compensationId }) {
      return { succeeded: true, receiptSha256: sha(compensationId) };
    },
  };

  const sagaV1: WorkflowDefinition = {
    id: "generation-upgrade-saga",
    version: 1,
    activities: [
      { id: "persist-intent", timeoutMs: 5_000, heartbeatMs: 1_000, maxAttempts: 2, initialBackoffMs: 0, compensationId: "void-intent", nonRetryableErrorCodes: [] },
      { id: "invoke-model", timeoutMs: 5_000, heartbeatMs: 1_000, maxAttempts: 2, initialBackoffMs: 0, compensationId: "delete-model-output", nonRetryableErrorCodes: [] },
    ],
  };
  const sagaV2: WorkflowDefinition = {
    id: "generation-upgrade-saga",
    version: 2,
    activities: [
      ...sagaV1.activities,
      { id: "seal-provenance-label", timeoutMs: 5_000, heartbeatMs: 1_000, maxAttempts: 2, initialBackoffMs: 0, compensationId: "revoke-provenance-label", nonRetryableErrorCodes: [] },
    ],
  };

  // Old worker running codeVersion 2026.08.1 starts wf-inflight-v1 and completes only activity 0
  const oldWorker = new DurableWorkflowEngine(repository, runner, clock.now);
  oldWorker.register(sagaV1);
  const ledger = new WorkflowHistoryLedger();
  ledger.support("generation-upgrade-saga", [1]);

  let v1Instance = await oldWorker.start({
    id: "wf-inflight-v1",
    tenantId: "tenant-b13",
    traceId: "trace-upgrade-v1",
    definitionId: "generation-upgrade-saga",
    definitionVersion: 1,
    codeVersion: "2026.08.1",
    payload: { jobId: "job-v1" },
    idempotencyKey: "idem-wf-inflight-v1",
  });
  ledger.append(v1Instance, "workflow.started");
  clock.advance(100);
  v1Instance = await oldWorker.step("wf-inflight-v1");
  ledger.append(v1Instance, "activity.persist-intent.completed");
  assert.equal(v1Instance.state, "running");
  assert.equal(v1Instance.currentIndex, 1);

  // Deploy upgraded worker (codeVersion 2026.09.0) supporting BOTH v1 (for in-flight instances) and v2 (for new instances)
  const upgradedWorker = new DurableWorkflowEngine(repository, runner, clock.now);
  upgradedWorker.register(sagaV1);
  upgradedWorker.register(sagaV2);
  ledger.support("generation-upgrade-saga", [1, 2]);

  // Start a new v2 workflow on upgraded worker
  let v2Instance = await upgradedWorker.start({
    id: "wf-new-v2",
    tenantId: "tenant-b13",
    traceId: "trace-upgrade-v2",
    definitionId: "generation-upgrade-saga",
    definitionVersion: 2,
    codeVersion: "2026.09.0",
    payload: { jobId: "job-v2" },
    idempotencyKey: "idem-wf-new-v2",
  });
  ledger.append(v2Instance, "workflow.started");

  // In-flight v1 instance finishes cleanly under upgraded worker without running v2-only step
  clock.advance(100);
  v1Instance = await upgradedWorker.step("wf-inflight-v1");
  ledger.append(v1Instance, "activity.invoke-model.completed");
  clock.advance(100);
  v1Instance = await upgradedWorker.step("wf-inflight-v1");
  ledger.append(v1Instance, "workflow.completed");
  assert.equal(v1Instance.state, "completed");

  // Compact v1 history and verify deterministic replay & visualization still succeed!
  const compacted = ledger.compact("wf-inflight-v1", 2);
  assert.equal(compacted.retained, 2);
  const replayOk = ledger.verifyReplay(sagaV1, v1Instance);
  assert.equal(replayOk.verified, true);
  const graph = ledger.visualize(v1Instance);
  assert.equal(graph.definitionVersion, 1);
  assert.equal(graph.nodes.length, 2);

  // New v2 workflow executes all 3 steps to completion
  for (let i = 0; i < 4; i += 1) {
    clock.advance(100);
    v2Instance = await upgradedWorker.step("wf-new-v2");
  }
  assert.equal(v2Instance.state, "completed");
  assert.deepEqual(executedSteps, [
    "wf-inflight-v1:persist-intent",
    "wf-inflight-v1:invoke-model",
    "wf-new-v2:persist-intent",
    "wf-new-v2:invoke-model",
    "wf-new-v2:seal-provenance-label",
  ]);

  // Negative check: mutating v1's activity list in place (breaking deterministic replay without bumping version) fails closed!
  const mutatedIncompatibleV1: WorkflowDefinition = {
    id: "generation-upgrade-saga",
    version: 1,
    activities: [
      sagaV1.activities[0]!,
      { ...sagaV1.activities[1]!, id: "mutated-step-breaking-inflight-history" },
    ],
  };
  assert.throws(
    () => ledger.verifyReplay(mutatedIncompatibleV1, v1Instance),
    (err) => err instanceof OrchestrationError && err.code === "CONFLICT",
  );
});
