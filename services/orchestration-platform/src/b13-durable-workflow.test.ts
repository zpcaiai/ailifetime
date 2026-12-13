import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  COMMERCIAL_SAGA_DEFINITIONS,
  DurableWorkflowEngine,
  IdempotentActivityExecutor,
  InMemoryWorkflowRepository,
  OrchestrationError,
  VirtualClock,
  type WorkflowActivityRunner,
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
