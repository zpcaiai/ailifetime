import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";
import { Pool } from "pg";
import {
  COMMERCIAL_SAGA_DEFINITIONS,
  DurableWorkflowEngine,
  IdempotentActivityExecutor,
  OrchestrationError,
  OutboxInboxRuntime,
  PostgresDurableScheduler,
  PostgresLateProviderResultJournal,
  PostgresMessageJournalStore,
  PostgresProviderExecutionStore,
  PostgresTransactionExecutor,
  PostgresWorkflowHistoryLedger,
  PostgresWorkflowRepository,
  ScopedRateLimiter,
  VirtualClock,
  createResourceConsentReplayGuard,
  type DurableEnvelope,
  type WorkflowActivityRunner,
  type WorkflowDefinition,
  type WorkflowInstance,
  type WorkflowRepository,
} from "./index.js";
import type { ProviderRoute } from "./provider-control-plane.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const digest = (value: string): string => createHash("sha256").update(value).digest("hex");

test("orchestration PostgreSQL stores provide fenced outbox, provider CAS, late quarantine, scheduler, and history durability", {
  skip: connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated disposable database" : false,
}, async () => {
  assert.ok(connectionString);
  const pool = new Pool({ connectionString, max: 4, application_name: "ltm-orchestration-integration" });
  const sql = new PostgresTransactionExecutor(pool);
  const tenantId = `tenant-orch-${randomUUID()}`;
  try {
    await new PostgresWorkflowRepository(sql, tenantId).initialize();
    const store = new PostgresMessageJournalStore(sql, tenantId);
    const envelope: Omit<DurableEnvelope, "id" | "requestSha256" | "createdAt"> & { request: unknown } = {
      tenantId,
      kind: "integration.test",
      idempotencyKey: "orchestration-idem-0001",
      payloadSha256: digest("payload"),
      consentArtifactSha256: digest("consent"),
      resourceRevision: 1,
      request: { value: 1 },
    };
    const runtime = new OutboxInboxRuntime(
      store,
      new ScopedRateLimiter({ tenant: 20, partner: 20, provider: 20 }),
      () => new Date("2026-08-28T05:00:00.000Z"),
    );
    const created = await runtime.enqueue(envelope);
    const claimed = await store.claimDue!(created.nextAttemptAt, 10, "2026-08-28T05:01:00.000Z");
    assert.equal(claimed.length, 1);
    assert.equal(claimed[0]?.state, "delivering");
    const settled = { ...claimed[0]!, state: "delivered" as const, receiptSha256: digest("receipt") };
    await store.settleClaim!(claimed[0]!, settled);
    assert.equal((await store.findOutboxByIdempotency(tenantId, envelope.idempotencyKey))?.state, "delivered");
    const second = await store.findOutboxByIdempotency(tenantId, envelope.idempotencyKey);
    assert.ok(second);
    assert.equal(
      await runtime.consume(second!.envelope, { authorize: async () => ({ allowed: true }) }, async () => ({
        succeeded: true,
        retryable: false,
      })),
      "PROCESSED",
    );
    assert.equal(
      await runtime.consume(second!.envelope, { authorize: async () => ({ allowed: true }) }, async () => ({
        succeeded: true,
        retryable: false,
      })),
      "DUPLICATE",
    );

    const provider = new PostgresProviderExecutionStore(sql, tenantId);
    const route: ProviderRoute = {
      providerId: "provider-a",
      providerVersion: "v1",
      estimatedCostMinor: 1,
      reason: "test",
      healthArtifactSha256: digest("health"),
    };
    const record = {
      id: `provider-${randomUUID()}`,
      version: 1,
      idempotencyKey: `provider-idem-${randomUUID()}`,
      requestSha256: digest("request"),
      tenantId,
      actorId: "actor-1",
      operation: "generate_text" as const,
      route,
      modelId: "model",
      state: "intent_persisted" as const,
      attempt: 0,
      providerIdempotencyKey: digest("provider-key"),
      updatedAt: "2026-08-28T05:00:00.000Z",
    };
    await provider.create(record);
    assert.equal((await provider.find(record.idempotencyKey))?.version, 1);
    await provider.compareAndSwap(1, {
      ...record,
      version: 2,
      state: "failed",
      errorCategory: "internal",
      errorCode: "test",
      updatedAt: "2026-08-28T05:00:01.000Z",
    });
    await assert.rejects(
      () =>
        provider.compareAndSwap(1, {
          ...record,
          version: 2,
          state: "failed",
          updatedAt: "2026-08-28T05:00:01.000Z",
        }),
      /compare-and-swap/,
    );
    const late = new PostgresLateProviderResultJournal(sql, tenantId);
    await late.record({
      providerId: "provider-a",
      providerOperationId: "operation-late",
      providerIdempotencyKey: "provider-late",
      outputArtifactSha256: digest("artifact"),
      observedAt: "2026-08-28T05:00:02.000Z",
      state: "QUARANTINED",
    });
    assert.equal((await late.list()).length, 1);
    const scheduler = new PostgresDurableScheduler(sql, tenantId);
    await scheduler.register({
      id: `job-${randomUUID()}`,
      tenantId,
      kind: "integration.test",
      payloadSha256: digest("job"),
      dueAt: "2026-08-28T04:59:00.000Z",
    });
    assert.equal((await scheduler.due(new Date("2026-08-28T05:00:00.000Z"))).length, 1);
  } finally {
    await pool.query("DELETE FROM orchestration.workflow_instances WHERE tenant_id=$1", [tenantId]);
    await pool.query("DELETE FROM orchestration.workflow_history WHERE tenant_id=$1", [tenantId]);
    await pool.query("DELETE FROM orchestration.scheduler_jobs WHERE tenant_id=$1", [tenantId]);
    await pool.query("DELETE FROM orchestration.late_provider_results WHERE tenant_id=$1", [tenantId]);
    await pool.query("DELETE FROM orchestration.provider_executions WHERE tenant_id=$1", [tenantId]);
    await pool.query("DELETE FROM orchestration.dead_letters WHERE tenant_id=$1", [tenantId]);
    await pool.query("DELETE FROM orchestration.inbox WHERE tenant_id=$1", [tenantId]);
    await pool.query("DELETE FROM orchestration.outbox WHERE tenant_id=$1", [tenantId]);
    await pool.end();
  }
});

test("B13 PostgreSQL 17 crash-after-external-call recovery, out-of-order inbox watermarks, in-flight version upgrade, history compaction, and FORCE RLS isolation", {
  skip: connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated disposable database" : false,
}, async () => {
  assert.ok(connectionString);
  const pool = new Pool({ connectionString, max: 4, application_name: "ltm-b13-pg17-integration" });
  const sql = new PostgresTransactionExecutor(pool);
  const tenantA = `tenant-b13-a-${randomUUID()}`;
  const tenantB = `tenant-b13-b-${randomUUID()}`;
  const clock = new VirtualClock("2026-08-29T08:00:00.000Z");

  try {
    const repoA = new PostgresWorkflowRepository(sql, tenantA);
    const repoB = new PostgresWorkflowRepository(sql, tenantB);
    await repoA.initialize();

    // 1. Crash AFTER external call completion on PostgreSQL 17 recovers with exactly 1 external side effect
    const paymentDef = COMMERCIAL_SAGA_DEFINITIONS.find((d) => d.id === "payment-saga");
    assert.ok(paymentDef);

    let simulateWorkerCrashAfterExternalCall = true;
    let failConfirmedResultSave = false;
    let failCompensationCompletionSave = false;
    const crashingRepoProxy: WorkflowRepository = {
      load: (id) => repoA.load(id),
      findByIdempotency: (defId, key) => repoA.findByIdempotency(defId, key),
      save: async (expectedSha, next: WorkflowInstance) => {
        if (failCompensationCompletionSave && next.activities[0]?.state === "compensated") {
          failCompensationCompletionSave = false;
          throw new Error("SIMULATED_PG_COMPENSATION_COMPLETION_FAILURE");
        }
        if (failConfirmedResultSave && next.activities[0]?.confirmedResultSha256 !== undefined) {
          failConfirmedResultSave = false;
          throw new Error("SIMULATED_PG_RESULT_CHECKPOINT_FAILURE");
        }
        if (simulateWorkerCrashAfterExternalCall && next.activities[0]?.state === "completed") {
          simulateWorkerCrashAfterExternalCall = false;
          throw new Error("SIMULATED_PG_WORKER_CRASH_AFTER_EXTERNAL_CALL");
        }
        await repoA.save(expectedSha, next);
      },
    };

    const externalSideEffects: string[] = [];
    const compensationCalls: string[] = [];
    const rawRunner: WorkflowActivityRunner = {
      async run({ activityId, idempotencyKey, heartbeat }) {
        await heartbeat();
        externalSideEffects.push(`${activityId}:${idempotencyKey}`);
        return {
          succeeded: true,
          retryable: false,
          resultSha256: digest(`pg-ext:${activityId}:${idempotencyKey}`),
        };
      },
      async compensate({ compensationId, idempotencyKey }) {
        compensationCalls.push(idempotencyKey);
        return {
          succeeded: true,
          receiptSha256: digest(`pg-comp:${compensationId}:${idempotencyKey}`),
        };
      },
    };
    const idempotentRunner = new IdempotentActivityExecutor(rawRunner);

    const wfId = `wf-pg-crash-${randomUUID()}`;
    const workerA = new DurableWorkflowEngine(crashingRepoProxy, idempotentRunner, clock.now);
    workerA.register(paymentDef);

    await workerA.start({
      id: wfId,
      tenantId: tenantA,
      traceId: "trace-pg-900",
      definitionId: paymentDef.id,
      definitionVersion: paymentDef.version,
      codeVersion: "git:pg-v1",
      payload: { orderId: "ord-pg-900", amountMinor: 2990, currency: "CNY" },
      idempotencyKey: "pg-crash-order-900",
    });

    await assert.rejects(() => workerA.step(wfId), /SIMULATED_PG_WORKER_CRASH_AFTER_EXTERNAL_CALL/);
    assert.equal(externalSideEffects.length, 1);

    const stuckInPg = await repoA.load(wfId);
    assert.ok(stuckInPg);
    assert.equal(stuckInPg.activities[0]?.state, "running");
    const originalIdempotencyKey = stuckInPg.activities[0]?.idempotencyKey;

    // Cross-tenant FORCE RLS check: tenantB cannot read tenantA's workflow instance
    assert.equal(await repoB.load(wfId), undefined);
    assert.equal(await repoB.findByIdempotency(paymentDef.id, "pg-crash-order-900"), undefined);

    // Advance virtual clock beyond heartbeatMs so recovery Worker B takes over stale running activity
    clock.advance(60_000);
    const workerB = new DurableWorkflowEngine(repoA, new IdempotentActivityExecutor(rawRunner), clock.now);
    workerB.register(paymentDef);

    const afterStep1 = await workerB.step(wfId);
    assert.equal(afterStep1.activities[0]?.state, "completed");
    assert.equal(afterStep1.activities[0]?.idempotencyKey, originalIdempotencyKey);
    assert.equal(
      externalSideEffects.filter((entry) => entry.startsWith(`${paymentDef.activities[0]!.id}:`)).length,
      1,
      "First activity external side effect MUST NOT execute twice after PostgreSQL worker crash",
    );

    let currentWf = afterStep1;
    for (let i = 0; i < paymentDef.activities.length + 2 && currentWf.state === "running"; i += 1) {
      clock.advance(100);
      currentWf = await workerB.step(wfId);
    }
    assert.equal(currentWf.state, "completed");
    assert.equal(externalSideEffects.length, paymentDef.activities.length);

    const unknownId = `wf-pg-unknown-${randomUUID()}`;
    await workerA.start({
      id: unknownId,
      tenantId: tenantA,
      traceId: "trace-pg-unknown",
      definitionId: paymentDef.id,
      definitionVersion: paymentDef.version,
      codeVersion: "git:pg-v1",
      payload: { orderId: "ord-pg-unknown", amountMinor: 2990, currency: "CNY" },
      idempotencyKey: "pg-crash-order-unknown",
    });
    failConfirmedResultSave = true;
    await assert.rejects(() => workerA.step(unknownId), /SIMULATED_PG_RESULT_CHECKPOINT_FAILURE/);
    const callCount = paymentDef.activities.length + 1;
    assert.equal(externalSideEffects.length, callCount);
    clock.advance(60_000);
    await assert.rejects(() => workerB.step(unknownId), /unknown result that requires reconciliation/);
    await workerB.cancel(unknownId);
    await assert.rejects(() => workerB.step(unknownId), /unknown result that requires reconciliation/);
    assert.equal(externalSideEffects.length, callCount);
    assert.equal((await repoA.load(unknownId))?.activities[0]?.state, "running");

    const compensatedId = `wf-pg-compensation-${randomUUID()}`;
    await workerA.start({
      id: compensatedId,
      tenantId: tenantA,
      traceId: "trace-pg-compensation",
      definitionId: paymentDef.id,
      definitionVersion: paymentDef.version,
      codeVersion: "git:pg-v1",
      payload: { orderId: "ord-pg-compensation", amountMinor: 2990, currency: "CNY" },
      idempotencyKey: "pg-crash-order-compensation",
    });
    await workerA.step(compensatedId);
    await workerA.cancel(compensatedId);
    assert.equal((await workerA.step(compensatedId)).state, "compensating");
    failCompensationCompletionSave = true;
    await assert.rejects(() => workerA.step(compensatedId), /SIMULATED_PG_COMPENSATION_COMPLETION_FAILURE/);
    assert.equal(compensationCalls.length, 1);
    const restoredCompensation = await workerB.step(compensatedId);
    assert.equal(restoredCompensation.activities[0]?.state, "compensated");
    assert.equal(compensationCalls.length, 1);

    // 2. Out-of-order & duplicate aggregate revision watermarks in PostgreSQL 17
    const journalA = new PostgresMessageJournalStore(sql, tenantA);
    const journalB = new PostgresMessageJournalStore(sql, tenantB);
    const runtimeA = new OutboxInboxRuntime(
      journalA,
      new ScopedRateLimiter({ tenant: 20, partner: 20, provider: 20 }),
      clock.now,
    );

    let consentActive = true;
    const guard = createResourceConsentReplayGuard(() => ({
      consentActive,
      orderActive: true,
      assetAvailable: true,
    }));

    const makeRevisionEvent = (rev: number, sequential = true, suffix = "") =>
      runtimeA.enqueue({
        tenantId: tenantA,
        kind: "timeline.generation.updated",
        aggregateId: "timeline:tl-pg-77",
        requiresSequentialRevision: sequential,
        idempotencyKey: `pg-tl-77-rev-${rev}${suffix}`,
        payloadSha256: digest(`tl-77-payload-${rev}${suffix}`),
        consentArtifactSha256: digest("tl-77-consent"),
        resourceRevision: rev,
        request: { timelineId: "tl-pg-77", rev },
      });

    const ev1 = await makeRevisionEvent(1);
    const ev2 = await makeRevisionEvent(2);
    const ev3 = await makeRevisionEvent(3);

    const appliedRevs: number[] = [];
    assert.equal(
      await runtimeA.consume(ev3.envelope, guard, async (env) => {
        appliedRevs.push(env.resourceRevision);
        return { succeeded: true, retryable: false };
      }),
      "DEAD_LETTER",
    );
    assert.equal((await journalA.getDeadLetter(ev3.envelope.id))?.reasonCode, "OUT_OF_ORDER_SEQUENCE_GAP");
    // Cross-tenant FORCE RLS check on dead-letters
    assert.equal(await journalB.getDeadLetter(ev3.envelope.id), undefined);
    assert.deepEqual<number[]>(appliedRevs, []);

    assert.equal(
      await runtimeA.consume(ev1.envelope, guard, async (env) => {
        appliedRevs.push(env.resourceRevision);
        return { succeeded: true, retryable: false };
      }),
      "PROCESSED",
    );
    assert.equal(
      await runtimeA.consume(ev2.envelope, guard, async (env) => {
        appliedRevs.push(env.resourceRevision);
        return { succeeded: true, retryable: false };
      }),
      "PROCESSED",
    );
    assert.equal(
      await runtimeA.consume(ev2.envelope, guard, async (env) => {
        appliedRevs.push(env.resourceRevision);
        return { succeeded: true, retryable: false };
      }),
      "DUPLICATE",
    );

    const staleEv1 = await makeRevisionEvent(1, false, "-delayed");
    assert.equal(
      await runtimeA.consume(staleEv1.envelope, guard, async (env) => {
        appliedRevs.push(env.resourceRevision);
        return { succeeded: true, retryable: false };
      }),
      "STALE_OUT_OF_ORDER",
    );
    assert.equal(await journalA.aggregateRevision(tenantA, "timeline:tl-pg-77"), 2);
    assert.equal(await journalB.aggregateRevision(tenantB, "timeline:tl-pg-77"), undefined);

    consentActive = false;
    await assert.rejects(
      () =>
        runtimeA.replay(
          {
            deadLetterId: ev3.envelope.id,
            actorId: "pg-op-1",
            actorRoles: ["workflow_replay_operator"],
            ticketId: "OPS-PG-77",
            stepUpArtifactSha256: digest("step-up-pg-77"),
          },
          guard,
        ),
      /CONSENT_REVOKED/,
    );

    consentActive = true;
    const replayedEv3 = await runtimeA.replay(
      {
        deadLetterId: ev3.envelope.id,
        actorId: "pg-op-1",
        actorRoles: ["workflow_replay_operator"],
        ticketId: "OPS-PG-77",
        stepUpArtifactSha256: digest("step-up-pg-77"),
      },
      guard,
    );
    assert.equal(
      await runtimeA.consume(replayedEv3.envelope, guard, async (env) => {
        appliedRevs.push(env.resourceRevision);
        return { succeeded: true, retryable: false };
      }),
      "PROCESSED",
    );
    assert.deepEqual(appliedRevs, [1, 2, 3]);

    // 3. Advisory-locked hash-chained history, compaction, replay verification, and v1/v2 side-by-side upgrade
    const defV1: WorkflowDefinition = {
      id: "pg-upgradeable-generation-saga",
      version: 1,
      activities: [
        { id: "validate-consent", timeoutMs: 2_000, heartbeatMs: 500, maxAttempts: 2, initialBackoffMs: 10, compensationId: "release-consent-lock", nonRetryableErrorCodes: [] },
        { id: "render-v1-preview", timeoutMs: 2_000, heartbeatMs: 500, maxAttempts: 2, initialBackoffMs: 10, compensationId: "purge-v1-preview", nonRetryableErrorCodes: [] },
      ],
    };
    const defV2: WorkflowDefinition = {
      id: "pg-upgradeable-generation-saga",
      version: 2,
      activities: [
        ...defV1.activities,
        { id: "seal-provenance-manifest", timeoutMs: 2_000, heartbeatMs: 500, maxAttempts: 2, initialBackoffMs: 10, compensationId: "revoke-provenance-manifest", nonRetryableErrorCodes: [] },
      ],
    };

    const historyA = new PostgresWorkflowHistoryLedger(sql, tenantA);
    const historyB = new PostgresWorkflowHistoryLedger(sql, tenantB);
    await historyA.support(defV1.id, [1]);

    const preUpgradeWorker = new DurableWorkflowEngine(repoA, idempotentRunner, clock.now);
    preUpgradeWorker.register(defV1);
    const v1WfId = `wf-pg-v1-${randomUUID()}`;
    let inflightV1 = await preUpgradeWorker.start({
      id: v1WfId,
      tenantId: tenantA,
      traceId: "trace-v1",
      definitionId: defV1.id,
      definitionVersion: 1,
      codeVersion: "2026.08.1",
      payload: { jobId: "job-v1" },
      idempotencyKey: "pg-upgrade-v1-inflight",
    });
    await historyA.append(inflightV1, "workflow.started");
    clock.advance(100);
    inflightV1 = await preUpgradeWorker.step(v1WfId);
    await historyA.append(inflightV1, "activity.validate-consent.completed");

    const upgradedWorker = new DurableWorkflowEngine(repoA, idempotentRunner, clock.now);
    upgradedWorker.register(defV1);
    upgradedWorker.register(defV2);
    await historyA.support(defV2.id, [1, 2]);

    const v2WfId = `wf-pg-v2-${randomUUID()}`;
    let freshV2 = await upgradedWorker.start({
      id: v2WfId,
      tenantId: tenantA,
      traceId: "trace-v2",
      definitionId: defV2.id,
      definitionVersion: 2,
      codeVersion: "2026.09.0",
      payload: { jobId: "job-v2" },
      idempotencyKey: "pg-upgrade-v2-fresh",
    });
    await historyA.append(freshV2, "workflow.started");

    while (inflightV1.state === "running") {
      clock.advance(100);
      inflightV1 = await upgradedWorker.step(v1WfId);
    }
    await historyA.append(inflightV1, "workflow.completed");

    while (freshV2.state === "running") {
      clock.advance(100);
      freshV2 = await upgradedWorker.step(v2WfId);
      await historyA.append(freshV2, `step.${freshV2.currentIndex}`);
    }

    assert.equal(inflightV1.state, "completed");
    assert.equal(inflightV1.definitionVersion, 1);
    assert.equal(freshV2.state, "completed");
    assert.equal(freshV2.definitionVersion, 2);

    assert.equal((await historyB.history(freshV2.id)).length, 0, "Cross-tenant history RLS must hide tenantA events");

    const compaction = await historyA.compact(freshV2.id, 2);
    assert.ok(compaction.retained >= 2);
    const replayOk = await historyA.verifyReplay(defV2, freshV2);
    assert.equal(replayOk.verified, true);
    assert.equal(historyA.visualize(freshV2).nodes.length, 3);

    const incompatibleMutatedV2: WorkflowDefinition = {
      id: defV2.id,
      version: 2,
      activities: [
        defV2.activities[0]!,
        { ...defV2.activities[1]!, id: "MUTATED_ACTIVITY_ID" },
        defV2.activities[2]!,
      ],
    };
    await assert.rejects(
      () => historyA.verifyReplay(incompatibleMutatedV2, freshV2),
      (err) => err instanceof OrchestrationError && err.code === "CONFLICT",
    );
  } finally {
    for (const t of [tenantA, tenantB]) {
      await pool.query("DELETE FROM orchestration.workflow_instances WHERE tenant_id=$1", [t]);
      await pool.query("DELETE FROM orchestration.workflow_history WHERE tenant_id=$1", [t]);
      await pool.query("DELETE FROM orchestration.scheduler_jobs WHERE tenant_id=$1", [t]);
      await pool.query("DELETE FROM orchestration.late_provider_results WHERE tenant_id=$1", [t]);
      await pool.query("DELETE FROM orchestration.provider_executions WHERE tenant_id=$1", [t]);
      await pool.query("DELETE FROM orchestration.dead_letters WHERE tenant_id=$1", [t]);
      await pool.query("DELETE FROM orchestration.inbox WHERE tenant_id=$1", [t]);
      await pool.query("DELETE FROM orchestration.outbox WHERE tenant_id=$1", [t]);
    }
    await pool.end();
  }
});
