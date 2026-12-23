import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { LifeTimeMachineRuntime } from "@ltm/core";
import { ProductionDomainRuntime, StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const WEBHOOK_SECRET = "b09-pg-http-webhook-secret-at-least-32-bytes-long!";

const TOKENS = {
  admin: "b09-pg-commerce-admin-token-0001",
  ownerA: "b09-pg-owner-a-token-00000002",
  otherA: "b09-pg-other-consumer-a-token-3",
  worker: "b09-pg-generation-worker-token-4",
  support: "b09-pg-support-agent-token-0005",
  ownerB: "b09-pg-tenant-b-owner-token-006",
};

function sys(tenantId) {
  return {
    actorId: "b09-test-seeder",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: ["record:create", "record:read", "record:update", "record:list", "audit:append"],
    purpose: "product_operation",
    requestId: `seed-${randomUUID()}`,
    stepUp: true,
  };
}

test(
  "B09 PostgreSQL 17 + HTTP E2E: idempotent paid-credit job submit, honest staged progress, delivered-only charging, lost-event recovery, cancel/partial/failed/timeout compensation, cross-device resume, owner vs support visibility and tenant isolation",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for PostgreSQL 17 B09 verification");
    const dir = mkdtempSync(join(tmpdir(), "ltm-b09-pg-http-"));
    const pool = new Pool({ connectionString, max: 4, application_name: "ltm-b09-pg-http-test" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });
    const runtime = new LifeTimeMachineRuntime({
      databasePath: join(dir, "core.sqlite"),
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
      allowLegacyConsentPolicy: true,
    });

    const tenantA = `tenant-b09-a-${randomUUID()}`;
    const tenantB = `tenant-b09-b-${randomUUID()}`;
    let nowMs = Date.parse("2026-12-20T06:30:00.000Z");
    const clock = () => new Date(nowMs);

    const authenticator = new StaticTokenAuthenticator([
      { token: TOKENS.admin, actorId: "b09-admin-a", tenantId: tenantA, roles: ["platform_admin"], permissions: ["commerce.catalog.manage"], allowedPurposes: ["commerce", "age_transformation"] },
      { token: TOKENS.ownerA, actorId: "b09-owner-a", tenantId: tenantA, roles: ["consumer"], allowedPurposes: ["commerce", "age_transformation"] },
      { token: TOKENS.otherA, actorId: "b09-other-a", tenantId: tenantA, roles: ["consumer"], allowedPurposes: ["commerce", "age_transformation"] },
      { token: TOKENS.worker, actorId: "b09-worker", tenantId: tenantA, roles: ["service_account"], allowedPurposes: ["age_transformation"] },
      { token: TOKENS.support, actorId: "b09-support", tenantId: tenantA, roles: ["support_agent"], allowedPurposes: ["age_transformation"] },
      { token: TOKENS.ownerB, actorId: "b09-owner-a", tenantId: tenantB, roles: ["consumer"], allowedPurposes: ["commerce", "age_transformation"] },
    ]);

    let server;
    async function startServer() {
      server = createApiServer({
        runtime,
        authenticator,
        capabilityRegistry: createCapabilityRegistry(),
        domainRuntime,
        paymentWebhookSecret: WEBHOOK_SECRET,
        clock,
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const address = server.address();
      assert.ok(address && typeof address === "object");
      return `http://127.0.0.1:${address.port}`;
    }
    let base = await startServer();

    t.after(async () => {
      server.close();
      await once(server, "close").catch(() => undefined);
      runtime.close();
      await pool.end();
      rmSync(dir, { recursive: true, force: true });
    });

    async function api(path, { method = "GET", token = TOKENS.ownerA, idem, body, purpose = "age_transformation" } = {}) {
      const headers = { authorization: `Bearer ${token}`, "x-purpose": purpose };
      if (idem !== undefined) headers["idempotency-key"] = idem;
      if (body !== undefined) headers["content-type"] = "application/json";
      const res = await fetch(`${base}${path}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      return { status: res.status, json: await res.json() };
    }
    const balanceOf = async (accountId, token = TOKENS.admin) => (await api(`/v1/commerce/credits/${accountId}`, { token, purpose: "commerce" })).json.data;
    const grant = async (accountId, amount, id) => {
      const res = await api("/v1/commerce/credits/entries", {
        method: "POST",
        token: TOKENS.admin,
        purpose: "commerce",
        idem: `grant-${id}`,
        body: { id, accountId, kind: "grant", amount, sourceId: `test-seed:${id}` },
      });
      assert.equal(res.status, 201, JSON.stringify(res.json));
    };
    let assetSeq = 0;
    async function seedIntake(tenantId, ownerActorId) {
      assetSeq += 1;
      const id = `asset-b09-${assetSeq}-${randomUUID().slice(0, 8)}`;
      await runtime.createRecord(sys(tenantId), {
        collection: "media.intake-results",
        id,
        processingPurpose: "product_operation",
        ownerActorId,
        participantIds: [],
        data: { executionState: "persisted", assetId: id },
        idempotencyKey: `seed-${id}`,
      });
      return id;
    }
    const progress = (jobId, body, idem) => api(`/v1/generation/jobs/${jobId}/progress`, { method: "POST", token: TOKENS.worker, idem: `prog-${idem}-${jobId}`, body });
    async function runToQuality(jobId, nodeIds, tag) {
      assert.equal((await progress(jobId, { command: "begin_preflight" }, `${tag}-pf1`)).status, 200);
      assert.equal((await progress(jobId, { command: "preflight_passed" }, `${tag}-pf2`)).status, 200);
      for (const nodeId of nodeIds) {
        const r = await progress(jobId, { command: "node_completed", nodeId, providerOperationId: `op-${tag}-${nodeId}` }, `${tag}-nc-${nodeId}`);
        assert.equal(r.status, 200, JSON.stringify(r.json));
      }
      assert.equal((await progress(jobId, { command: "generation_finished" }, `${tag}-gf`)).status, 200);
    }

    await grant("b09-owner-a", 20, "b09-grant-a");
    const startBalance = (await balanceOf("b09-owner-a")).balance;
    assert.equal(startBalance, 20);

    // ---- 1. submit: validation, idempotency, single reservation -----------------------------------
    const asset1 = await seedIntake(tenantA, "b09-owner-a");
    const submit = (key, body, token = TOKENS.ownerA) => api("/v1/generation/jobs", { method: "POST", token, idem: key, body });

    assert.equal((await submit("b09-no-intake", { sourceAssetId: "asset-does-not-exist", targetAges: [10] })).status, 422);
    const foreignAsset = await seedIntake(tenantA, "b09-other-a");
    assert.equal((await submit("b09-foreign-asset", { sourceAssetId: foreignAsset, targetAges: [10] })).status, 422, "cannot generate from someone else's accepted photo");
    assert.equal((await submit("b09-dupe-ages", { sourceAssetId: asset1, targetAges: [10, 10] })).status, 422);
    assert.equal((await submit("b09-bad-age", { sourceAssetId: asset1, targetAges: [101] })).status, 422);
    assert.equal((await balanceOf("b09-owner-a")).balance, 20, "rejected submits must not reserve credits");

    const created = await submit("b09-job-1", { sourceAssetId: asset1, targetAges: [10, 30, 60] });
    assert.equal(created.status, 201, JSON.stringify(created.json));
    const job1 = created.json.data.job;
    assert.equal(job1.state, "queued");
    assert.equal(job1.nodes.length, 3);
    assert.equal(job1.traceId, undefined, "owner view hides trace ids");
    assert.equal(job1.providerOperationIds, undefined, "owner view hides provider operation ids");
    assert.equal(job1.progress.percent, null, "queued job must not fake a percentage");
    assert.equal((await balanceOf("b09-owner-a")).balance, 17, "3 credits reserved");

    // double submit with the same key returns the same job and does not double reserve
    const replay = await submit("b09-job-1", { sourceAssetId: asset1, targetAges: [10, 30, 60] });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.data.job.id, job1.id);
    assert.equal(replay.json.data.replayed, true);
    assert.equal((await balanceOf("b09-owner-a")).balance, 17, "replay must not charge twice");
    // the same key with a mutated request is refused
    assert.equal((await submit("b09-job-1", { sourceAssetId: asset1, targetAges: [10, 30] })).status, 409);
    // a concurrent double-click burst resolves to one job
    const burst = await Promise.all([1, 2, 3, 4].map(() => submit("b09-burst", { sourceAssetId: asset1, targetAges: [20] })));
    assert.deepEqual([...new Set(burst.map((r) => r.json.data.job.id))].length, 1);
    assert.equal((await balanceOf("b09-owner-a")).balance, 16, "burst reserved exactly one credit");

    // ---- 2. authority --------------------------------------------------------------------------------
    assert.equal((await api(`/v1/generation/jobs/${job1.id}`, { token: TOKENS.otherA })).status, 404, "non-owner cannot see the job");
    assert.equal((await api(`/v1/generation/jobs/${job1.id}`, { token: TOKENS.ownerB })).status, 404, "other tenant cannot see the job");
    { const r = await progress(job1.id, { command: "begin_preflight" }, "x-preflight-1"); assert.equal(r.status, 200, JSON.stringify(r.json)); }
    const consumerProgress = await api(`/v1/generation/jobs/${job1.id}/progress`, { method: "POST", token: TOKENS.ownerA, idem: "own-progress", body: { command: "generation_finished" } });
    assert.equal(consumerProgress.status, 403, "consumers cannot self-report workflow milestones");
    assert.equal((await api(`/v1/generation/jobs/${job1.id}/support-trace`, { token: TOKENS.ownerA })).status, 403);
    assert.equal((await api(`/v1/generation/jobs/${job1.id}/cancel`, { method: "POST", token: TOKENS.otherA, idem: "evil-cancel", body: {} })).status, 404);

    // ---- 3. staged progress, quality review, delivered-only charging ---------------------------------
    { const r = await progress(job1.id, { command: "preflight_passed" }, "pp"); assert.equal(r.status, 200, JSON.stringify(r.json)); }
    for (const nodeId of ["age-10", "age-30", "age-60"]) {
      assert.equal((await progress(job1.id, { command: "node_completed", nodeId, providerOperationId: `op-${nodeId}` }, `nc-${nodeId}`)).status, 200);
    }
    assert.equal((await progress(job1.id, { command: "generation_finished" }, "gf")).status, 200);
    let view = (await api(`/v1/generation/jobs/${job1.id}`)).json.data.job;
    assert.equal(view.state, "quality_review");
    assert.equal((await balanceOf("b09-owner-a")).ledger.filter((e) => e.kind === "consume").length, 0, "nothing is charged before quality review passes");

    const qualityDone = await progress(job1.id, { command: "quality_result", passedNodeIds: ["age-10", "age-30", "age-60"], rejectedNodeIds: [] }, "q1");
    assert.equal(qualityDone.status, 200);
    // the worker finished but the "event" for the settlement was lost: the owner's poll recovers it
    view = (await api(`/v1/generation/jobs/${job1.id}`)).json.data.job;
    assert.equal(view.state, "ready");
    const ledgerAfter = await balanceOf("b09-owner-a");
    assert.equal(ledgerAfter.ledger.filter((e) => e.kind === "consume" && e.reservationId === job1.id).length, 3, "one consume per delivered node");
    assert.equal(ledgerAfter.integrity.valid, true);
    assert.equal(ledgerAfter.balance, 16);
    // polling twice / sinceVersion
    const unchanged = (await api(`/v1/generation/jobs/${job1.id}?sinceVersion=${view.version}`)).json.data;
    assert.equal(unchanged.changed, false);
    assert.equal((await balanceOf("b09-owner-a")).ledger.filter((e) => e.kind === "consume" && e.reservationId === job1.id).length, 3, "re-polling never double-charges");

    // ---- 4. support trace vs owner view ---------------------------------------------------------------
    const trace = await api(`/v1/generation/jobs/${job1.id}/support-trace`, { token: TOKENS.support });
    assert.equal(trace.status, 200);
    assert.ok(trace.json.data.job.traceId);
    assert.equal(trace.json.data.job.providerOperationIds.length, 3);

    // ---- 5. cancel releases the unspent reservation ---------------------------------------------------
    const asset2 = await seedIntake(tenantA, "b09-owner-a");
    const cancelJob = (await submit("b09-job-cancel", { sourceAssetId: asset2, targetAges: [5, 15] })).json.data.job;
    assert.equal((await balanceOf("b09-owner-a")).balance, 14);
    const cancelled = await api(`/v1/generation/jobs/${cancelJob.id}/cancel`, { method: "POST", idem: "cancel-1", body: {} });
    assert.equal(cancelled.status, 200, JSON.stringify(cancelled.json));
    assert.equal(cancelled.json.data.job.state, "cancelled");
    assert.equal((await balanceOf("b09-owner-a")).balance, 16, "cancel returns held credits");
    const cancelAgain = await api(`/v1/generation/jobs/${cancelJob.id}/cancel`, { method: "POST", idem: "cancel-2", body: {} });
    assert.equal(cancelAgain.status, 200, "cancel is idempotent on an already cancelled job");
    assert.equal(cancelAgain.json.data.job.state, "cancelled");
    assert.equal((await balanceOf("b09-owner-a")).balance, 16, "second cancel never double-releases");

    // ---- 6. partial delivery: only delivered nodes charged, selective retry ----------------------------
    const asset3 = await seedIntake(tenantA, "b09-owner-a");
    const partialJob = (await submit("b09-job-partial", { sourceAssetId: asset3, targetAges: [8, 28, 48] })).json.data.job;
    assert.equal((await balanceOf("b09-owner-a")).balance, 13);
    await runToQuality(partialJob.id, ["age-8", "age-28", "age-48"], "pj");
    await progress(partialJob.id, { command: "quality_result", passedNodeIds: ["age-8", "age-28"], rejectedNodeIds: ["age-48"] }, "pj-q");
    view = (await api(`/v1/generation/jobs/${partialJob.id}`)).json.data.job;
    assert.equal(view.state, "partial");
    assert.equal(view.canRetry, true);
    const partialLedger = await balanceOf("b09-owner-a");
    assert.equal(partialLedger.ledger.filter((e) => e.kind === "consume" && e.reservationId === partialJob.id).length, 2, "only delivered nodes charged");
    assert.equal(partialLedger.balance, 13, "the failed node stays held, nothing is silently refunded or charged");
    const retried = await api(`/v1/generation/jobs/${partialJob.id}/retry`, { method: "POST", idem: "retry-partial", body: { nodeIds: ["age-48"] } });
    assert.equal(retried.status, 200, JSON.stringify(retried.json));
    assert.equal(retried.json.data.job.nodes.find((n) => n.nodeId === "age-48").attempts, 2);
    await progress(partialJob.id, { command: "begin_preflight" }, "pj2-a").catch(() => undefined);
    const retryNode = await progress(partialJob.id, { command: "node_completed", nodeId: "age-48", providerOperationId: "op-pj-age-48-r2" }, "pj2-nc");
    assert.equal(retryNode.status, 200, JSON.stringify(retryNode.json));

    // ---- 7. total failure -> fresh reservation retry --------------------------------------------------------
    const asset4 = await seedIntake(tenantA, "b09-owner-a");
    const failJob = (await submit("b09-job-fail", { sourceAssetId: asset4, targetAges: [40] })).json.data.job;
    const balanceBeforeFail = (await balanceOf("b09-owner-a")).balance;
    await progress(failJob.id, { command: "begin_preflight" }, "fj-1");
    const bad = await progress(failJob.id, { command: "preflight_failed", userErrorCode: "not-a-stable-code" }, "fj-bad");
    assert.equal(bad.status, 422, "free-form worker error text is rejected");
    assert.equal((await progress(failJob.id, { command: "preflight_failed", userErrorCode: "SOURCE_UNUSABLE" }, "fj-2")).status, 200);
    view = (await api(`/v1/generation/jobs/${failJob.id}`)).json.data.job;
    assert.equal(view.state, "failed");
    assert.equal(view.userErrorCode, "SOURCE_UNUSABLE");
    assert.equal((await balanceOf("b09-owner-a")).balance, balanceBeforeFail + 1, "failed job releases everything it held");
    const reRun = await api(`/v1/generation/jobs/${failJob.id}/retry`, { method: "POST", idem: "retry-failed", body: {} });
    assert.equal(reRun.status, 200, JSON.stringify(reRun.json));
    assert.equal((await balanceOf("b09-owner-a")).balance, balanceBeforeFail, "retry takes a fresh reservation");

    // ---- 8. insufficient credits -----------------------------------------------------------------------------
    const poor = await api("/v1/generation/jobs", { method: "POST", token: TOKENS.otherA, idem: "b09-poor", body: { sourceAssetId: foreignAsset, targetAges: [10] } });
    assert.equal(poor.status, 409, JSON.stringify(poor.json));
    assert.match(poor.json.error.message, /CREDIT_BALANCE_INSUFFICIENT/);

    // ---- 9. cross-device recovery + restart persistence -------------------------------------------------------
    const listed = (await api("/v1/generation/jobs")).json.data.jobs;
    assert.ok(listed.some((j) => j.id === job1.id) && listed.some((j) => j.id === partialJob.id));
    assert.equal((await api("/v1/generation/jobs", { token: TOKENS.otherA })).json.data.jobs.length, 0, "another user's list never includes foreign jobs");
    server.close();
    await once(server, "close");
    base = await startServer();
    const resumed = (await api(`/v1/generation/jobs/${job1.id}`)).json.data.job;
    assert.equal(resumed.state, "ready");
    assert.equal(resumed.deepLink, `/jobs/${job1.id}`);

    // ---- 10. timeout sweep ------------------------------------------------------------------------------------
    const asset5 = await seedIntake(tenantA, "b09-owner-a");
    const slowJob = (await submit("b09-job-slow", { sourceAssetId: asset5, targetAges: [70] })).json.data.job;
    const heldBefore = (await balanceOf("b09-owner-a")).balance;
    assert.equal((await api("/v1/generation/jobs/expire-due", { method: "POST", token: TOKENS.ownerA, idem: "sweep-evil", body: {} })).status, 403);
    nowMs += 3 * 24 * 3600_000;
    const sweep = await api("/v1/generation/jobs/expire-due", { method: "POST", token: TOKENS.worker, idem: "sweep-main-1", body: {} });
    assert.equal(sweep.status, 200, JSON.stringify(sweep.json));
    assert.ok(sweep.json.data.timedOut.includes(slowJob.id));
    view = (await api(`/v1/generation/jobs/${slowJob.id}`)).json.data.job;
    assert.equal(view.state, "failed");
    // the sweep also times out the other unfinished jobs (retried partial node + re-run failed job): 1 + 1 + 1 held credits come back
    assert.ok(sweep.json.data.timedOut.includes(failJob.id) && sweep.json.data.timedOut.includes(partialJob.id));
    assert.equal((await balanceOf("b09-owner-a")).balance, heldBefore + 3, "timed-out jobs return their held reservations exactly once");
    const sweepAgain = await api("/v1/generation/jobs/expire-due", { method: "POST", token: TOKENS.worker, idem: "sweep-main-2", body: {} });
    assert.equal(sweepAgain.status, 200);
    assert.equal((await balanceOf("b09-owner-a")).balance, heldBefore + 3, "a second sweep never double-releases");
    const ledgerFinal = await balanceOf("b09-owner-a");
    assert.equal(ledgerFinal.integrity.valid, true);
    assert.equal(ledgerFinal.integrity.computedBalance, ledgerFinal.balance);
  },
);
