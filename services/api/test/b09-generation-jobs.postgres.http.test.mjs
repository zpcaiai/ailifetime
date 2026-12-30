import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  DomainError,
  PostgresLifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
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
  dualRole: "b09-pg-dual-consumer-support-6",
  ownerB: "b09-pg-tenant-b-owner-token-007",
};

function sha256Hex(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function buildAcceptedB07MediaInput(assetId, participantIds) {
  const sourceSha256 = sha256Hex(`source:${assetId}`);
  const canonicalSha256 = sha256Hex(`canonical:${assetId}`);
  return {
    assetId,
    mimeType: "image/jpeg",
    byteLength: 24_576,
    faceCount: participantIds.length,
    participantIds,
    magicVerified: true,
    metadataStripped: true,
    malwareState: "clean",
    sourceSha256,
    canonicalSha256,
    lineageSha256: sha256Hex(`ltm-media-lineage-v1\n${sourceSha256}\n${canonicalSha256}\n`),
    scanEvidenceId: `scan-${assetId}`,
    scannerProvider: "trusted-media-scanner",
    scanAssessedAt: "2026-12-20T00:00:00.000Z",
    participantMappingEvidenceId: `participant-map-${assetId}`,
    participantMappingProvider: "trusted-participant-mapper",
    participantMappingAssessedAt: "2026-12-20T00:00:01.000Z",
    participantMapComplete: true,
    qualityDimensions: { width: 1536, height: 1536 },
  };
}

test(
  "B09 PostgreSQL 17 FORCE RLS + HTTP E2E: live B04/B07/B05 consent & deletion gates, claim-locked submit/retry credit rollback, honest quality-review progress & SSE, capability B09 coexistence, >200 cursor pagination, 30-day retention expiry, and reconnect persistence",
  async (t) => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for PostgreSQL 17 B09 verification");

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const trustedEvidenceKey = {
      keyId: `b09-id-key-${randomUUID().slice(0, 8)}`,
      issuer: "identity-verifier",
      provider: "identity-registry",
      algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
      allowedScopes: ["identity.*"],
      allowedEnvironments: ["sandbox"],
    };

    const connectRuntime = (appName) =>
      PostgresLifeTimeMachineRuntime.connect({
        connectionString,
        allowLegacyConsentPolicy: true,
        applicationName: appName,
        trustedEvidenceKeys: [trustedEvidenceKey],
        evidencePolicy: "development",
        evidenceEnvironment: "sandbox",
      });

    let runtime = await connectRuntime("ltm-b09-pg17-primary");
    const pool = new Pool({ connectionString, max: 4, application_name: "ltm-b09-pg-commerce" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });
    const registry = createCapabilityRegistry();

    const tenantA = `tenant-b09-a-${randomUUID()}`;
    const tenantB = `tenant-b09-b-${randomUUID()}`;
    let nowMs = Date.now();
    const clock = () => new Date(nowMs);
    const future = new Date(nowMs + 12 * 3600_000).toISOString();

    const OWNER_A = "b09-owner-a";
    const OTHER_A = "b09-other-a";
    const DUAL_A = "b09-dual-a";

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.admin,
        actorId: "b09-admin-a",
        tenantId: tenantA,
        roles: ["platform_admin"],
        permissions: ["commerce.catalog.manage"],
        allowedPurposes: ["commerce", "age_transformation"],
      },
      {
        token: TOKENS.ownerA,
        actorId: OWNER_A,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["commerce", "age_transformation"],
      },
      {
        token: TOKENS.otherA,
        actorId: OTHER_A,
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["commerce", "age_transformation"],
      },
      {
        token: TOKENS.worker,
        actorId: "b09-worker",
        tenantId: tenantA,
        roles: ["service_account"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.support,
        actorId: "b09-support",
        tenantId: tenantA,
        roles: ["support_agent"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.dualRole,
        actorId: DUAL_A,
        tenantId: tenantA,
        roles: ["consumer", "support_agent"],
        allowedPurposes: ["age_transformation"],
      },
      {
        token: TOKENS.ownerB,
        actorId: OWNER_A,
        tenantId: tenantB,
        roles: ["consumer"],
        allowedPurposes: ["commerce", "age_transformation"],
      },
    ]);

    let failNextWorkflowCreate = false;
    let failNextWorkflowUpdate = false;
    const runtimeProxy = new Proxy(
      {},
      {
        get(_target, prop) {
          if (prop === "createRecord") {
            return async (actor, recordInput) => {
              if (failNextWorkflowCreate && recordInput?.collection === "generation.job-workflows") {
                failNextWorkflowCreate = false;
                throw new DomainError("DEPENDENCY_UNAVAILABLE", "INJECTED_WORKFLOW_WRITE_FAILURE");
              }
              return runtime.createRecord(actor, recordInput);
            };
          }
          if (prop === "updateRecord") {
            return async (actor, recordInput) => {
              if (failNextWorkflowUpdate && recordInput?.collection === "generation.job-workflows") {
                failNextWorkflowUpdate = false;
                throw new DomainError("DEPENDENCY_UNAVAILABLE", "INJECTED_WORKFLOW_UPDATE_FAILURE");
              }
              return runtime.updateRecord(actor, recordInput);
            };
          }
          const value = runtime[prop];
          return typeof value === "function" ? value.bind(runtime) : value;
        },
      },
    );

    let server;
    async function startServer() {
      server = createApiServer({
        runtime: runtimeProxy,
        authenticator,
        capabilityRegistry: registry,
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
      server?.closeAllConnections?.();
      server?.close();
      await once(server, "close").catch(() => undefined);
      await runtime.close();
      await pool.end();
    });

    const registeredParticipants = new Set();
    async function ensureParticipantRegistered(tenantId, participantId, ownerActorId) {
      const key = `${tenantId}:${participantId}`;
      if (registeredParticipants.has(key)) return;
      const sys = {
        actorId: "b09-identity-seeder",
        tenantId,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        purpose: "age_transformation",
        requestId: `req-${participantId}`,
        operationId: `op-${participantId}`,
      };
      const mutation = {
        operation: "participant.register",
        tenantId,
        participantId,
        ownerActorId,
        minorStatus: "adult",
        expiresAt: future,
        expectedVersion: null,
      };
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: `ev-${participantId}-${randomUUID().slice(0, 8)}`,
          tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: "f".repeat(64),
          issuedAt: new Date(Date.now() - 30_000).toISOString(),
          expiresAt: future,
          nonce: `nonce-${randomUUID()}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
      );
      await runtime.registerExternalEvidence(sys, { evidence: ev, idempotencyKey: `idem-ev-${ev.evidenceId}` });
      await runtime.registerParticipant(sys, {
        participantId,
        ownerActorId,
        minorStatus: "adult",
        expiresAt: future,
        expectedVersion: null,
        evidenceId: ev.evidenceId,
        idempotencyKey: `idem-part-${participantId}`,
      });
      registeredParticipants.add(key);
    }

    let assetSeq = 0;
    async function seedConsentedIntake(tenantId, ownerActorId) {
      assetSeq += 1;
      const assetId = `asset-b09-${assetSeq}-${randomUUID().slice(0, 8)}`;
      await ensureParticipantRegistered(tenantId, ownerActorId, ownerActorId);
      const consent = (
        await runtime.grantConsent(
          {
            actorId: ownerActorId,
            tenantId,
            roles: ["consumer"],
            purpose: "age_transformation",
            requestId: `consent-${assetId}`,
          },
          {
            participantId: ownerActorId,
            grantorCapacity: "self",
            purpose: "age_transformation",
            scope: { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] },
            policyVersion: "privacy-v2",
            evidenceHash: "d".repeat(64),
            idempotencyKey: `idem-consent-${assetId}`,
          },
        )
      ).value;
      await registry.execute(runtime, "B07", {
        actor: {
          actorId: ownerActorId,
          tenantId,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: `b07-${assetId}`,
          operationId: `b07-op-${assetId}`,
        },
        idempotencyKey: `idem-b07-${assetId}`,
        input: buildAcceptedB07MediaInput(assetId, [ownerActorId]),
      });
      return { assetId, consent };
    }

    async function api(path, { method = "GET", token = TOKENS.ownerA, idem, body, purpose = "age_transformation" } = {}) {
      const headers = { authorization: `Bearer ${token}`, "x-purpose": purpose };
      if (idem !== undefined) headers["idempotency-key"] = idem;
      if (body !== undefined) headers["content-type"] = "application/json";
      const res = await fetch(`${base}${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const ct = res.headers.get("content-type") ?? "";
      if (ct.includes("text/event-stream")) {
        return { status: res.status, contentType: ct, text: await res.text() };
      }
      return { status: res.status, contentType: ct, json: await res.json() };
    }

    const balanceOf = async (accountId, token = TOKENS.admin) =>
      (await api(`/v1/commerce/credits/${accountId}`, { token, purpose: "commerce" })).json.data;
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
    const submit = (key, body, token = TOKENS.ownerA) =>
      api("/v1/generation/jobs", { method: "POST", token, idem: key, body });
    const progress = (jobId, body, idem) =>
      api(`/v1/generation/jobs/${jobId}/progress`, {
        method: "POST",
        token: TOKENS.worker,
        idem: `prog-${idem}-${jobId}`,
        body,
      });

    async function runToQuality(jobId, nodeIds, tag) {
      assert.equal((await progress(jobId, { command: "begin_preflight" }, `${tag}-pf1`)).status, 200);
      assert.equal((await progress(jobId, { command: "preflight_passed" }, `${tag}-pf2`)).status, 200);
      for (const nodeId of nodeIds) {
        const r = await progress(
          jobId,
          { command: "node_completed", nodeId, providerOperationId: `op-${tag}-${nodeId}` },
          `${tag}-nc-${nodeId}`,
        );
        assert.equal(r.status, 200, JSON.stringify(r.json));
      }
      assert.equal((await progress(jobId, { command: "generation_finished" }, `${tag}-gf`)).status, 200);
    }

    await grant(OWNER_A, 30, "b09-grant-main");
    assert.equal((await balanceOf(OWNER_A)).balance, 30);

    // ---- 1. Negative Case: credit reserved -> job creation fails -> reservation rolled back --------
    const { assetId: asset1 } = await seedConsentedIntake(tenantA, OWNER_A);
    const { assetId: foreignAsset } = await seedConsentedIntake(tenantA, OTHER_A);

    failNextWorkflowCreate = true;
    const failedCreate = await submit("b09-create-crash-1", { sourceAssetId: asset1, targetAges: [15, 45] });
    assert.equal(failedCreate.status, 503, JSON.stringify(failedCreate.json));
    assert.equal((await balanceOf(OWNER_A)).balance, 30, "credit reservation must roll back when job creation fails");
    // Retrying with the same key after rollback succeeds cleanly and reserves once
    const recoveredCreate = await submit("b09-create-crash-1", { sourceAssetId: asset1, targetAges: [15, 45] });
    assert.equal(recoveredCreate.status, 201, JSON.stringify(recoveredCreate.json));
    assert.equal((await balanceOf(OWNER_A)).balance, 28);
    // Cancel it immediately so balance returns to 30
    assert.equal(
      (
        await api(`/v1/generation/jobs/${recoveredCreate.json.data.job.id}/cancel`, {
          method: "POST",
          idem: "b09-cleanup-crash-job",
          body: {},
        })
      ).status,
      200,
    );
    assert.equal((await balanceOf(OWNER_A)).balance, 30);

    // ---- 2. Validation, idempotency, concurrent cross-payload conflict & double-click burst --------
    assert.equal((await submit("b09-no-intake", { sourceAssetId: "asset-does-not-exist", targetAges: [10] })).status, 422);
    assert.equal((await submit("b09-foreign-asset", { sourceAssetId: foreignAsset, targetAges: [10] })).status, 422);
    assert.equal((await submit("b09-dupe-ages", { sourceAssetId: asset1, targetAges: [10, 10] })).status, 422);
    assert.equal((await submit("b09-bad-age", { sourceAssetId: asset1, targetAges: [101] })).status, 422);
    assert.equal((await balanceOf(OWNER_A)).balance, 30);

    // Concurrent requests with the SAME Idempotency-Key and SAME targetAges.length but DIFFERENT targetAges:
    // one wins 201, the mismatched racer MUST get 409 IDEMPOTENCY_CONFLICT!
    const crossRace = await Promise.all([
      submit("b09-cross-payload-race", { sourceAssetId: asset1, targetAges: [12] }),
      submit("b09-cross-payload-race", { sourceAssetId: asset1, targetAges: [82] }),
    ]);
    assert.deepEqual(crossRace.map((r) => r.status).sort(), [201, 409]);
    assert.equal((await balanceOf(OWNER_A)).balance, 29, "only the winning request reserved 1 credit");
    const crossWinner = crossRace.find((r) => r.status === 201).json.data.job;
    await api(`/v1/generation/jobs/${crossWinner.id}/cancel`, { method: "POST", idem: "b09-cancel-cross", body: {} });
    assert.equal((await balanceOf(OWNER_A)).balance, 30);

    const created = await submit("b09-job-1", { sourceAssetId: asset1, targetAges: [10, 30, 60] });
    assert.equal(created.status, 201, JSON.stringify(created.json));
    const job1 = created.json.data.job;
    assert.equal(job1.state, "queued");
    assert.equal(job1.traceId, undefined);
    assert.equal(job1.providerOperationIds, undefined);
    assert.equal(job1.progress.percent, null);
    assert.equal((await balanceOf(OWNER_A)).balance, 27);

    const replay = await submit("b09-job-1", { sourceAssetId: asset1, targetAges: [10, 30, 60] });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.data.job.id, job1.id);
    assert.equal(replay.json.data.replayed, true);
    assert.equal((await balanceOf(OWNER_A)).balance, 27);
    assert.equal((await submit("b09-job-1", { sourceAssetId: asset1, targetAges: [10, 30] })).status, 409);

    const burst = await Promise.all(
      [1, 2, 3, 4].map(() => submit("b09-burst-key", { sourceAssetId: asset1, targetAges: [20] })),
    );
    assert.ok(burst.every((r) => r.status === 201 || r.status === 200));
    assert.equal(new Set(burst.map((r) => r.json.data.job.id)).size, 1);
    assert.equal((await balanceOf(OWNER_A)).balance, 26);

    // ---- 3. Strict owner/support/worker visibility & query validation ------------------------------
    assert.equal((await api(`/v1/generation/jobs/${job1.id}`, { token: TOKENS.otherA })).status, 404);
    assert.equal((await api(`/v1/generation/jobs/${job1.id}`, { token: TOKENS.ownerB })).status, 404);
    assert.equal((await api(`/v1/generation/jobs/${job1.id}`, { token: TOKENS.worker })).status, 404, "worker cannot read consumer polling route");
    assert.equal((await api(`/v1/generation/jobs/${job1.id}`, { token: TOKENS.dualRole })).status, 404, "dual-role consumer+support cannot leak foreign jobs on consumer endpoint");
    assert.equal(
      (await api("/v1/generation/jobs", { token: TOKENS.ownerA, purpose: "commerce" })).status,
      403,
      "unrelated X-Purpose header on consumer job route must fail closed",
    );
    assert.equal((await api("/v1/generation/jobs?state=invalid_state")).status, 422);
    assert.equal((await api("/v1/generation/jobs?limit=abc")).status, 422);
    assert.equal((await api(`/v1/generation/jobs/${job1.id}?sinceVersion=abc`)).status, 422);
    assert.equal(
      (await api(`/v1/generation/jobs/${job1.id}/cancel`, { method: "POST", idem: "bad-cancel-body", body: { unexpected: 1 } })).status,
      422,
    );

    // ---- 4. Capability B09 ('generation.jobs') coexistence -----------------------------------------
    await runtime.grantConsent(
      {
        actorId: OWNER_A,
        tenantId: tenantA,
        roles: ["consumer"],
        purpose: "age_transformation",
        requestId: "consent-cap-b09",
      },
      {
        participantId: OWNER_A,
        grantorCapacity: "self",
        purpose: "age_transformation",
        scope: { resource: "generation.jobs:legacy-cap-job-1", actions: ["process"] },
        policyVersion: "privacy-v2",
        evidenceHash: "e".repeat(64),
        idempotencyKey: "idem-consent-cap-b09",
      },
    );
    const capB09Res = await api("/v1/capabilities/B09", {
      method: "POST",
      token: TOKENS.ownerA,
      idem: "b09-cap-coexist-1",
      body: {
        jobId: "legacy-cap-job-1",
        participantIds: [OWNER_A],
        fromState: "queued",
        toState: "preflight",
        requestFingerprint: "fp-legacy-cap-1",
        milestones: ["accepted"],
      },
    });
    assert.equal(capB09Res.status, 200, JSON.stringify(capB09Res.json));

    // ---- 5. Honest quality-review progress, SSE stream, and delivered-only charging ----------------
    await runToQuality(job1.id, ["age-10", "age-30", "age-60"], "j1");
    let view = (await api(`/v1/generation/jobs/${job1.id}`)).json.data.job;
    assert.equal(view.state, "quality-review");
    assert.equal(view.progress.percent, 50, "quality-review must not prematurely claim 100%");
    assert.ok(view.nodes.every((n) => n.status === "awaiting_quality" && n.delivered === false));
    assert.equal((await balanceOf(OWNER_A)).ledger.filter((e) => e.kind === "consume").length, 0);

    // SSE stream endpoint delivers real text/event-stream milestone frame
    const sse = await api(`/v1/generation/jobs/${job1.id}/events`);
    assert.equal(sse.status, 200);
    assert.match(sse.contentType, /text\/event-stream/);
    assert.match(sse.text, /event: milestone/);
    assert.match(sse.text, /"state":"quality-review"/);

    const qDone = await progress(
      job1.id,
      { command: "quality_result", passedNodeIds: ["age-10", "age-30", "age-60"], rejectedNodeIds: [] },
      "j1-q1",
    );
    assert.equal(qDone.status, 200);
    // Duplicate progress replay with new or same idempotency key is safe
    const qReplaySameKey = await progress(
      job1.id,
      { command: "quality_result", passedNodeIds: ["age-10", "age-30", "age-60"], rejectedNodeIds: [] },
      "j1-q1",
    );
    assert.equal(qReplaySameKey.status, 200);

    view = (await api(`/v1/generation/jobs/${job1.id}`)).json.data.job;
    assert.equal(view.state, "ready");
    assert.equal(view.progress.percent, 100);
    const ledgerAfter = await balanceOf(OWNER_A);
    assert.equal(ledgerAfter.ledger.filter((e) => e.kind === "consume" && e.reservationId.startsWith(job1.id)).length, 3);
    assert.equal(ledgerAfter.integrity.valid, true);

    const unchanged = (await api(`/v1/generation/jobs/${job1.id}?sinceVersion=${view.version}`)).json.data;
    assert.equal(unchanged.changed, false);

    // Audited support trace
    const trace = await api(`/v1/generation/jobs/${job1.id}/support-trace`, { token: TOKENS.support });
    assert.equal(trace.status, 200);
    assert.ok(trace.json.data.job.traceId);
    assert.equal(trace.json.data.job.providerOperationIds.length, 3);

    // ---- 6. Cancel + late provider callback rejection ----------------------------------------------
    const { assetId: asset2 } = await seedConsentedIntake(tenantA, OWNER_A);
    const cancelJob = (await submit("b09-job-cancel", { sourceAssetId: asset2, targetAges: [5, 15] })).json.data.job;
    await progress(cancelJob.id, { command: "begin_preflight" }, "cj-pf1");
    await progress(cancelJob.id, { command: "preflight_passed" }, "cj-pf2");
    const cancelled = await api(`/v1/generation/jobs/${cancelJob.id}/cancel`, {
      method: "POST",
      idem: "cancel-job2-1",
      body: {},
    });
    assert.equal(cancelled.status, 200);
    assert.equal(cancelled.json.data.job.state, "cancelled");
    // Late provider callback arriving after cancel is rejected and cannot resurrect or charge the job
    const lateCallback = await progress(
      cancelJob.id,
      { command: "node_completed", nodeId: "age-5", providerOperationId: "op-late" },
      "cj-late",
    );
    assert.equal(lateCallback.status, 409);

    // ---- 7. Partial delivery, idempotent sequential retry, consent withdrawal & deleted asset ------
    const { assetId: asset3, consent: consent3 } = await seedConsentedIntake(tenantA, OWNER_A);
    const partialJob = (await submit("b09-job-partial", { sourceAssetId: asset3, targetAges: [8, 28, 48] })).json.data.job;
    await runToQuality(partialJob.id, ["age-8", "age-28", "age-48"], "pj");
    await progress(
      partialJob.id,
      { command: "quality_result", passedNodeIds: ["age-8", "age-28"], rejectedNodeIds: ["age-48"] },
      "pj-q",
    );
    view = (await api(`/v1/generation/jobs/${partialJob.id}`)).json.data.job;
    assert.equal(view.state, "partial");

    // Sequential replay of POST /retry with the SAME Idempotency-Key returns 200 OK (not 409!)
    const retried1 = await api(`/v1/generation/jobs/${partialJob.id}/retry`, {
      method: "POST",
      idem: "retry-partial-idem-1",
      body: { nodeIds: ["age-48"] },
    });
    assert.equal(retried1.status, 200);
    const retried1Replay = await api(`/v1/generation/jobs/${partialJob.id}/retry`, {
      method: "POST",
      idem: "retry-partial-idem-1",
      body: { nodeIds: ["age-48"] },
    });
    assert.equal(retried1Replay.status, 200);
    assert.equal(retried1Replay.json.data.job.nodes.find((n) => n.nodeId === "age-48").attempts, 2);
    // Different body with same key -> 409
    assert.equal(
      (
        await api(`/v1/generation/jobs/${partialJob.id}/retry`, {
          method: "POST",
          idem: "retry-partial-idem-1",
          body: {},
        })
      ).status,
      409,
    );

    // Fail age-48 again so partialJob returns to 'partial', then withdraw consent -> retry MUST fail closed!
    assert.equal(
      (await progress(partialJob.id, { command: "node_failed", nodeId: "age-48", userErrorCode: "PROVIDER_ERROR" }, "pj-f2")).status,
      200,
    );
    assert.equal((await progress(partialJob.id, { command: "generation_finished" }, "pj-gf2")).status, 200);
    await runtime.withdrawConsent(
      {
        actorId: OWNER_A,
        tenantId: tenantA,
        roles: ["consumer"],
        purpose: "age_transformation",
        requestId: "withdraw-c3",
      },
      {
        consentId: consent3.id,
        expectedVersion: consent3.version,
        reason: "User revoked transform consent",
        idempotencyKey: "idem-withdraw-c3",
      },
    );
    const retryAfterWithdraw = await api(`/v1/generation/jobs/${partialJob.id}/retry`, {
      method: "POST",
      idem: "retry-after-withdraw-1",
      body: { nodeIds: ["age-48"] },
    });
    assert.ok([403, 409].includes(retryAfterWithdraw.status), JSON.stringify(retryAfterWithdraw.json));

    // ---- 8. Total failure -> deleted source asset blocks retry; consented job retries idempotently -
    const { assetId: asset4 } = await seedConsentedIntake(tenantA, OWNER_A);
    const failJob = (await submit("b09-job-fail", { sourceAssetId: asset4, targetAges: [40] })).json.data.job;
    const balBeforeFail = (await balanceOf(OWNER_A)).balance;
    await progress(failJob.id, { command: "begin_preflight" }, "fj-1");
    assert.equal(
      (await progress(failJob.id, { command: "preflight_failed", userErrorCode: "SOURCE_UNUSABLE" }, "fj-2")).status,
      200,
    );
    assert.equal((await balanceOf(OWNER_A)).balance, balBeforeFail + 1);

    // Inject transient updateRecord failure on retry_job -> reservation rolls back -> same-key retry gets fresh nonce, reserves real credit, and settles cleanly without 409 wedge!
    failNextWorkflowUpdate = true;
    const transientRetryFail = await api(`/v1/generation/jobs/${failJob.id}/retry`, {
      method: "POST",
      idem: "retry-failed-idem-1",
      body: {},
    });
    assert.equal(transientRetryFail.status, 503, JSON.stringify(transientRetryFail.json));
    assert.equal((await balanceOf(OWNER_A)).balance, balBeforeFail + 1, "rolled-back retry_job returns credit immediately");

    // Concurrent same-key burst after rollback serializes via in_flight lock, reserves fresh credit ONCE, and all callers receive 200 OK!
    const retryBurst = await Promise.all(
      [1, 2, 3].map(() =>
        api(`/v1/generation/jobs/${failJob.id}/retry`, {
          method: "POST",
          idem: "retry-failed-idem-1",
          body: {},
        }),
      ),
    );
    assert.ok(retryBurst.every((r) => r.status === 200), JSON.stringify(retryBurst));
    assert.equal((await balanceOf(OWNER_A)).balance, balBeforeFail, "idempotent retry_job reserves once with fresh nonce");

    // Fail attempt 2 (proving settle() has real backing credits and never wedges with 409!), then record B05 deletion receipt on asset4 -> retry MUST block with 409 SOURCE_ASSET_DELETED!
    await progress(failJob.id, { command: "begin_preflight" }, "fj-r2-1");
    await progress(failJob.id, { command: "preflight_failed", userErrorCode: "SOURCE_UNUSABLE" }, "fj-r2-2");
    assert.equal((await api(`/v1/generation/jobs/${failJob.id}`)).status, 200, "ensureSettled succeeds without 409 wedge after post-rollback retry");
    const balAfterSecondFail = (await balanceOf(OWNER_A)).balance;
    assert.equal(balAfterSecondFail, balBeforeFail + 1);
    await runtime.createRecord(
      {
        actorId: "b05-deletion-seeder",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        purpose: "product_operation",
        requestId: "del-asset4",
        stepUp: true,
      },
      {
        collection: "media.deletion-receipts",
        id: asset4,
        processingPurpose: "product_operation",
        ownerActorId: OWNER_A,
        participantIds: [],
        data: { assetId: asset4, deletedAt: clock().toISOString() },
        idempotencyKey: `del-rec-${asset4}`,
      },
    );
    const retryDeleted = await api(`/v1/generation/jobs/${failJob.id}/retry`, {
      method: "POST",
      idem: "retry-deleted-asset-1",
      body: {},
    });
    assert.equal(retryDeleted.status, 409, JSON.stringify(retryDeleted.json));
    assert.match(retryDeleted.json.error.message, /SOURCE_ASSET_DELETED/);
    assert.equal((await balanceOf(OWNER_A)).balance, balAfterSecondFail, "blocked deleted-asset retry reserves 0 credits");

    // ---- 9. Pagination >200 records + real PG17 close/reconnect persistence + 30-day retention -----
    // Seed 205 historical terminal jobs for OTHER_A in PostgreSQL to verify >200 cursor pagination
    await grant(OTHER_A, 210, "b09-grant-other-bulk");
    for (let i = 1; i <= 205; i += 1) {
      const r = await submit(`b09-bulk-other-${String(i).padStart(4, "0")}`, { sourceAssetId: foreignAsset, targetAges: [10] }, TOKENS.otherA);
      assert.equal(r.status, 201);
    }

    // Close server AND close PostgresLifeTimeMachineRuntime pool, then reconnect fresh!
    server.closeAllConnections?.();
    server.close();
    await once(server, "close");
    await runtime.close();
    runtime = await connectRuntime("ltm-b09-pg17-restarted");
    base = await startServer();

    // Cross-device list for OWNER_A still finds OWNER_A's jobs even with >205 total rows in tenantA!
    const listed = (await api("/v1/generation/jobs")).json.data.jobs;
    assert.ok(listed.some((j) => j.id === job1.id), "cursor pagination must recover owner jobs past 200 tenant rows");
    assert.ok(listed.every((j) => j.traceId === undefined));

    // Advance +2 hours: expire-due times out all 205 stalled OTHER_A jobs + burst job across multiple pages!
    nowMs += 2 * 3600_000;
    const sweep1 = await api("/v1/generation/jobs/expire-due", {
      method: "POST",
      token: TOKENS.worker,
      idem: "sweep-timeout-all-pages",
      body: {},
    });
    assert.equal(sweep1.status, 200, JSON.stringify(sweep1.json));
    assert.ok(sweep1.json.data.timedOut.length >= 205, `expected >=205 timedOut across cursor pages, got ${sweep1.json.data.timedOut.length}`);
    assert.equal((await balanceOf(OTHER_A)).balance, 210, "all 205 timed-out jobs across >200 pages released their credits");

    // Advance +31 days: expire-due transitions terminal ready/failed/partial jobs into 'expired'
    nowMs += 31 * 24 * 3600_000;
    const sweep2 = await api("/v1/generation/jobs/expire-due", {
      method: "POST",
      token: TOKENS.worker,
      idem: "sweep-retention-31d",
      body: {},
    });
    assert.equal(sweep2.status, 200, JSON.stringify(sweep2.json));
    assert.ok(sweep2.json.data.expired.includes(job1.id), "ready job expires at 30-day retention horizon");
    const expiredView = (await api(`/v1/generation/jobs/${job1.id}`)).json.data.job;
    assert.equal(expiredView.state, "expired");

    const finalLedger = await balanceOf(OWNER_A);
    assert.equal(finalLedger.integrity.valid, true);
    assert.equal(finalLedger.integrity.computedBalance, finalLedger.balance);
  },
);
