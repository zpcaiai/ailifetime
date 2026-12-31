import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import pg from "pg";

import { handleB47CicdIacRollbackRequest } from "../dist/b47-cicd-iac-rollback-api.js";
import {
  B47_REQUIRED_CI_GATES,
  sha256Hex,
  signB47ArtifactManifest,
} from "../dist/b47-cicd-iac-rollback-engine.js";
import { B47CicdIacRollbackService } from "../dist/b47-cicd-iac-rollback-service.js";

const { Pool } = pg;
const ART_SECRET = "b47-pg17-artifact-signing-secret";

test("B47 PG17 FORCE RLS + Live HTTP E2E: CI/CD gates, IaC drift, migrations, B49 cert, rollback & isolation", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required (run via run-pg-tap.py)");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B47CicdIacRollbackService(adminPool, { artifactSigningSecret: ART_SECRET });
  await adminSvc.ensureSchema();

  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class
    WHERE relname IN ('b47_release_candidates', 'b47_migration_gates', 'b47_rollout_events')
    ORDER BY relname
  `);
  assert.equal(rlsMeta.rows.length, 3);
  for (const row of rlsMeta.rows) {
    assert.equal(row.relrowsecurity, true);
    assert.equal(row.relforcerowsecurity, true);
  }
  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      b47_release_candidates,
      b47_migration_gates,
      b47_rollout_events
    TO "${runtimeRole}";
  `);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const rlsSvc = new B47CicdIacRollbackService(rlsPool, { artifactSigningSecret: ART_SECRET });

  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString("utf8");
    const path = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
    const result = await handleB47CicdIacRollbackRequest({
      method: req.method ?? "GET",
      path,
      tenantId: String(req.headers["x-tenant-id"] ?? ""),
      actorId: String(req.headers["x-actor-id"] ?? ""),
      service: rlsSvc,
      readBody: async () => (raw ? JSON.parse(raw) : {}),
    });
    const out = result ?? { status: 404, data: { code: "NOT_FOUND" }, headers: {} };
    res.writeHead(out.status, { "content-type": "application/json", ...out.headers });
    res.end(JSON.stringify(out.data));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  t.after(async () => {
    server.close();
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b47_rollout_events, b47_migration_gates, b47_release_candidates CASCADE;");
    await adminPool.end();
  });

  const reqJson = async (method, path, tenantId, body) => {
    const resp = await fetch(`${baseUrl}${path}`, {
      method,
      headers: { "content-type": "application/json", "x-tenant-id": tenantId, "x-actor-id": "ops-1" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: resp.status, data: await resp.json() };
  };

  const digest = sha256Hex("b47-live-artifact-v1");
  const baseManifest = {
    artifactId: "art-live-1",
    commitSha: "61b081db4b1a681505608ce307017d515e8da83f",
    digestSha256: digest,
    sbomSha256: sha256Hex("sbom-live-1"),
    provenanceSha256: sha256Hex("prov-live-1"),
    reproducible: true,
    b49CertificateId: null,
  };
  const manifest = { ...baseManifest, signatureHex: signB47ArtifactManifest(baseManifest, ART_SECRET) };
  const allGreen = B47_REQUIRED_CI_GATES.map((gate) => ({ gate, status: "passed", durationMs: 50 }));

  // 1. Register release candidate -> preview
  const reg = await reqJson("POST", "/v1/operations/b47/releases", "tenant-a", {
    releaseId: "rel-live-1",
    manifest,
    gates: allGreen,
    dependencies: [{ packageName: "pg", expectedSha256: sha256Hex("pg"), actualSha256: sha256Hex("pg") }],
  });
  assert.equal(reg.status, 201);
  assert.equal(reg.data.release.stage, "preview");

  // 2. Cross-tenant RLS isolation
  const cross = await reqJson("GET", "/v1/operations/b47/releases/rel-live-1", "tenant-b");
  assert.equal(cross.status, 404);

  // 3. Promote preview -> staging -> canary, then block production without B49 cert
  const healthyMetrics = {
    canaryTrafficPercent: 20,
    minCanaryTrafficPercent: 10,
    canarySampleRequests: 1000,
    minCanarySampleRequests: 500,
    errorRateBps: 10,
    maxErrorRateBps: 100,
    p95LatencyMs: 120,
    maxP95LatencyMs: 400,
    costDeltaBps: 100,
    maxCostDeltaBps: 1000,
    qualityScoreBps: 9700,
    minQualityScoreBps: 9000,
    revokedConsentIds: ["c-rev-1"],
    deletedAssetIds: ["a-del-1"],
  };

  assert.equal(
    (await reqJson("POST", "/v1/operations/b47/releases/rel-live-1/rollout", "tenant-a", {
      manifest,
      rolloutInput: { ...healthyMetrics, targetStage: "staging" },
    })).data.release.stage,
    "staging",
  );
  assert.equal(
    (await reqJson("POST", "/v1/operations/b47/releases/rel-live-1/rollout", "tenant-a", {
      manifest,
      rolloutInput: { ...healthyMetrics, targetStage: "canary" },
    })).data.release.stage,
    "canary",
  );

  // Production without B49 cert -> 403
  const prodNoCert = await reqJson("POST", "/v1/operations/b47/releases/rel-live-1/rollout", "tenant-a", {
    manifest,
    rolloutInput: { ...healthyMetrics, targetStage: "production" },
  });
  assert.equal(prodNoCert.status, 403);
  assert.equal(prodNoCert.data.code, "B47_B49_CERTIFICATE_REQUIRED");

  // With B49 cert -> promote to production
  const prodUnsigned = { ...baseManifest, b49CertificateId: "b49-cert-live-1" };
  const prodManifest = { ...prodUnsigned, signatureHex: signB47ArtifactManifest(prodUnsigned, ART_SECRET) };
  const prodOk = await reqJson("POST", "/v1/operations/b47/releases/rel-live-1/rollout", "tenant-a", {
    manifest: prodManifest,
    rolloutInput: { ...healthyMetrics, targetStage: "production" },
  });
  assert.equal(prodOk.status, 200);
  assert.equal(prodOk.data.release.stage, "production");

  // Irreversible migration blocked with 422
  const badMig = await reqJson("POST", "/v1/operations/b47/migrations/check", "tenant-a", {
    migrationId: "m-drop-live",
    phase: "contract",
    backwardCompatible: false,
    reversible: false,
    backupVerified: false,
    explicitApprovalActorId: null,
    rollbackScriptPresent: false,
  });
  assert.equal(badMig.status, 422);
  assert.equal(badMig.data.allowed, false);

  // IaC drift / permanent key violation blocked with 422
  const badIac = await reqJson("POST", "/v1/operations/b47/iac/check", "tenant-a", {
    resources: [
      {
        resourceKind: "iam",
        resourceId: "ai-agent-prod",
        declaredHash: sha256Hex("a"),
        observedHash: sha256Hex("a"),
        driftChangeTicketId: null,
        aiAgentHasPermanentAdminKey: true,
      },
    ],
  });
  assert.equal(badIac.status, 422);
  assert.equal(badIac.data.compliant, false);
});
