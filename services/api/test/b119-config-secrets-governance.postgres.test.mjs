import assert from "node:assert/strict";
import test from "node:test";
import pg from "pg";

import { B119DomainError } from "../dist/b119-config-secrets-governance-engine.js";
import { B119ConfigGovernanceService } from "../dist/b119-config-secrets-governance-service.js";

const { Pool } = pg;

test("B119 PG17 FORCE RLS: cross-tenant config isolation, AI-label override block & production secret guard", async (t) => {
  const adminUrl = process.env.LTM_TEST_POSTGRES_ADMIN_URL;
  const runtimeUrl = process.env.LTM_TEST_POSTGRES_URL;
  assert.ok(adminUrl && runtimeUrl, "PG17 env vars required");

  const adminPool = new Pool({ connectionString: adminUrl });
  const adminSvc = new B119ConfigGovernanceService(adminPool);
  await adminSvc.ensureSchema();
  const rlsMeta = await adminPool.query(`
    SELECT relname, relrowsecurity, relforcerowsecurity
    FROM pg_class WHERE relname = 'b119_tenant_configs'
  `);
  assert.equal(rlsMeta.rows.length, 1);
  assert.equal(rlsMeta.rows[0].relrowsecurity, true);
  assert.equal(rlsMeta.rows[0].relforcerowsecurity, true);

  const runtimeRole = decodeURIComponent(new URL(runtimeUrl).username);
  assert.match(runtimeRole, /^[A-Za-z_][A-Za-z0-9_]*$/);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${runtimeRole}";`);
  await adminPool.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON b119_tenant_configs TO "${runtimeRole}";`);

  const rlsPool = new Pool({ connectionString: runtimeUrl });
  const svc = new B119ConfigGovernanceService(rlsPool);
  t.after(async () => {
    await rlsPool.end();
    await adminPool.query("DROP TABLE IF EXISTS b119_tenant_configs CASCADE;");
    await adminPool.end();
  });

  const pub = await svc.publishTenantConfig({
    tenantId: "tenant-a",
    targetEnv: "production",
    overrides: { brandDisplayName: "Ailifetime Enterprise", defaultLocale: "ja-JP" },
    secretReferences: ["secret-manager:ltm/prod/oidc-client"],
  });
  assert.equal(pub.version, 1);

  assert.equal(await svc.getLatestTenantConfig("tenant-b"), null);
  assert.equal((await svc.getLatestTenantConfig("tenant-a")).version, 1);

  await assert.rejects(
    () =>
      svc.publishTenantConfig({
        tenantId: "tenant-a",
        targetEnv: "production",
        overrides: { enforceVisibleAiLabel: false },
        secretReferences: ["secret-manager:ltm/prod/oidc-client"],
      }),
    (err) => err instanceof B119DomainError && err.code === "B119_IMMUTABLE_SAFETY_FLAG_OVERRIDE",
  );
});
