import type { Pool, PoolClient } from "pg";
import {
  evaluateB119TenantOverride,
  validateB119SecretAndEnvBinding,
  type B119Env,
} from "./b119-config-secrets-governance-engine.js";

const B119_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b119_tenant_configs (
  tenant_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  target_env TEXT NOT NULL,
  overrides_json JSONB NOT NULL,
  secret_refs_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, version)
);

ALTER TABLE b119_tenant_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE b119_tenant_configs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b119_tenant_configs_tenant ON b119_tenant_configs;
CREATE POLICY b119_tenant_configs_tenant ON b119_tenant_configs
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B119ConfigGovernanceService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B119_SCHEMA_SQL);
  }

  private async withTenantTx<T>(tenantId: string, fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const res = await fn(client);
      await client.query("COMMIT");
      return res;
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async publishTenantConfig(params: {
    tenantId: string;
    targetEnv: B119Env;
    overrides: Record<string, unknown>;
    secretReferences: string[];
  }) {
    const validatedOverrides = evaluateB119TenantOverride(params.overrides);
    validateB119SecretAndEnvBinding({
      targetEnv: params.targetEnv,
      secretReferences: params.secretReferences,
      containsPlaintextSecretInRepoOrLogs: false,
    });
    return this.withTenantTx(params.tenantId, async (client) => {
      const vRes = await client.query(
        `SELECT COALESCE(MAX(version), 0) AS max_v FROM b119_tenant_configs WHERE tenant_id = $1`,
        [params.tenantId],
      );
      const nextVersion = Number(vRes.rows[0].max_v) + 1;
      await client.query(
        `INSERT INTO b119_tenant_configs (tenant_id, version, target_env, overrides_json, secret_refs_json, updated_at)
         VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,NOW())`,
        [
          params.tenantId,
          nextVersion,
          params.targetEnv,
          JSON.stringify(validatedOverrides.approvedOverrides),
          JSON.stringify(params.secretReferences),
        ],
      );
      return { tenantId: params.tenantId, version: nextVersion };
    });
  }

  async getLatestTenantConfig(tenantId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT version, target_env, overrides_json, secret_refs_json
         FROM b119_tenant_configs WHERE tenant_id = $1 ORDER BY version DESC LIMIT 1`,
        [tenantId],
      );
      return res.rowCount === 0 ? null : res.rows[0];
    });
  }
}
