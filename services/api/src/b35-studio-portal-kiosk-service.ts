import type { Pool, PoolClient } from "pg";
import {
  B35DomainError,
  evaluateB35KioskOperation,
  signB35CustomerApprovalToken,
  validateB35StoreMetricsSnapshot,
  validateB35StudioConfig,
  validateB35StudioSessionIntake,
  verifyB35CustomerApproval,
  type B35ApprovalAction,
  type B35KioskState,
  type B35StoreMetricsSnapshot,
  type B35StudioConfigInput,
  type B35StudioSessionInput,
} from "./b35-studio-portal-kiosk-engine.js";

const B35_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b35_studio_sessions (
  tenant_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  studio_id TEXT NOT NULL,
  customer_actor_id TEXT NOT NULL,
  photographer_actor_id TEXT NOT NULL,
  status TEXT NOT NULL,
  session_hash TEXT NOT NULL,
  participants_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, session_id)
);

CREATE TABLE IF NOT EXISTS b35_studio_configs (
  tenant_id TEXT NOT NULL,
  studio_id TEXT NOT NULL,
  config_hash TEXT NOT NULL,
  config_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, studio_id)
);

ALTER TABLE b35_studio_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE b35_studio_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b35_studio_sessions_tenant ON b35_studio_sessions;
CREATE POLICY b35_studio_sessions_tenant ON b35_studio_sessions
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b35_studio_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE b35_studio_configs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b35_studio_configs_tenant ON b35_studio_configs;
CREATE POLICY b35_studio_configs_tenant ON b35_studio_configs
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B35StudioPortalKioskService {
  private readonly pool: Pool;
  private readonly approvalSecret: string;

  constructor(pool: Pool, approvalSecret: string) {
    if (!approvalSecret) {
      throw new B35DomainError("B35_CONFIG_INVALID", "approvalSecret is required.", 500);
    }
    this.pool = pool;
    this.approvalSecret = approvalSecret;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B35_SCHEMA_SQL);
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

  async createSession(input: B35StudioSessionInput & { expiresAtMs: number }) {
    const validated = validateB35StudioSessionIntake(input);
    const tokenHex = signB35CustomerApprovalToken({
      sessionId: input.sessionId,
      tenantId: input.tenantId,
      customerActorId: input.customerActorId,
      expiresAtMs: input.expiresAtMs,
      secret: this.approvalSecret,
    });
    await this.withTenantTx(input.tenantId, async (client) => {
      await client.query(
        `INSERT INTO b35_studio_sessions (tenant_id, session_id, studio_id, customer_actor_id, photographer_actor_id, status, session_hash, participants_json, updated_at)
         VALUES ($1,$2,$3,$4,$5,'awaiting_customer_approval',$6,$7::jsonb,NOW())`,
        [
          input.tenantId,
          input.sessionId,
          input.studioId,
          input.customerActorId,
          input.photographerActorId,
          validated.sessionHash,
          JSON.stringify(input.participants),
        ],
      );
    });
    return { sessionId: input.sessionId, sessionHash: validated.sessionHash, approvalTokenHex: tokenHex };
  }

  async submitCustomerApproval(params: {
    tenantId: string;
    sessionId: string;
    actingActorId: string;
    actingRole: "customer" | "photographer" | "sales" | "studio_admin";
    action: B35ApprovalAction;
    targetParticipantId?: string | null;
    showcaseChannelScope?: string | null;
    showcaseRevocable?: boolean;
    approvalTokenHex: string;
    expectedExpiresAtMs: number;
    nowMs: number;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT customer_actor_id FROM b35_studio_sessions WHERE tenant_id = $1 AND session_id = $2 FOR UPDATE`,
        [params.tenantId, params.sessionId],
      );
      if (existing.rowCount === 0) {
        throw new B35DomainError("B35_SESSION_NOT_FOUND", "Studio session not found.", 404);
      }
      const customerActorId = String(existing.rows[0].customer_actor_id);
      const res = verifyB35CustomerApproval(
        {
          sessionId: params.sessionId,
          tenantId: params.tenantId,
          customerActorId,
          actingActorId: params.actingActorId,
          actingRole: params.actingRole,
          action: params.action,
          targetParticipantId: params.targetParticipantId ?? null,
          showcaseChannelScope: params.showcaseChannelScope ?? null,
          ...(params.showcaseRevocable === undefined ? {} : { showcaseRevocable: params.showcaseRevocable }),
          approvalTokenHex: params.approvalTokenHex,
          expectedExpiresAtMs: params.expectedExpiresAtMs,
          nowMs: params.nowMs,
        },
        this.approvalSecret,
      );
      const nextStatus = `action:${res.action}`;
      await client.query(
        `UPDATE b35_studio_sessions SET status = $3, updated_at = NOW() WHERE tenant_id = $1 AND session_id = $2`,
        [params.tenantId, params.sessionId, nextStatus],
      );
      return { ...res, status: nextStatus };
    });
  }

  async saveStudioConfig(tenantId: string, config: B35StudioConfigInput) {
    const validated = validateB35StudioConfig(config);
    await this.withTenantTx(tenantId, async (client) => {
      await client.query(
        `INSERT INTO b35_studio_configs (tenant_id, studio_id, config_hash, config_json, updated_at)
         VALUES ($1,$2,$3,$4::jsonb,NOW())
         ON CONFLICT (tenant_id, studio_id) DO UPDATE SET config_hash = EXCLUDED.config_hash, config_json = EXCLUDED.config_json, updated_at = NOW()`,
        [tenantId, config.studioId, validated.configHash, JSON.stringify(config)],
      );
    });
    return validated;
  }

  checkKiosk(state: B35KioskState, nowMs: number) {
    return evaluateB35KioskOperation(state, nowMs);
  }

  checkMetrics(snapshot: B35StoreMetricsSnapshot) {
    return validateB35StoreMetricsSnapshot(snapshot);
  }

  async getSession(tenantId: string, sessionId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT session_id, studio_id, status, session_hash FROM b35_studio_sessions WHERE tenant_id = $1 AND session_id = $2`,
        [tenantId, sessionId],
      );
      return res.rowCount === 0 ? null : res.rows[0];
    });
  }
}
