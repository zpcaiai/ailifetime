import type { Pool, PoolClient } from "pg";
import {
  B73DomainError,
  evaluateB73RealtimeSendEligibility,
  mergeB73AccountPreferences,
  type B73Channel,
  type B73PreferenceSnapshot,
  type B73Purpose,
} from "./b73-notification-preferences-engine.js";

const B73_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b73_notification_preferences (
  tenant_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  preferences_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, actor_id)
);

ALTER TABLE b73_notification_preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE b73_notification_preferences FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b73_notification_preferences_tenant ON b73_notification_preferences;
CREATE POLICY b73_notification_preferences_tenant ON b73_notification_preferences
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B73NotificationPreferenceService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B73_SCHEMA_SQL);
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

  async savePreferences(tenantId: string, actorId: string, preferences: B73PreferenceSnapshot) {
    await this.withTenantTx(tenantId, async (client) => {
      await client.query(
        `INSERT INTO b73_notification_preferences (tenant_id, actor_id, version, preferences_json, updated_at)
         VALUES ($1,$2,1,$3::jsonb,NOW())
         ON CONFLICT (tenant_id, actor_id) DO UPDATE
           SET version = b73_notification_preferences.version + 1,
               preferences_json = EXCLUDED.preferences_json,
               updated_at = NOW()`,
        [tenantId, actorId, JSON.stringify(preferences)],
      );
    });
  }

  async mergeAccounts(tenantId: string, primaryActorId: string, secondaryActorId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const pRes = await client.query(
        `SELECT preferences_json FROM b73_notification_preferences WHERE tenant_id = $1 AND actor_id = $2 FOR UPDATE`,
        [tenantId, primaryActorId],
      );
      const sRes = await client.query(
        `SELECT preferences_json FROM b73_notification_preferences WHERE tenant_id = $1 AND actor_id = $2 FOR UPDATE`,
        [tenantId, secondaryActorId],
      );
      if (pRes.rowCount === 0 || sRes.rowCount === 0) {
        throw new B73DomainError("B73_PREFERENCES_NOT_FOUND", "Preference record not found.", 404);
      }
      const merged = mergeB73AccountPreferences(pRes.rows[0].preferences_json, sRes.rows[0].preferences_json);
      await client.query(
        `UPDATE b73_notification_preferences SET version = version + 1, preferences_json = $3::jsonb, updated_at = NOW()
         WHERE tenant_id = $1 AND actor_id = $2`,
        [tenantId, primaryActorId, JSON.stringify(merged)],
      );
      await client.query(
        `UPDATE b73_notification_preferences
         SET version = version + 1,
             preferences_json = jsonb_set(preferences_json, '{contactIsolatedOrDeleted}', 'true'::jsonb),
             updated_at = NOW()
         WHERE tenant_id = $1 AND actor_id = $2`,
        [tenantId, secondaryActorId],
      );
      return merged;
    });
  }

  async checkSendEligibility(params: {
    tenantId: string;
    actorId: string;
    purpose: B73Purpose;
    channel: B73Channel;
    utcTimestampMs: number;
    recipientUtcOffsetMinutes: number;
    partnerAttemptsOverride?: boolean;
    embedsMarketingCopy?: boolean;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const res = await client.query(
        `SELECT preferences_json FROM b73_notification_preferences WHERE tenant_id = $1 AND actor_id = $2`,
        [params.tenantId, params.actorId],
      );
      if (res.rowCount === 0) {
        throw new B73DomainError("B73_PREFERENCES_NOT_FOUND", "Preference record not found.", 404);
      }
      return evaluateB73RealtimeSendEligibility({
        purpose: params.purpose,
        channel: params.channel,
        utcTimestampMs: params.utcTimestampMs,
        recipientUtcOffsetMinutes: params.recipientUtcOffsetMinutes,
        partnerAttemptsOverride: Boolean(params.partnerAttemptsOverride),
        embedsMarketingCopy: Boolean(params.embedsMarketingCopy),
        preferences: res.rows[0].preferences_json,
      });
    });
  }
}
