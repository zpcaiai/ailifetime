import type { Pool, PoolClient } from "pg";
import {
  B90DomainError,
  applyB90RefundOrModification,
  recognizeB90MilestoneRevenue,
  type B90ScheduleEntry,
} from "./b90-revenue-recognition-engine.js";

const B90_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b90_revrec_schedules (
  tenant_id TEXT NOT NULL,
  contract_id TEXT NOT NULL,
  entries_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, contract_id)
);

CREATE TABLE IF NOT EXISTS b90_gift_redemptions (
  tenant_id TEXT NOT NULL,
  gift_code TEXT NOT NULL,
  redeemed_by_actor_id TEXT NOT NULL,
  amount_minor INTEGER NOT NULL,
  redeemed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, gift_code)
);

ALTER TABLE b90_revrec_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE b90_revrec_schedules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b90_revrec_schedules_tenant ON b90_revrec_schedules;
CREATE POLICY b90_revrec_schedules_tenant ON b90_revrec_schedules
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b90_gift_redemptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE b90_gift_redemptions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b90_gift_redemptions_tenant ON b90_gift_redemptions;
CREATE POLICY b90_gift_redemptions_tenant ON b90_gift_redemptions
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B90RevenueRecognitionService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B90_SCHEMA_SQL);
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

  async createDeferredContract(tenantId: string, contractId: string, totalDeferredMinor: number) {
    const init: B90ScheduleEntry[] = [
      {
        version: 1,
        eventKind: "initial_deferral",
        deferredDeltaMinor: totalDeferredMinor,
        recognizedDeltaMinor: 0,
        note: "Initial deferred obligation",
      },
    ];
    await this.withTenantTx(tenantId, async (client) => {
      await client.query(
        `INSERT INTO b90_revrec_schedules (tenant_id, contract_id, entries_json, updated_at)
         VALUES ($1,$2,$3::jsonb,NOW())`,
        [tenantId, contractId, JSON.stringify(init)],
      );
    });
    return init;
  }

  async recognizeMilestone(tenantId: string, contractId: string, amountMinor: number) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT entries_json FROM b90_revrec_schedules WHERE tenant_id = $1 AND contract_id = $2 FOR UPDATE`,
        [tenantId, contractId],
      );
      if (res.rowCount === 0) {
        throw new B90DomainError("B90_CONTRACT_NOT_FOUND", "Contract schedule not found.", 404);
      }
      const entries: B90ScheduleEntry[] = res.rows[0].entries_json;
      const deferredBalanceMinor = entries.reduce((s, e) => s + e.deferredDeltaMinor, 0);
      const next = recognizeB90MilestoneRevenue({
        cashCollectedOnlyWithoutMilestone: false,
        verifiedMilestoneReached: true,
        deferredBalanceMinor,
        recognizeAmountMinor: amountMinor,
        currentVersion: entries.length,
      });
      const updated = [...entries, next];
      await client.query(
        `UPDATE b90_revrec_schedules SET entries_json = $3::jsonb, updated_at = NOW() WHERE tenant_id = $1 AND contract_id = $2`,
        [tenantId, contractId, JSON.stringify(updated)],
      );
      return updated;
    });
  }

  async recordRefundReversal(tenantId: string, contractId: string, amountMinor: number, reverseRecognizedMinor: number) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT entries_json FROM b90_revrec_schedules WHERE tenant_id = $1 AND contract_id = $2 FOR UPDATE`,
        [tenantId, contractId],
      );
      if (res.rowCount === 0) {
        throw new B90DomainError("B90_CONTRACT_NOT_FOUND", "Contract schedule not found.", 404);
      }
      const updated = applyB90RefundOrModification({
        priorEntries: res.rows[0].entries_json,
        action: "refund",
        amountMinor,
        reverseRecognizedMinor,
      });
      await client.query(
        `UPDATE b90_revrec_schedules SET entries_json = $3::jsonb, updated_at = NOW() WHERE tenant_id = $1 AND contract_id = $2`,
        [tenantId, contractId, JSON.stringify(updated)],
      );
      return updated;
    });
  }

  async consumeGiftCodeOnce(tenantId: string, giftCode: string, actorId: string, amountMinor: number) {
    return this.withTenantTx(tenantId, async (client) => {
      const existing = await client.query(
        `SELECT gift_code FROM b90_gift_redemptions WHERE tenant_id = $1 AND gift_code = $2 FOR UPDATE`,
        [tenantId, giftCode],
      );
      if (existing.rowCount && existing.rowCount > 0) {
        throw new B90DomainError("B90_DUPLICATE_GIFT_CONSUMPTION", "Gift code already consumed.", 409);
      }
      await client.query(
        `INSERT INTO b90_gift_redemptions (tenant_id, gift_code, redeemed_by_actor_id, amount_minor)
         VALUES ($1,$2,$3,$4)`,
        [tenantId, giftCode, actorId, amountMinor],
      );
      return { giftCode, consumed: true };
    });
  }

  async getSchedule(tenantId: string, contractId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT entries_json FROM b90_revrec_schedules WHERE tenant_id = $1 AND contract_id = $2`,
        [tenantId, contractId],
      );
      return res.rowCount === 0 ? null : res.rows[0].entries_json;
    });
  }
}
