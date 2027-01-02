import type { Pool, PoolClient } from "pg";
import {
  B36DomainError,
  evaluateB36GiftPurchase,
  evaluateB36RecipientClaim,
  type B36Occasion,
} from "./b36-gift-memorial-retail-engine.js";

const B36_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b36_gift_orders (
  tenant_id TEXT NOT NULL,
  gift_order_id TEXT NOT NULL,
  giver_actor_id TEXT NOT NULL,
  occasion TEXT NOT NULL,
  state TEXT NOT NULL,
  anonymous_packaging BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, gift_order_id)
);

ALTER TABLE b36_gift_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE b36_gift_orders FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b36_gift_orders_tenant ON b36_gift_orders;
CREATE POLICY b36_gift_orders_tenant ON b36_gift_orders
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B36GiftMemorialService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B36_SCHEMA_SQL);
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

  async createUnboundGift(params: {
    tenantId: string;
    giftOrderId: string;
    giverActorId: string;
    occasion: B36Occasion;
    anonymousPackaging: boolean;
    giverUploadsThirdPartyOrExPartnerPhoto: boolean;
    recipientEmailOptInMarketingByDefault: boolean;
  }) {
    const checked = evaluateB36GiftPurchase(params);
    await this.withTenantTx(params.tenantId, async (client) => {
      await client.query(
        `INSERT INTO b36_gift_orders (tenant_id, gift_order_id, giver_actor_id, occasion, state, anonymous_packaging, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,NOW())`,
        [params.tenantId, params.giftOrderId, params.giverActorId, params.occasion, checked.state, params.anonymousPackaging],
      );
    });
    return checked;
  }

  async claimOrDeclineGift(params: {
    tenantId: string;
    giftOrderId: string;
    decision: "accept" | "decline";
    participantConsented: boolean;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT state FROM b36_gift_orders WHERE tenant_id = $1 AND gift_order_id = $2 FOR UPDATE`,
        [params.tenantId, params.giftOrderId],
      );
      if (existing.rowCount === 0) {
        throw new B36DomainError("B36_GIFT_NOT_FOUND", "Gift order not found.", 404);
      }
      const res = evaluateB36RecipientClaim({
        decision: params.decision,
        participantConsented: params.participantConsented,
      });
      await client.query(
        `UPDATE b36_gift_orders SET state = $3, updated_at = NOW() WHERE tenant_id = $1 AND gift_order_id = $2`,
        [params.tenantId, params.giftOrderId, res.nextState],
      );
      return res;
    });
  }

  async getGiftOrder(tenantId: string, giftOrderId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT gift_order_id, occasion, state, anonymous_packaging FROM b36_gift_orders WHERE tenant_id = $1 AND gift_order_id = $2`,
        [tenantId, giftOrderId],
      );
      return res.rowCount === 0 ? null : res.rows[0];
    });
  }
}
