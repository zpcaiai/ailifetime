import type { Pool, PoolClient } from "pg";
import {
  B39DomainError,
  evaluateB39AbuseRisk,
  evaluateB39ReferralLanding,
  evaluateB39RewardLedgerEntry,
  evaluateB39UgcShowcase,
  signB39ReferralToken,
  validateB39AffiliateCreative,
  type B39AbuseCheckInput,
  type B39AffiliateCreativeInput,
  type B39RewardLedgerInput,
  type B39UgcShowcaseInput,
} from "./b39-referral-affiliate-ugc-engine.js";

const B39_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b39_referrals (
  tenant_id TEXT NOT NULL,
  referral_id TEXT NOT NULL,
  referrer_actor_id TEXT NOT NULL,
  revoked BOOLEAN NOT NULL DEFAULT FALSE,
  expires_at_ms BIGINT NOT NULL,
  work_authorized BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, referral_id)
);

CREATE TABLE IF NOT EXISTS b39_reward_ledger (
  tenant_id TEXT NOT NULL,
  entry_id TEXT NOT NULL,
  reward_id TEXT NOT NULL,
  order_id TEXT NOT NULL,
  action TEXT NOT NULL,
  delta_cents INTEGER NOT NULL,
  reason_codes_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, entry_id)
);

ALTER TABLE b39_referrals ENABLE ROW LEVEL SECURITY;
ALTER TABLE b39_referrals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b39_referrals_tenant ON b39_referrals;
CREATE POLICY b39_referrals_tenant ON b39_referrals
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b39_reward_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE b39_reward_ledger FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b39_reward_ledger_tenant ON b39_reward_ledger;
CREATE POLICY b39_reward_ledger_tenant ON b39_reward_ledger
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B39ReferralAffiliateUgcService {
  private readonly pool: Pool;
  private readonly referralSecret: string;

  constructor(pool: Pool, referralSecret: string) {
    if (!referralSecret) {
      throw new B39DomainError("B39_CONFIG_INVALID", "referralSecret is required.", 500);
    }
    this.pool = pool;
    this.referralSecret = referralSecret;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B39_SCHEMA_SQL);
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

  async createReferral(params: {
    tenantId: string;
    referralId: string;
    referrerActorId: string;
    expiresAtMs: number;
    workAuthorized: boolean;
  }) {
    const tokenHex = signB39ReferralToken({
      referralId: params.referralId,
      tenantId: params.tenantId,
      referrerActorId: params.referrerActorId,
      expiresAtMs: params.expiresAtMs,
      secret: this.referralSecret,
    });
    await this.withTenantTx(params.tenantId, async (client) => {
      await client.query(
        `INSERT INTO b39_referrals (tenant_id, referral_id, referrer_actor_id, revoked, expires_at_ms, work_authorized, updated_at)
         VALUES ($1,$2,$3,FALSE,$4,$5,NOW())`,
        [params.tenantId, params.referralId, params.referrerActorId, params.expiresAtMs, params.workAuthorized],
      );
    });
    return { referralId: params.referralId, tokenHex };
  }

  async resolveLanding(params: {
    tenantId: string;
    referralId: string;
    tokenHex: string;
    includeReferrerWork: boolean;
    nowMs: number;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const res = await client.query(
        `SELECT referrer_actor_id, revoked, expires_at_ms, work_authorized FROM b39_referrals WHERE tenant_id = $1 AND referral_id = $2`,
        [params.tenantId, params.referralId],
      );
      if (res.rowCount === 0) {
        throw new B39DomainError("B39_REFERRAL_NOT_FOUND", "Referral not found.", 404);
      }
      const row = res.rows[0];
      return evaluateB39ReferralLanding(
        {
          referralId: params.referralId,
          tenantId: params.tenantId,
          referrerActorId: String(row.referrer_actor_id),
          revoked: Boolean(row.revoked),
          expiresAtMs: Number(row.expires_at_ms),
          nowMs: params.nowMs,
          includeReferrerWork: params.includeReferrerWork,
          referrerWorkAuthorized: Boolean(row.work_authorized),
          tokenHex: params.tokenHex,
        },
        this.referralSecret,
      );
    });
  }

  async postRewardDecision(tenantId: string, entryId: string, input: B39RewardLedgerInput) {
    const decision = evaluateB39RewardLedgerEntry(input);
    await this.withTenantTx(tenantId, async (client) => {
      await client.query(
        `INSERT INTO b39_reward_ledger (tenant_id, entry_id, reward_id, order_id, action, delta_cents, reason_codes_json)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)
         ON CONFLICT (tenant_id, entry_id) DO NOTHING`,
        [tenantId, entryId, input.rewardId, input.orderId, decision.action, decision.deltaCents, JSON.stringify(decision.reasonCodes)],
      );
    });
    return decision;
  }

  checkAffiliateCreative(input: B39AffiliateCreativeInput) {
    return validateB39AffiliateCreative(input);
  }

  checkUgcShowcase(input: B39UgcShowcaseInput) {
    return evaluateB39UgcShowcase(input);
  }

  checkAbuse(input: B39AbuseCheckInput) {
    return evaluateB39AbuseRisk(input);
  }
}
