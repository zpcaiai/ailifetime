import type { Pool, PoolClient } from "pg";
import {
  B92DomainError,
  transitionB92PayoutState,
  verifyB92PayoutBankAccount,
  type B92PayoutState,
} from "./b92-partner-payout-engine.js";

const B92_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b92_payout_statements (
  tenant_id TEXT NOT NULL,
  statement_id TEXT NOT NULL,
  partner_id TEXT NOT NULL,
  state TEXT NOT NULL,
  net_payable_minor INTEGER NOT NULL,
  account_digest_sha256 TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, statement_id)
);

CREATE TABLE IF NOT EXISTS b92_payout_executions (
  tenant_id TEXT NOT NULL,
  statement_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  paid_amount_minor INTEGER NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, statement_id),
  UNIQUE (tenant_id, idempotency_key)
);

ALTER TABLE b92_payout_statements ENABLE ROW LEVEL SECURITY;
ALTER TABLE b92_payout_statements FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b92_payout_statements_tenant ON b92_payout_statements;
CREATE POLICY b92_payout_statements_tenant ON b92_payout_statements
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b92_payout_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE b92_payout_executions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b92_payout_executions_tenant ON b92_payout_executions;
CREATE POLICY b92_payout_executions_tenant ON b92_payout_executions
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B92PartnerPayoutService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B92_SCHEMA_SQL);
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

  async createApprovedStatement(params: {
    tenantId: string;
    statementId: string;
    partnerId: string;
    netPayableMinor: number;
    accountDigestSha256: string;
  }) {
    await this.withTenantTx(params.tenantId, async (client) => {
      await client.query(
        `INSERT INTO b92_payout_statements (tenant_id, statement_id, partner_id, state, net_payable_minor, account_digest_sha256, updated_at)
         VALUES ($1,$2,$3,'approved',$4,$5,NOW())`,
        [params.tenantId, params.statementId, params.partnerId, params.netPayableMinor, params.accountDigestSha256],
      );
    });
  }

  async executePayout(params: {
    tenantId: string;
    statementId: string;
    idempotencyKey: string;
    proposerActorId: string;
    secondApproverActorId: string;
    suppliedAccountDigestSha256: string;
    accountVerified: boolean;
    changedAtMs: number;
    coolingOffDurationMs: number;
    nowMs: number;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const stmtRes = await client.query(
        `SELECT state, net_payable_minor, account_digest_sha256 FROM b92_payout_statements
         WHERE tenant_id = $1 AND statement_id = $2 FOR UPDATE`,
        [params.tenantId, params.statementId],
      );
      if (stmtRes.rowCount === 0) {
        throw new B92DomainError("B92_STATEMENT_NOT_FOUND", "Payout statement not found.", 404);
      }
      const stmt = stmtRes.rows[0];
      const execRes = await client.query(
        `SELECT idempotency_key FROM b92_payout_executions WHERE tenant_id = $1 AND statement_id = $2`,
        [params.tenantId, params.statementId],
      );
      if (execRes.rowCount && execRes.rowCount > 0 && String(execRes.rows[0].idempotency_key) === params.idempotencyKey) {
        return { statementId: params.statementId, replayed: true };
      }

      verifyB92PayoutBankAccount({
        accountVerified: params.accountVerified,
        expectedAccountDigestSha256: String(stmt.account_digest_sha256),
        actualAccountDigestSha256: params.suppliedAccountDigestSha256,
        changedAtMs: params.changedAtMs,
        coolingOffDurationMs: params.coolingOffDurationMs,
        nowMs: params.nowMs,
      });

      const tr = transitionB92PayoutState({
        currentState: stmt.state as B92PayoutState,
        targetState: "paid",
        actorRole: "finance_operator",
        proposerActorId: params.proposerActorId,
        secondApproverActorId: params.secondApproverActorId,
        alreadyPaidExecutionExists: Boolean(execRes.rowCount && execRes.rowCount > 0),
      });

      await client.query(
        `INSERT INTO b92_payout_executions (tenant_id, statement_id, idempotency_key, paid_amount_minor)
         VALUES ($1,$2,$3,$4)`,
        [params.tenantId, params.statementId, params.idempotencyKey, Number(stmt.net_payable_minor)],
      );
      await client.query(
        `UPDATE b92_payout_statements SET state = $3, updated_at = NOW() WHERE tenant_id = $1 AND statement_id = $2`,
        [params.tenantId, params.statementId, tr.nextState],
      );
      return { statementId: params.statementId, replayed: false, state: tr.nextState };
    });
  }

  async getStatement(tenantId: string, statementId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT statement_id, state, net_payable_minor FROM b92_payout_statements WHERE tenant_id = $1 AND statement_id = $2`,
        [tenantId, statementId],
      );
      return res.rowCount === 0 ? null : res.rows[0];
    });
  }
}
