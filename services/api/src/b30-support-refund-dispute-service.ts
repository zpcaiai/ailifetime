import type { Pool, PoolClient } from "pg";
import {
  B30DomainError,
  evaluateB30SupportRemedy,
  issueB30MediaUnlockGrant,
  type B30IssueType,
  type B30RemedyAction,
} from "./b30-support-refund-dispute-engine.js";

const B30_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b30_support_cases (
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  customer_actor_id TEXT NOT NULL,
  assigned_agent_id TEXT NOT NULL,
  issue_type TEXT NOT NULL,
  status TEXT NOT NULL,
  remedies_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, case_id)
);

CREATE TABLE IF NOT EXISTS b30_support_audits (
  tenant_id TEXT NOT NULL,
  audit_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  action TEXT NOT NULL,
  watermark TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, audit_id)
);

ALTER TABLE b30_support_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE b30_support_cases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b30_support_cases_tenant ON b30_support_cases;
CREATE POLICY b30_support_cases_tenant ON b30_support_cases
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b30_support_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE b30_support_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b30_support_audits_tenant ON b30_support_audits;
CREATE POLICY b30_support_audits_tenant ON b30_support_audits
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B30SupportRefundDisputeService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B30_SCHEMA_SQL);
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

  async openCase(params: {
    tenantId: string;
    caseId: string;
    customerActorId: string;
    assignedAgentId: string;
    issueType: B30IssueType;
  }) {
    await this.withTenantTx(params.tenantId, async (client) => {
      await client.query(
        `INSERT INTO b30_support_cases (tenant_id, case_id, customer_actor_id, assigned_agent_id, issue_type, status, updated_at)
         VALUES ($1,$2,$3,$4,$5,'open',NOW())`,
        [params.tenantId, params.caseId, params.customerActorId, params.assignedAgentId, params.issueType],
      );
    });
    return { caseId: params.caseId, status: "open" };
  }

  async applyRemedy(params: {
    tenantId: string;
    caseId: string;
    auditId: string;
    requestedActions: B30RemedyAction[];
    amountMinor: number;
    proposerActorId: string;
    secondApproverActorId?: string | null;
    b04ConsentActive: boolean;
    b17SafetyPassed: boolean;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT issue_type FROM b30_support_cases WHERE tenant_id = $1 AND case_id = $2 FOR UPDATE`,
        [params.tenantId, params.caseId],
      );
      if (existing.rowCount === 0) {
        throw new B30DomainError("B30_CASE_NOT_FOUND", "Support case not found.", 404);
      }
      const res = evaluateB30SupportRemedy({
        issueType: existing.rows[0].issue_type,
        requestedActions: params.requestedActions,
        amountMinor: params.amountMinor,
        proposerActorId: params.proposerActorId,
        secondApproverActorId: params.secondApproverActorId ?? null,
        b04ConsentActive: params.b04ConsentActive,
        b17SafetyPassed: params.b17SafetyPassed,
      });
      await client.query(
        `UPDATE b30_support_cases SET status = 'remedied', remedies_json = $3::jsonb, updated_at = NOW()
         WHERE tenant_id = $1 AND case_id = $2`,
        [params.tenantId, params.caseId, JSON.stringify(res.approvedActions)],
      );
      await client.query(
        `INSERT INTO b30_support_audits (tenant_id, audit_id, case_id, agent_id, action)
         VALUES ($1,$2,$3,$4,$5)`,
        [params.tenantId, params.auditId, params.caseId, params.proposerActorId, `remedy:${res.approvedActions.join(",")}`],
      );
      return res;
    });
  }

  async unlockMediaWithAudit(params: {
    tenantId: string;
    caseId: string;
    auditId: string;
    requestingAgentId: string;
    reason: string;
    customerRequestedSupport: boolean;
    isVipOrCelebrityAccount: boolean;
    nowMs: number;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT assigned_agent_id FROM b30_support_cases WHERE tenant_id = $1 AND case_id = $2`,
        [params.tenantId, params.caseId],
      );
      if (existing.rowCount === 0) {
        throw new B30DomainError("B30_CASE_NOT_FOUND", "Support case not found.", 404);
      }
      const grant = issueB30MediaUnlockGrant({
        caseId: params.caseId,
        assignedAgentId: String(existing.rows[0].assigned_agent_id),
        requestingAgentId: params.requestingAgentId,
        reason: params.reason,
        customerRequestedSupport: params.customerRequestedSupport,
        isVipOrCelebrityAccount: params.isVipOrCelebrityAccount,
        nowMs: params.nowMs,
      });
      await client.query(
        `INSERT INTO b30_support_audits (tenant_id, audit_id, case_id, agent_id, action, watermark)
         VALUES ($1,$2,$3,$4,$5,$6)`,
        [params.tenantId, params.auditId, params.caseId, params.requestingAgentId, grant.auditAction, grant.watermark],
      );
      return grant;
    });
  }

  async getCase(tenantId: string, caseId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT case_id, status, remedies_json FROM b30_support_cases WHERE tenant_id = $1 AND case_id = $2`,
        [tenantId, caseId],
      );
      return res.rowCount === 0 ? null : res.rows[0];
    });
  }
}
