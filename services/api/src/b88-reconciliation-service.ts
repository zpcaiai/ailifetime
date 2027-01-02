import type { Pool, PoolClient } from "pg";
import {
  B88DomainError,
  assertB88NoSilentWriteOff,
  matchB88Transactions,
  validateB88StatementImport,
  type B88LedgerRow,
  type B88ReconciliationCase,
  type B88StatementImportInput,
} from "./b88-reconciliation-engine.js";

const B88_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b88_statements (
  tenant_id TEXT NOT NULL,
  statement_id TEXT NOT NULL,
  source TEXT NOT NULL,
  file_hash TEXT NOT NULL,
  row_count INTEGER NOT NULL,
  rows_json JSONB NOT NULL,
  imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, statement_id),
  UNIQUE (tenant_id, file_hash)
);

CREATE TABLE IF NOT EXISTS b88_reconciliation_cases (
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  variance_type TEXT NOT NULL,
  statement_row_id TEXT,
  ledger_id TEXT,
  currency TEXT NOT NULL,
  delta_minor INTEGER NOT NULL,
  requires_manual_review BOOLEAN NOT NULL,
  resolved BOOLEAN NOT NULL DEFAULT FALSE,
  resolution_note TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, case_id)
);

ALTER TABLE b88_statements ENABLE ROW LEVEL SECURITY;
ALTER TABLE b88_statements FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b88_statements_tenant ON b88_statements;
CREATE POLICY b88_statements_tenant ON b88_statements
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b88_reconciliation_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE b88_reconciliation_cases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b88_reconciliation_cases_tenant ON b88_reconciliation_cases;
CREATE POLICY b88_reconciliation_cases_tenant ON b88_reconciliation_cases
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B88ReconciliationService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B88_SCHEMA_SQL);
  }

  private async withTenantTx<T>(tenantId: string, fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async importStatement(input: B88StatementImportInput) {
    return this.withTenantTx(input.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT statement_id, file_hash FROM b88_statements WHERE tenant_id = $1`,
        [input.tenantId],
      );
      const validated = validateB88StatementImport({
        ...input,
        existingStatementIds: existing.rows.map((r) => String(r.statement_id)),
        existingFileHashes: existing.rows.map((r) => String(r.file_hash)),
      });
      await client.query(
        `INSERT INTO b88_statements (tenant_id, statement_id, source, file_hash, row_count, rows_json, imported_at)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,NOW())`,
        [input.tenantId, input.statementId, input.source, validated.fileHash, validated.rowCount, JSON.stringify(input.rows)],
      );
      return { statementId: input.statementId, fileHash: validated.fileHash, rowCount: validated.rowCount };
    });
  }

  async reconcileStatement(tenantId: string, statementId: string, ledgerRows: B88LedgerRow[]) {
    return this.withTenantTx(tenantId, async (client) => {
      const stmt = await client.query(
        `SELECT rows_json FROM b88_statements WHERE tenant_id = $1 AND statement_id = $2`,
        [tenantId, statementId],
      );
      if (stmt.rowCount === 0) {
        throw new B88DomainError("B88_STATEMENT_NOT_FOUND", "Statement not found.", 404);
      }
      const rows = stmt.rows[0].rows_json;
      const result = matchB88Transactions(rows, ledgerRows);
      for (const c of result.cases) {
        await client.query(
          `INSERT INTO b88_reconciliation_cases
             (tenant_id, case_id, variance_type, statement_row_id, ledger_id, currency, delta_minor, requires_manual_review, resolved, resolution_note, updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NOW())
           ON CONFLICT (tenant_id, case_id) DO NOTHING`,
          [
            tenantId,
            c.caseId,
            c.varianceType,
            c.statementRowId,
            c.ledgerId,
            c.currency,
            c.deltaMinor,
            c.requiresManualReview,
            c.resolved,
            c.resolutionNote ?? null,
          ],
        );
      }
      return result;
    });
  }

  async resolveCase(tenantId: string, caseId: string, resolutionNote: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT case_id, variance_type, statement_row_id, ledger_id, currency, delta_minor, requires_manual_review
         FROM b88_reconciliation_cases WHERE tenant_id = $1 AND case_id = $2 FOR UPDATE`,
        [tenantId, caseId],
      );
      if (res.rowCount === 0) {
        throw new B88DomainError("B88_CASE_NOT_FOUND", "Reconciliation case not found.", 404);
      }
      const row = res.rows[0];
      const candidate: B88ReconciliationCase = {
        caseId: String(row.case_id),
        varianceType: row.variance_type,
        statementRowId: row.statement_row_id,
        ledgerId: row.ledger_id,
        currency: String(row.currency),
        deltaMinor: Number(row.delta_minor),
        requiresManualReview: Boolean(row.requires_manual_review),
        resolved: true,
        resolutionNote: resolutionNote.trim(),
      };
      assertB88NoSilentWriteOff([candidate]);
      await client.query(
        `UPDATE b88_reconciliation_cases SET resolved = TRUE, resolution_note = $3, updated_at = NOW()
         WHERE tenant_id = $1 AND case_id = $2`,
        [tenantId, caseId, resolutionNote.trim()],
      );
      return candidate;
    });
  }

  async getStatement(tenantId: string, statementId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT statement_id, source, file_hash, row_count FROM b88_statements WHERE tenant_id = $1 AND statement_id = $2`,
        [tenantId, statementId],
      );
      return res.rowCount === 0 ? null : res.rows[0];
    });
  }
}
