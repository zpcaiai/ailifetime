import type { Pool, PoolClient } from "pg";
import {
  B89DomainError,
  allocateB89InvoiceNumber,
  buildB89CreditNoteAdjustment,
  validateB89TaxProfile,
  type B89DocumentType,
  type B89TaxProfileInput,
} from "./b89-invoicing-engine.js";

const B89_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b89_tax_profiles (
  tenant_id TEXT NOT NULL,
  legal_entity_id TEXT NOT NULL,
  sequence_prefix TEXT NOT NULL,
  profile_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, legal_entity_id)
);

CREATE TABLE IF NOT EXISTS b89_invoice_sequences (
  tenant_id TEXT NOT NULL,
  legal_entity_id TEXT NOT NULL,
  last_seq INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, legal_entity_id)
);

CREATE TABLE IF NOT EXISTS b89_invoice_documents (
  tenant_id TEXT NOT NULL,
  doc_id TEXT NOT NULL,
  legal_entity_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  document_type TEXT NOT NULL,
  invoice_number TEXT NOT NULL,
  status TEXT NOT NULL,
  original_doc_id TEXT,
  currency TEXT NOT NULL,
  amount_minor INTEGER NOT NULL,
  tax_minor INTEGER NOT NULL,
  reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, doc_id),
  UNIQUE (tenant_id, legal_entity_id, invoice_number),
  UNIQUE (tenant_id, idempotency_key)
);

ALTER TABLE b89_tax_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE b89_tax_profiles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b89_tax_profiles_tenant ON b89_tax_profiles;
CREATE POLICY b89_tax_profiles_tenant ON b89_tax_profiles
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b89_invoice_sequences ENABLE ROW LEVEL SECURITY;
ALTER TABLE b89_invoice_sequences FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b89_invoice_sequences_tenant ON b89_invoice_sequences;
CREATE POLICY b89_invoice_sequences_tenant ON b89_invoice_sequences
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b89_invoice_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE b89_invoice_documents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b89_invoice_documents_tenant ON b89_invoice_documents;
CREATE POLICY b89_invoice_documents_tenant ON b89_invoice_documents
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B89InvoicingService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B89_SCHEMA_SQL);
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

  async upsertTaxProfile(profile: B89TaxProfileInput) {
    const validated = validateB89TaxProfile(profile);
    await this.withTenantTx(profile.tenantId, async (client) => {
      await client.query(
        `INSERT INTO b89_tax_profiles (tenant_id, legal_entity_id, sequence_prefix, profile_json, updated_at)
         VALUES ($1,$2,$3,$4::jsonb,NOW())
         ON CONFLICT (tenant_id, legal_entity_id) DO UPDATE
           SET sequence_prefix = EXCLUDED.sequence_prefix, profile_json = EXCLUDED.profile_json, updated_at = NOW()`,
        [profile.tenantId, profile.legalEntityId, profile.sequencePrefix, JSON.stringify(profile)],
      );
      await client.query(
        `INSERT INTO b89_invoice_sequences (tenant_id, legal_entity_id, last_seq, updated_at)
         VALUES ($1,$2,0,NOW())
         ON CONFLICT (tenant_id, legal_entity_id) DO NOTHING`,
        [profile.tenantId, profile.legalEntityId],
      );
    });
    return validated;
  }

  async issueDocument(params: {
    tenantId: string;
    docId: string;
    legalEntityId: string;
    idempotencyKey: string;
    documentType: B89DocumentType;
    currency: string;
    amountMinor: number;
    taxMinor: number;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const replay = await client.query(
        `SELECT doc_id, invoice_number, status FROM b89_invoice_documents WHERE tenant_id = $1 AND idempotency_key = $2`,
        [params.tenantId, params.idempotencyKey],
      );
      if (replay.rowCount && replay.rowCount > 0) {
        return {
          docId: String(replay.rows[0].doc_id),
          invoiceNumber: String(replay.rows[0].invoice_number),
          status: String(replay.rows[0].status),
          replayed: true,
        };
      }

      const profile = await client.query(
        `SELECT sequence_prefix FROM b89_tax_profiles WHERE tenant_id = $1 AND legal_entity_id = $2`,
        [params.tenantId, params.legalEntityId],
      );
      if (profile.rowCount === 0) {
        throw new B89DomainError("B89_TAX_PROFILE_NOT_FOUND", "Tax profile not found for legal entity.", 404);
      }
      const seqPrefix = String(profile.rows[0].sequence_prefix);
      const seqRow = await client.query(
        `SELECT last_seq FROM b89_invoice_sequences WHERE tenant_id = $1 AND legal_entity_id = $2 FOR UPDATE`,
        [params.tenantId, params.legalEntityId],
      );
      const lastSeq = seqRow.rowCount ? Number(seqRow.rows[0].last_seq) : 0;
      const alloc = allocateB89InvoiceNumber({
        legalEntityId: params.legalEntityId,
        expectedLegalEntityId: params.legalEntityId,
        sequencePrefix: seqPrefix,
        lastSeq,
      });

      await client.query(
        `UPDATE b89_invoice_sequences SET last_seq = $3, updated_at = NOW()
         WHERE tenant_id = $1 AND legal_entity_id = $2`,
        [params.tenantId, params.legalEntityId, alloc.nextSeq],
      );
      await client.query(
        `INSERT INTO b89_invoice_documents
           (tenant_id, doc_id, legal_entity_id, idempotency_key, document_type, invoice_number, status, currency, amount_minor, tax_minor)
         VALUES ($1,$2,$3,$4,$5,$6,'issued',$7,$8,$9)`,
        [
          params.tenantId,
          params.docId,
          params.legalEntityId,
          params.idempotencyKey,
          params.documentType,
          alloc.invoiceNumber,
          params.currency,
          params.amountMinor,
          params.taxMinor,
        ],
      );
      return { docId: params.docId, invoiceNumber: alloc.invoiceNumber, status: "issued", replayed: false };
    });
  }

  async issueCreditNote(params: {
    tenantId: string;
    creditNoteDocId: string;
    originalDocId: string;
    idempotencyKey: string;
    refundMinor: number;
    reason: string;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const origRes = await client.query(
        `SELECT legal_entity_id, currency, amount_minor, tax_minor FROM b89_invoice_documents
         WHERE tenant_id = $1 AND doc_id = $2 FOR UPDATE`,
        [params.tenantId, params.originalDocId],
      );
      if (origRes.rowCount === 0) {
        throw new B89DomainError("B89_DOCUMENT_NOT_FOUND", "Original invoice document not found.", 404);
      }
      const orig = origRes.rows[0];
      const legalEntityId = String(orig.legal_entity_id);
      const adj = buildB89CreditNoteAdjustment({
        originalDocId: params.originalDocId,
        originalAmountMinor: Number(orig.amount_minor),
        originalTaxMinor: Number(orig.tax_minor),
        refundMinor: params.refundMinor,
        reason: params.reason,
      });

      const seqRow = await client.query(
        `SELECT last_seq FROM b89_invoice_sequences WHERE tenant_id = $1 AND legal_entity_id = $2 FOR UPDATE`,
        [params.tenantId, legalEntityId],
      );
      const alloc = allocateB89InvoiceNumber({
        legalEntityId,
        expectedLegalEntityId: legalEntityId,
        sequencePrefix: "CN",
        lastSeq: Number(seqRow.rows[0].last_seq),
      });
      await client.query(
        `UPDATE b89_invoice_sequences SET last_seq = $3, updated_at = NOW()
         WHERE tenant_id = $1 AND legal_entity_id = $2`,
        [params.tenantId, legalEntityId, alloc.nextSeq],
      );
      await client.query(
        `UPDATE b89_invoice_documents SET status = 'red_reversed' WHERE tenant_id = $1 AND doc_id = $2`,
        [params.tenantId, params.originalDocId],
      );
      await client.query(
        `INSERT INTO b89_invoice_documents
           (tenant_id, doc_id, legal_entity_id, idempotency_key, document_type, invoice_number, status, original_doc_id, currency, amount_minor, tax_minor, reason)
         VALUES ($1,$2,$3,$4,'credit_note',$5,'issued',$6,$7,$8,$9,$10)`,
        [
          params.tenantId,
          params.creditNoteDocId,
          legalEntityId,
          params.idempotencyKey,
          alloc.invoiceNumber,
          params.originalDocId,
          String(orig.currency),
          adj.adjustmentAmountMinor,
          adj.adjustmentTaxMinor,
          adj.reason,
        ],
      );
      return { creditNoteDocId: params.creditNoteDocId, invoiceNumber: alloc.invoiceNumber, adjustmentAmountMinor: adj.adjustmentAmountMinor };
    });
  }

  async getDocument(tenantId: string, docId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT doc_id, legal_entity_id, document_type, invoice_number, status, original_doc_id, amount_minor, tax_minor
         FROM b89_invoice_documents WHERE tenant_id = $1 AND doc_id = $2`,
        [tenantId, docId],
      );
      return res.rowCount === 0 ? null : res.rows[0];
    });
  }
}
