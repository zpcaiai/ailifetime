import type { Pool, PoolClient } from "pg";
import {
  B38DomainError,
  evaluateB38LeadCtaConsent,
  evaluateB38PartnerContactAttempt,
  projectB38MinimalLeadPayload,
  type B38Channel,
} from "./b38-crm-lead-handoff-engine.js";

const B38_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b38_crm_leads (
  tenant_id TEXT NOT NULL,
  lead_id TEXT NOT NULL,
  partner_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  contact TEXT NOT NULL,
  consented_channels JSONB NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  withdrawn BOOLEAN NOT NULL DEFAULT FALSE,
  payload_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, lead_id),
  UNIQUE (tenant_id, partner_id, idempotency_key)
);

ALTER TABLE b38_crm_leads ENABLE ROW LEVEL SECURITY;
ALTER TABLE b38_crm_leads FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b38_crm_leads_tenant ON b38_crm_leads;
CREATE POLICY b38_crm_leads_tenant ON b38_crm_leads
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

export class B38CrmLeadHandoffService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B38_SCHEMA_SQL);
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

  async submitLeadHandoff(params: {
    tenantId: string;
    leadId: string;
    partnerId: string;
    idempotencyKey: string;
    name: string;
    contact: string;
    selectedTopic: string;
    sourceSessionId: string;
    ctaWasStandaloneAndUnprechecked: boolean;
    serviceConsentBundledWithMarketing: boolean;
    hasCrisisOrVulnerabilitySignal: boolean;
    disclosedPurpose: string;
    consentedChannels: B38Channel[];
    expiresAtMs: number;
    nowMs: number;
  }) {
    return this.withTenantTx(params.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT lead_id, payload_json FROM b38_crm_leads WHERE tenant_id = $1 AND partner_id = $2 AND idempotency_key = $3`,
        [params.tenantId, params.partnerId, params.idempotencyKey],
      );
      if (existing.rowCount && existing.rowCount > 0) {
        return { leadId: String(existing.rows[0].lead_id), replayed: true, payload: existing.rows[0].payload_json };
      }
      const consent = evaluateB38LeadCtaConsent({
        ctaWasStandaloneAndUnprechecked: params.ctaWasStandaloneAndUnprechecked,
        serviceConsentBundledWithMarketing: params.serviceConsentBundledWithMarketing,
        hasCrisisOrVulnerabilitySignal: params.hasCrisisOrVulnerabilitySignal,
        disclosedRecipientPartnerId: params.partnerId,
        disclosedPurpose: params.disclosedPurpose,
        consentedChannels: params.consentedChannels,
        expiresAtMs: params.expiresAtMs,
        nowMs: params.nowMs,
      });
      const minimal = projectB38MinimalLeadPayload({
        name: params.name,
        contact: params.contact,
        selectedTopic: params.selectedTopic,
        sourceSessionId: params.sourceSessionId,
      });
      await client.query(
        `INSERT INTO b38_crm_leads
           (tenant_id, lead_id, partner_id, idempotency_key, contact, consented_channels, expires_at_ms, payload_json)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8::jsonb)`,
        [
          params.tenantId,
          params.leadId,
          params.partnerId,
          params.idempotencyKey,
          minimal.contact,
          JSON.stringify(consent.consentedChannels),
          consent.expiresAtMs,
          JSON.stringify(minimal),
        ],
      );
      return { leadId: params.leadId, replayed: false, payload: minimal };
    });
  }

  async withdrawLead(tenantId: string, leadId: string) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `UPDATE b38_crm_leads SET withdrawn = TRUE WHERE tenant_id = $1 AND lead_id = $2 RETURNING lead_id`,
        [tenantId, leadId],
      );
      if (res.rowCount === 0) {
        throw new B38DomainError("B38_LEAD_NOT_FOUND", "Lead not found.", 404);
      }
      return { leadId, suppressedAcrossListsJourneysAndRemarketing: true };
    });
  }

  async checkContactAttempt(tenantId: string, leadId: string, attemptedChannel: B38Channel, nowMs: number) {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT consented_channels, expires_at_ms, withdrawn FROM b38_crm_leads WHERE tenant_id = $1 AND lead_id = $2`,
        [tenantId, leadId],
      );
      if (res.rowCount === 0) {
        throw new B38DomainError("B38_LEAD_NOT_FOUND", "Lead not found.", 404);
      }
      const row = res.rows[0];
      return evaluateB38PartnerContactAttempt({
        attemptedChannel,
        consentedChannels: row.consented_channels,
        expiresAtMs: Number(row.expires_at_ms),
        nowMs,
        globallySuppressedOrWithdrawn: Boolean(row.withdrawn),
        complaintBlocked: false,
      });
    });
  }
}
