import type { Pool, PoolClient } from "pg";
import {
  B29DomainError,
  evaluateB29PrintPreflight,
  evaluateB29QualityResolution,
  evaluateB29VendorWebhookTransition,
  issueB29SeparatedTransferEnvelopes,
  lockB29SoftProof,
  sha256Hex,
  verifyB29VendorDeletionReceipt,
  type B29AddressEnvelope,
  type B29FulfillmentState,
  type B29MediaEnvelope,
  type B29PreflightInput,
  type B29PreflightResult,
  type B29ProductKind,
  type B29QualityFaultParty,
  type B29QualityResolutionResult,
  type B29RemedyDecision,
  type B29SoftProofLock,
  type B29VendorDeletionReceipt,
  type B29VendorWebhookEvent,
} from "./b29-physical-product-fulfillment-engine.js";

export interface B29ServiceConfig {
  webhookSecret: string;
  addressSigningSecret: string;
  mediaSigningSecret: string;
  vendorReceiptSecret: string;
}

export interface B29FulfillmentOrderRecord {
  orderId: string;
  tenantId: string;
  actorId: string;
  productKind: B29ProductKind;
  state: B29FulfillmentState;
  assetSha256: string;
  addressDigestSha256: string;
  quantity: number;
  vendorId: string | null;
  slaHours: number | null;
  vendorProductionKey: string | null;
  trackingNumber: string | null;
  preflightResult: B29PreflightResult | null;
  softProofLock: B29SoftProofLock | null;
  addressEnvelope: B29AddressEnvelope | null;
  mediaEnvelope: B29MediaEnvelope | null;
  updatedAtIso: string;
}

export interface B29PersistedWebhookResult {
  order: B29FulfillmentOrderRecord;
  idempotentReplay: boolean;
}

export interface B29PersistedQualityResult {
  order: B29FulfillmentOrderRecord;
  resolution: B29QualityResolutionResult;
}

const B29_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS b29_fulfillment_orders (
  order_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  product_kind TEXT NOT NULL,
  state TEXT NOT NULL,
  asset_sha256 TEXT NOT NULL,
  address_digest_sha256 TEXT NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity > 0 AND quantity <= 500),
  vendor_id TEXT,
  sla_hours INTEGER,
  vendor_production_key TEXT,
  tracking_number TEXT,
  preflight_json JSONB,
  soft_proof_lock_json JSONB,
  address_envelope_json JSONB,
  media_envelope_json JSONB,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, order_id)
);

CREATE TABLE IF NOT EXISTS b29_vendor_webhook_events (
  tenant_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  order_id TEXT NOT NULL,
  vendor_id TEXT NOT NULL,
  vendor_production_key TEXT NOT NULL,
  next_state TEXT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, event_id)
);

CREATE TABLE IF NOT EXISTS b29_vendor_deletion_receipts (
  tenant_id TEXT NOT NULL,
  receipt_id TEXT NOT NULL,
  order_id TEXT NOT NULL,
  vendor_id TEXT NOT NULL,
  asset_sha256 TEXT NOT NULL,
  address_digest_sha256 TEXT NOT NULL,
  deleted_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, receipt_id)
);

CREATE TABLE IF NOT EXISTS b29_quality_resolutions (
  tenant_id TEXT NOT NULL,
  resolution_id TEXT NOT NULL,
  order_id TEXT NOT NULL,
  decision TEXT NOT NULL,
  fault_party TEXT NOT NULL,
  vendor_penalty_cents INTEGER NOT NULL,
  customer_refund_cents INTEGER NOT NULL,
  partner_settlement_delta_cents INTEGER NOT NULL,
  requires_customer_reupload BOOLEAN NOT NULL,
  evidence_sha256s_json JSONB NOT NULL,
  reason_codes_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, resolution_id)
);

ALTER TABLE b29_fulfillment_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE b29_fulfillment_orders FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b29_fulfillment_orders_tenant ON b29_fulfillment_orders;
CREATE POLICY b29_fulfillment_orders_tenant ON b29_fulfillment_orders
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b29_vendor_webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE b29_vendor_webhook_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b29_vendor_webhook_events_tenant ON b29_vendor_webhook_events;
CREATE POLICY b29_vendor_webhook_events_tenant ON b29_vendor_webhook_events
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b29_vendor_deletion_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE b29_vendor_deletion_receipts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b29_vendor_deletion_receipts_tenant ON b29_vendor_deletion_receipts;
CREATE POLICY b29_vendor_deletion_receipts_tenant ON b29_vendor_deletion_receipts
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE b29_quality_resolutions ENABLE ROW LEVEL SECURITY;
ALTER TABLE b29_quality_resolutions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS b29_quality_resolutions_tenant ON b29_quality_resolutions;
CREATE POLICY b29_quality_resolutions_tenant ON b29_quality_resolutions
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
`;

function mapOrderRow(row: Record<string, unknown>): B29FulfillmentOrderRecord {
  return {
    orderId: String(row.order_id),
    tenantId: String(row.tenant_id),
    actorId: String(row.actor_id),
    productKind: String(row.product_kind) as B29ProductKind,
    state: String(row.state) as B29FulfillmentState,
    assetSha256: String(row.asset_sha256),
    addressDigestSha256: String(row.address_digest_sha256),
    quantity: Number(row.quantity),
    vendorId: row.vendor_id ? String(row.vendor_id) : null,
    slaHours: row.sla_hours !== null && row.sla_hours !== undefined ? Number(row.sla_hours) : null,
    vendorProductionKey: row.vendor_production_key ? String(row.vendor_production_key) : null,
    trackingNumber: row.tracking_number ? String(row.tracking_number) : null,
    preflightResult: (row.preflight_json as B29PreflightResult | null) ?? null,
    softProofLock: (row.soft_proof_lock_json as B29SoftProofLock | null) ?? null,
    addressEnvelope: (row.address_envelope_json as B29AddressEnvelope | null) ?? null,
    mediaEnvelope: (row.media_envelope_json as B29MediaEnvelope | null) ?? null,
    updatedAtIso:
      row.updated_at instanceof Date ? row.updated_at.toISOString() : String(row.updated_at),
  };
}

export class B29PhysicalProductFulfillmentService {
  private readonly pool: Pool;
  private readonly config: B29ServiceConfig;

  constructor(pool: Pool, config: B29ServiceConfig) {
    this.pool = pool;
    this.config = config;
    if (
      !config.webhookSecret ||
      !config.addressSigningSecret ||
      !config.mediaSigningSecret ||
      !config.vendorReceiptSecret
    ) {
      throw new B29DomainError("B29_CONFIG_INVALID", "All B29 signing secrets are required.", 500);
    }
    if (config.addressSigningSecret === config.mediaSigningSecret) {
      throw new B29DomainError(
        "B29_SEPARATE_CREDENTIALS_REQUIRED",
        "Address and media signing secrets must differ.",
        500,
      );
    }
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(B29_SCHEMA_SQL);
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

  async runPreflightAndCreateDraft(
    input: B29PreflightInput & {
      actorId: string;
      addressDigestSha256: string;
      quantity: number;
    },
  ): Promise<{ order: B29FulfillmentOrderRecord; preflight: B29PreflightResult }> {
    const preflight = evaluateB29PrintPreflight(input);
    const nextState: B29FulfillmentState = preflight.passed ? "preflight-passed" : "draft";

    const order = await this.withTenantTx(input.tenantId, async (client) => {
      const res = await client.query(
        `
        INSERT INTO b29_fulfillment_orders (
          order_id, tenant_id, actor_id, product_kind, state,
          asset_sha256, address_digest_sha256, quantity, preflight_json, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,NOW())
        ON CONFLICT (tenant_id, order_id) DO UPDATE SET
          state = EXCLUDED.state,
          asset_sha256 = EXCLUDED.asset_sha256,
          address_digest_sha256 = EXCLUDED.address_digest_sha256,
          quantity = EXCLUDED.quantity,
          preflight_json = EXCLUDED.preflight_json,
          updated_at = NOW()
        WHERE b29_fulfillment_orders.state IN ('draft', 'preflight-passed')
        RETURNING *
        `,
        [
          input.orderId,
          input.tenantId,
          input.actorId,
          input.productKind,
          nextState,
          input.assetSha256.toLowerCase(),
          input.addressDigestSha256.toLowerCase(),
          input.quantity,
          JSON.stringify(preflight),
        ],
      );
      if (res.rowCount === 0) {
        throw new B29DomainError(
          "B29_ORDER_ALREADY_LOCKED",
          `Order ${input.orderId} is already locked past preflight.`,
          409,
        );
      }
      return mapOrderRow(res.rows[0] as Record<string, unknown>);
    });

    return { order, preflight };
  }

  async approveSoftProofAndLockProduction(params: {
    tenantId: string;
    orderId: string;
    actorId: string;
    vendorId: string;
    slaHours: number;
    irreversibleNoticeAcknowledged: boolean;
    nowMs?: number;
  }): Promise<B29FulfillmentOrderRecord> {
    const nowMs = params.nowMs ?? Date.now();
    return this.withTenantTx(params.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT * FROM b29_fulfillment_orders WHERE tenant_id = $1 AND order_id = $2 FOR UPDATE`,
        [params.tenantId, params.orderId],
      );
      if (existing.rowCount === 0) {
        throw new B29DomainError("B29_ORDER_NOT_FOUND", `Order ${params.orderId} not found.`, 404);
      }
      const order = mapOrderRow(existing.rows[0] as Record<string, unknown>);
      if (!order.preflightResult || !order.preflightResult.passed) {
        throw new B29DomainError("B29_PREFLIGHT_NOT_PASSED", "Preflight must pass before locking.", 422);
      }

      const lock = lockB29SoftProof({
        orderId: order.orderId,
        tenantId: order.tenantId,
        actorId: params.actorId,
        preflightResult: order.preflightResult,
        assetSha256: order.assetSha256,
        addressDigestSha256: order.addressDigestSha256,
        quantity: order.quantity,
        vendorId: params.vendorId,
        slaHours: params.slaHours,
        irreversibleNoticeAcknowledged: params.irreversibleNoticeAcknowledged,
        approvedAtIso: new Date(nowMs).toISOString(),
      });

      const { addressEnvelope, mediaEnvelope } = issueB29SeparatedTransferEnvelopes({
        orderId: order.orderId,
        tenantId: order.tenantId,
        vendorId: params.vendorId,
        productKind: order.productKind,
        assetSha256: order.assetSha256,
        recipientDigestSha256: order.addressDigestSha256,
        nowMs,
        addressSigningSecret: this.config.addressSigningSecret,
        mediaSigningSecret: this.config.mediaSigningSecret,
      });

      const updated = await client.query(
        `
        UPDATE b29_fulfillment_orders
        SET state = 'production-locked',
            vendor_id = $3,
            sla_hours = $4,
            soft_proof_lock_json = $5::jsonb,
            address_envelope_json = $6::jsonb,
            media_envelope_json = $7::jsonb,
            updated_at = NOW()
        WHERE tenant_id = $1 AND order_id = $2
        RETURNING *
        `,
        [
          params.tenantId,
          params.orderId,
          params.vendorId,
          params.slaHours,
          JSON.stringify(lock),
          JSON.stringify(addressEnvelope),
          JSON.stringify(mediaEnvelope),
        ],
      );
      return mapOrderRow(updated.rows[0] as Record<string, unknown>);
    });
  }

  async applyVendorWebhook(event: B29VendorWebhookEvent): Promise<B29PersistedWebhookResult> {
    return this.withTenantTx(event.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT * FROM b29_fulfillment_orders WHERE tenant_id = $1 AND order_id = $2 FOR UPDATE`,
        [event.tenantId, event.orderId],
      );
      if (existing.rowCount === 0) {
        throw new B29DomainError("B29_ORDER_NOT_FOUND", `Order ${event.orderId} not found.`, 404);
      }
      const order = mapOrderRow(existing.rows[0] as Record<string, unknown>);

      const seenRes = await client.query(
        `SELECT event_id, vendor_production_key FROM b29_vendor_webhook_events WHERE tenant_id = $1 AND order_id = $2`,
        [event.tenantId, event.orderId],
      );
      const seenEventIds = new Set<string>(seenRes.rows.map((r) => String(r.event_id)));
      const activeProductionKeys = new Set<string>(
        seenRes.rows.map((r) => String(r.vendor_production_key)),
      );

      const transition = evaluateB29VendorWebhookTransition({
        currentState: order.state,
        event,
        webhookSecret: this.config.webhookSecret,
        seenEventIds,
        activeProductionKeys,
      });

      if (transition.idempotentReplay) {
        return { order, idempotentReplay: true };
      }

      await client.query(
        `
        INSERT INTO b29_vendor_webhook_events (
          tenant_id, event_id, order_id, vendor_id, vendor_production_key, next_state, occurred_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7::timestamptz)
        `,
        [
          event.tenantId,
          event.eventId,
          event.orderId,
          event.vendorId,
          event.vendorProductionKey,
          event.nextState,
          event.occurredAtIso,
        ],
      );

      const updated = await client.query(
        `
        UPDATE b29_fulfillment_orders
        SET state = $3,
            vendor_production_key = COALESCE($4, vendor_production_key),
            tracking_number = COALESCE($5, tracking_number),
            updated_at = NOW()
        WHERE tenant_id = $1 AND order_id = $2
        RETURNING *
        `,
        [
          event.tenantId,
          event.orderId,
          transition.nextState,
          event.vendorProductionKey,
          event.trackingNumber ?? null,
        ],
      );

      return {
        order: mapOrderRow(updated.rows[0] as Record<string, unknown>),
        idempotentReplay: false,
      };
    });
  }

  async recordVendorDeletionReceipt(receipt: B29VendorDeletionReceipt): Promise<{ verified: true; receiptId: string }> {
    const ok = verifyB29VendorDeletionReceipt(receipt, this.config.vendorReceiptSecret);
    if (!ok) {
      throw new B29DomainError("B29_INVALID_DELETION_RECEIPT", "Vendor deletion receipt signature failed.", 401);
    }

    await this.withTenantTx(receipt.tenantId, async (client) => {
      await client.query(
        `
        INSERT INTO b29_vendor_deletion_receipts (
          tenant_id, receipt_id, order_id, vendor_id, asset_sha256, address_digest_sha256, deleted_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7::timestamptz)
        ON CONFLICT (tenant_id, receipt_id) DO NOTHING
        `,
        [
          receipt.tenantId,
          receipt.receiptId,
          receipt.orderId,
          receipt.vendorId,
          receipt.assetSha256,
          receipt.addressDigestSha256,
          receipt.deletedAtIso,
        ],
      );
    });

    return { verified: true, receiptId: receipt.receiptId };
  }

  async resolveQualityIssue(params: {
    tenantId: string;
    orderId: string;
    evidenceSha256s: string[];
    originalAssetExpired: boolean;
    consentStillActive: boolean;
    requestedDecision: B29RemedyDecision;
    faultParty: B29QualityFaultParty;
    orderUnitCostCents: number;
    shippingCostCents: number;
    partnerCommissionBps: number;
  }): Promise<B29PersistedQualityResult> {
    return this.withTenantTx(params.tenantId, async (client) => {
      const existing = await client.query(
        `SELECT * FROM b29_fulfillment_orders WHERE tenant_id = $1 AND order_id = $2 FOR UPDATE`,
        [params.tenantId, params.orderId],
      );
      if (existing.rowCount === 0) {
        throw new B29DomainError("B29_ORDER_NOT_FOUND", `Order ${params.orderId} not found.`, 404);
      }
      const order = mapOrderRow(existing.rows[0] as Record<string, unknown>);

      const resolution = evaluateB29QualityResolution({
        orderId: order.orderId,
        tenantId: order.tenantId,
        currentState: order.state,
        evidenceSha256s: params.evidenceSha256s,
        originalAssetExpired: params.originalAssetExpired,
        consentStillActive: params.consentStillActive,
        requestedDecision: params.requestedDecision,
        faultParty: params.faultParty,
        orderUnitCostCents: params.orderUnitCostCents,
        shippingCostCents: params.shippingCostCents,
        partnerCommissionBps: params.partnerCommissionBps,
      });

      const nextState: B29FulfillmentState =
        resolution.decision === "reprint"
          ? "reprint-requested"
          : resolution.decision === "refund"
            ? "refunded"
            : order.state;

      const resolutionId = `qres-${sha256Hex(`${order.tenantId}|${order.orderId}|${params.evidenceSha256s.join(",")}|${resolution.decision}`).slice(0, 16)}`;

      await client.query(
        `
        INSERT INTO b29_quality_resolutions (
          tenant_id, resolution_id, order_id, decision, fault_party,
          vendor_penalty_cents, customer_refund_cents, partner_settlement_delta_cents,
          requires_customer_reupload, evidence_sha256s_json, reason_codes_json
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb)
        ON CONFLICT (tenant_id, resolution_id) DO NOTHING
        `,
        [
          order.tenantId,
          resolutionId,
          order.orderId,
          resolution.decision,
          resolution.faultParty,
          resolution.vendorPenaltyCents,
          resolution.customerRefundCents,
          resolution.partnerSettlementDeltaCents,
          resolution.requiresCustomerReupload,
          JSON.stringify(params.evidenceSha256s),
          JSON.stringify(resolution.reasonCodes),
        ],
      );

      const updated = await client.query(
        `UPDATE b29_fulfillment_orders SET state = $3, updated_at = NOW() WHERE tenant_id = $1 AND order_id = $2 RETURNING *`,
        [order.tenantId, order.orderId, nextState],
      );

      return {
        order: mapOrderRow(updated.rows[0] as Record<string, unknown>),
        resolution,
      };
    });
  }

  async getOrder(tenantId: string, orderId: string): Promise<B29FulfillmentOrderRecord | null> {
    return this.withTenantTx(tenantId, async (client) => {
      const res = await client.query(
        `SELECT * FROM b29_fulfillment_orders WHERE tenant_id = $1 AND order_id = $2`,
        [tenantId, orderId],
      );
      if (res.rowCount === 0) return null;
      return mapOrderRow(res.rows[0] as Record<string, unknown>);
    });
  }
}
