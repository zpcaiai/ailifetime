import { CommerceError, assertMoney, hmac, safeEqual, sha256, stableJson, strictUtc } from "./common.js";
import type { CommerceFinanceRepository, CommerceFinanceState } from "./repository.js";

export interface CheckoutDisclosure {
  readonly quoteId: string;
  readonly productSummary: string;
  readonly participantAuthorizationSummary: string;
  readonly deliveryScope: string;
  readonly estimatedWait: string;
  readonly illustrativeAiDisclosure: string;
  readonly refundPolicyVersion: string;
  readonly taxMinor: number;
  readonly totalMinor: number;
  readonly currency: string;
}

export interface PaymentAdapter {
  createTokenizedIntent(input: {
    readonly merchantReference: string;
    readonly providerPaymentToken: string;
    readonly amountMinor: number;
    readonly currency: string;
    readonly idempotencyKey: string;
  }): Promise<{ providerIntentId: string; clientActionReference?: string }>;
  refund(input: {
    readonly providerIntentId: string;
    readonly amountMinor: number;
    readonly idempotencyKey: string;
  }): Promise<{ providerRefundId: string; receiptSha256: string }>;
}

export interface PaymentIntent {
  readonly id: string;
  readonly tenantId: string;
  readonly quoteId: string;
  readonly providerIntentId: string;
  readonly amountMinor: number;
  readonly currency: string;
  readonly state:
    | "pending"
    | "authorized"
    | "paid"
    | "partially_refunded"
    | "refunded"
    | "disputed"
    | "chargeback"
    | "failed"
    | "cancelled";
  readonly lastProviderSequence: number;
  readonly refundedMinor: number;
  readonly requestSha256: string;
  readonly receivableRecognized?: boolean;
  readonly entitlementGrantCount?: number;
}

export interface LedgerLine {
  readonly account:
    | "accounts_receivable"
    | "cash"
    | "tax_payable"
    | "revenue"
    | "channel_share_payable"
    | "refund_expense"
    | "credit_liability"
    | "chargeback_loss";
  readonly debitMinor: number;
  readonly creditMinor: number;
}

export interface JournalEntry {
  readonly id: string;
  readonly tenantId: string;
  readonly sourceType: string;
  readonly sourceId: string;
  readonly currency: string;
  readonly occurredAt: string;
  readonly lines: readonly LedgerLine[];
  readonly artifactSha256: string;
}

export interface PaymentWebhook {
  readonly tenantId: string;
  readonly eventId: string;
  readonly providerIntentId: string;
  readonly sequence: number;
  readonly type: "authorized" | "paid" | "failed" | "disputed" | "chargeback";
  readonly occurredAt: string;
  readonly amountMinor: number;
  readonly rawBody: string;
  readonly signature: string;
}

export interface WebhookInboxEntry {
  readonly eventId: string;
  readonly type: PaymentWebhook["type"];
  readonly fingerprint: string;
  readonly processedAt: string;
  readonly payload: Readonly<{
    tenantId: string;
    eventId: string;
    providerIntentId: string;
    sequence: number;
    type: PaymentWebhook["type"];
    occurredAt: string;
    amountMinor: number;
  }>;
}

export interface PaymentEffect {
  readonly type:
    | "grant_entitlement"
    | "revoke_entitlement"
    | "adjust_partner_settlement"
    | "notify_customer"
    | "rebuild_order"
    | "manual_case";
  readonly sourceId: string;
  readonly amountMinor?: number;
}

export interface PaymentOutboxEvent {
  readonly id: string;
  readonly aggregateType: "payment" | "order";
  readonly aggregateId: string;
  readonly type: string;
  readonly occurredAt: string;
  readonly payload: Readonly<Record<string, unknown>>;
}

export interface PaymentAllocationOptions {
  readonly taxMinor: number;
  readonly channelShareMinor: number;
  /** When true on `authorized`, accrues balanced `accounts_receivable` settled into `cash` upon `paid`. */
  readonly recognizeReceivableOnAuthorize?: boolean;
  /** Credits `credit_liability` instead of immediate `revenue` for prepaid credit/gift/subscription SKUs (B26-R03). */
  readonly liabilityAccount?: "revenue" | "credit_liability";
}

export interface RefundGovernanceInput {
  readonly tenantId: string;
  readonly paymentId: string;
  readonly amountMinor: number;
  readonly reason: string;
  readonly idempotencyKey: string;
  readonly actorId?: string;
  readonly actorRoles?: readonly string[];
  readonly ticketId?: string;
  readonly stepUp?: boolean;
  readonly secondApproverId?: string;
  readonly executionChannel?: "governed_api" | "manual_database_edit";
  readonly artworkDownloaded?: boolean;
  readonly postDownloadOverrideApprovedBy?: string;
}

const PCI_SENSITIVE_KEYS = new Set([
  "cardnumber",
  "pan",
  "primaryaccountnumber",
  "cvv",
  "cvc",
  "cvv2",
  "securitycode",
  "trackdata",
  "magneticstripe",
  "fullcardnumber",
]);

const RAW_PAN_PATTERN = /\b(?:\d[ -]*?){13,19}\b/u;

export function assertPciBoundaryClean(candidate: unknown, label: string): void {
  if (candidate === null || candidate === undefined) return;
  if (typeof candidate === "string") {
    if (RAW_PAN_PATTERN.test(candidate)) {
      throw new CommerceError("VALIDATION", `PCI_PAN_FORBIDDEN: ${label} must not contain raw card numbers`);
    }
    return;
  }
  if (typeof candidate !== "object") return;
  if (Array.isArray(candidate)) {
    for (const entry of candidate) assertPciBoundaryClean(entry, label);
    return;
  }
  for (const [key, val] of Object.entries(candidate as Record<string, unknown>)) {
    const normalized = key.replace(/[_-]/gu, "").toLowerCase();
    if (PCI_SENSITIVE_KEYS.has(normalized)) {
      throw new CommerceError("VALIDATION", `PCI_CREDENTIAL_FORBIDDEN: field '${key}' is forbidden in ${label}`);
    }
    if (typeof val === "string" && key !== "providerPaymentToken" && RAW_PAN_PATTERN.test(val)) {
      throw new CommerceError("VALIDATION", `PCI_PAN_FORBIDDEN: ${label}.${key} contains a raw card-number pattern`);
    }
    if (val !== null && typeof val === "object") {
      assertPciBoundaryClean(val, `${label}.${key}`);
    }
  }
}

/**
 * Produces a PCI-minimized diagnostic projection safe for structured logs and telemetry.
 * Strips raw tokens, signatures, PAN-like digit runs, and forbidden credential keys.
 */
export function sanitizePaymentLogPayload(input: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>> {
  const sanitized: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    const normalized = key.replace(/[_-]/gu, "").toLowerCase();
    if (
      PCI_SENSITIVE_KEYS.has(normalized) ||
      normalized.includes("token") ||
      normalized.includes("secret") ||
      normalized.includes("signature") ||
      normalized === "rawbody"
    ) {
      sanitized[key] = "[REDACTED_PCI]";
      continue;
    }
    if (typeof value === "string") {
      sanitized[key] = value.replace(RAW_PAN_PATTERN, "[REDACTED_PAN]");
    } else if (typeof value === "number" || typeof value === "boolean" || value === null) {
      sanitized[key] = value;
    }
  }
  return Object.freeze(sanitized);
}

export class PaymentLedgerService {
  constructor(
    readonly adapter: PaymentAdapter,
    readonly webhookSecret: string,
    readonly repository: CommerceFinanceRepository,
    readonly now: () => Date = () => new Date(),
  ) {
    if (webhookSecret.length < 32) throw new CommerceError("VALIDATION", "payment webhook secret is too short");
  }

  checkout(disclosure: CheckoutDisclosure): CheckoutDisclosure {
    assertPciBoundaryClean(disclosure, "checkout disclosure");
    if (
      disclosure.quoteId.trim() === "" ||
      disclosure.productSummary.trim() === "" ||
      disclosure.deliveryScope.trim() === "" ||
      disclosure.estimatedWait.trim() === "" ||
      !disclosure.illustrativeAiDisclosure.toLowerCase().includes("illustrative") ||
      disclosure.participantAuthorizationSummary.trim() === "" ||
      disclosure.refundPolicyVersion.trim() === ""
    ) {
      throw new CommerceError("VALIDATION", "checkout lacks mandatory product, delivery, wait, authorization, AI, or refund disclosure");
    }
    assertMoney(disclosure.taxMinor, "tax");
    assertMoney(disclosure.totalMinor, "total");
    if (disclosure.taxMinor > disclosure.totalMinor || !/^[A-Z]{3}$/u.test(disclosure.currency)) {
      throw new CommerceError("VALIDATION", "checkout tax or currency is invalid");
    }
    return Object.freeze(structuredClone(disclosure));
  }

  async createIntent(input: {
    readonly tenantId: string;
    readonly quoteId: string;
    readonly providerPaymentToken: string;
    readonly amountMinor: number;
    readonly currency: string;
    readonly idempotencyKey: string;
  }): Promise<PaymentIntent> {
    assertPciBoundaryClean(input, "payment intent request");
    if (
      !/^tok_[A-Za-z0-9_-]{8,}$/u.test(input.providerPaymentToken) ||
      RAW_PAN_PATTERN.test(input.providerPaymentToken)
    ) {
      throw new CommerceError("VALIDATION", "only provider-tokenized payment credentials are accepted");
    }
    assertMoney(input.amountMinor);
    if (!/^[A-Z]{3}$/u.test(input.currency) || input.idempotencyKey.length < 8) {
      throw new CommerceError("VALIDATION", "payment request is invalid");
    }
    const requestSha256 = sha256(stableJson(input));
    const prior = await this.repository.read(input.tenantId, (state) =>
      priorIntent(state, input.idempotencyKey, requestSha256),
    );
    if (prior !== undefined) return prior;

    const id = sha256(`${input.tenantId}:${input.idempotencyKey}`);
    const provider = await this.adapter.createTokenizedIntent({
      merchantReference: id,
      providerPaymentToken: input.providerPaymentToken,
      amountMinor: input.amountMinor,
      currency: input.currency,
      idempotencyKey: input.idempotencyKey,
    });
    if (provider.providerIntentId.trim() === "") {
      throw new CommerceError("DEPENDENCY", "payment provider returned no intent identity");
    }
    return this.repository.transaction(input.tenantId, (state) => {
      const raced = priorIntent(state, input.idempotencyKey, requestSha256);
      if (raced !== undefined) return raced;
      if (state.paymentByProvider[provider.providerIntentId] !== undefined) {
        throw new CommerceError("DEPENDENCY", "payment provider returned a reused intent identity");
      }
      const intent: PaymentIntent = Object.freeze({
        id,
        tenantId: input.tenantId,
        quoteId: input.quoteId,
        providerIntentId: provider.providerIntentId,
        amountMinor: input.amountMinor,
        currency: input.currency,
        state: "pending",
        lastProviderSequence: 0,
        refundedMinor: 0,
        requestSha256,
        receivableRecognized: false,
        entitlementGrantCount: 0,
      });
      state.payments[id] = intent;
      state.paymentByProvider[provider.providerIntentId] = id;
      state.paymentRequestKeys[input.idempotencyKey] = id;
      appendOutbox(state, input.tenantId, id, "payment.intent_created", this.now().toISOString(), {
        quoteId: input.quoteId,
        amountMinor: input.amountMinor,
        currency: input.currency,
      });
      return intent;
    });
  }

  async processWebhook(event: PaymentWebhook, allocation: PaymentAllocationOptions): Promise<PaymentIntent> {
    let boundBody: unknown;
    try {
      boundBody = JSON.parse(event.rawBody);
    } catch {
      throw new CommerceError("VALIDATION", "payment webhook body is not valid JSON");
    }
    assertPciBoundaryClean(boundBody, "payment webhook body");
    const expectedBody = {
      tenantId: event.tenantId,
      eventId: event.eventId,
      providerIntentId: event.providerIntentId,
      sequence: event.sequence,
      type: event.type,
      occurredAt: event.occurredAt,
      amountMinor: event.amountMinor,
    };
    if (
      !safeEqual(hmac(this.webhookSecret, event.rawBody), event.signature) ||
      stableJson(boundBody) !== stableJson(expectedBody) ||
      !strictUtc(event.occurredAt) ||
      event.sequence < 1
    ) {
      throw new CommerceError("AUTHORIZATION", "payment webhook signature, body binding, time, or sequence is invalid");
    }
    const fingerprint = sha256(event.rawBody);
    if (event.type === "paid" || (event.type === "authorized" && allocation.recognizeReceivableOnAuthorize === true)) {
      assertMoney(allocation.taxMinor, "tax");
      assertMoney(allocation.channelShareMinor, "channel share");
      if (event.amountMinor - allocation.taxMinor - allocation.channelShareMinor < 0) {
        throw new CommerceError("VALIDATION", "payment allocation is negative");
      }
    }

    return this.repository.transaction(event.tenantId, (state) => {
      const prior = state.webhookInbox[event.eventId];
      if (prior !== undefined) {
        if (prior.fingerprint !== fingerprint) {
          throw new CommerceError("CONFLICT", "payment webhook event id was reused");
        }
        return requiredByProvider(state, event.providerIntentId);
      }

      const current = requiredByProvider(state, event.providerIntentId);
      if (current.tenantId !== event.tenantId) {
        throw new CommerceError("AUTHORIZATION", "payment webhook crossed tenant scope");
      }
      if (event.amountMinor !== current.amountMinor) {
        throw new CommerceError("CONFLICT", "authoritative payment amount differs from the quote snapshot");
      }

      const inbox: WebhookInboxEntry = Object.freeze({
        eventId: event.eventId,
        type: event.type,
        fingerprint,
        processedAt: this.now().toISOString(),
        payload: Object.freeze(expectedBody),
      });

      // Out-of-order stale webhook (支付回调乱序): e.g. `authorized` (seq 1) arriving AFTER `paid` (seq 2)
      if (event.sequence <= current.lastProviderSequence) {
        state.webhookInbox[event.eventId] = inbox;
        return current;
      }

      // Duplicate logical state delivery with a new eventId & higher sequence MUST NOT double-post ledger or double-grant entitlements!
      if (
        (event.type === "paid" &&
          (current.state === "paid" ||
            current.state === "partially_refunded" ||
            current.state === "refunded" ||
            current.state === "disputed" ||
            current.state === "chargeback")) ||
        (event.type === "authorized" && current.state !== "pending") ||
        (event.type === "disputed" && current.state === "disputed") ||
        (event.type === "chargeback" && current.state === "chargeback") ||
        (event.type === "failed" && current.state === "failed")
      ) {
        const deduplicated: PaymentIntent = Object.freeze({
          ...current,
          lastProviderSequence: event.sequence,
        });
        state.payments[current.id] = deduplicated;
        state.webhookInbox[event.eventId] = inbox;
        return deduplicated;
      }

      const nextState = reducePayment(current.state, event.type);
      const creditAccount = allocation.liabilityAccount ?? "revenue";
      let receivableRecognized = current.receivableRecognized ?? false;
      let entitlementGrantCount = current.entitlementGrantCount ?? 0;

      if (event.type === "authorized" && allocation.recognizeReceivableOnAuthorize === true && current.amountMinor > 0) {
        const creditNet = current.amountMinor - allocation.taxMinor - allocation.channelShareMinor;
        appendJournal(state, {
          tenantId: current.tenantId,
          sourceType: "payment_authorization_receivable",
          sourceId: event.eventId,
          currency: current.currency,
          occurredAt: event.occurredAt,
          lines: [
            line("accounts_receivable", current.amountMinor, 0),
            line(creditAccount, 0, creditNet),
            line("tax_payable", 0, allocation.taxMinor),
            line("channel_share_payable", 0, allocation.channelShareMinor),
          ],
        });
        receivableRecognized = true;
      }

      if (event.type === "paid") {
        if (current.amountMinor > 0) {
          if (receivableRecognized) {
            appendJournal(state, {
              tenantId: current.tenantId,
              sourceType: "payment",
              sourceId: event.eventId,
              currency: current.currency,
              occurredAt: event.occurredAt,
              lines: [
                line("cash", current.amountMinor, 0),
                line("accounts_receivable", 0, current.amountMinor),
              ],
            });
          } else {
            const creditNet = current.amountMinor - allocation.taxMinor - allocation.channelShareMinor;
            appendJournal(state, {
              tenantId: current.tenantId,
              sourceType: "payment",
              sourceId: event.eventId,
              currency: current.currency,
              occurredAt: event.occurredAt,
              lines: [
                line("cash", current.amountMinor, 0),
                line(creditAccount, 0, creditNet),
                line("tax_payable", 0, allocation.taxMinor),
                line("channel_share_payable", 0, allocation.channelShareMinor),
              ],
            });
          }
        }
        entitlementGrantCount += 1;
      }

      const next: PaymentIntent = Object.freeze({
        ...current,
        state: nextState,
        lastProviderSequence: event.sequence,
        receivableRecognized,
        entitlementGrantCount,
      });
      state.payments[current.id] = next;
      state.webhookInbox[event.eventId] = inbox;

      if (event.type === "disputed") {
        synchronizeReversal(state, current.id, current.amountMinor, event.occurredAt, "disputed");
      }
      if (event.type === "chargeback") {
        if (current.amountMinor > 0) {
          appendJournal(state, {
            tenantId: current.tenantId,
            sourceType: "chargeback",
            sourceId: event.eventId,
            currency: current.currency,
            occurredAt: event.occurredAt,
            lines: [
              line("chargeback_loss", current.amountMinor, 0),
              line("cash", 0, current.amountMinor),
            ],
          });
        }
        synchronizeReversal(state, current.id, current.amountMinor, event.occurredAt, "refunded");
      }

      appendOutbox(state, current.tenantId, current.id, `payment.${event.type}`, event.occurredAt, {
        eventId: event.eventId,
        state: next.state,
        amountMinor: current.amountMinor,
        currency: current.currency,
      });
      return next;
    });
  }

  async cancelBeforeCapture(input: {
    readonly tenantId: string;
    readonly paymentId: string;
    readonly reason: string;
    readonly occurredAt?: string;
  }): Promise<PaymentIntent> {
    if (input.reason.trim() === "") throw new CommerceError("VALIDATION", "cancellation reason is required");
    return this.repository.transaction(input.tenantId, (state) => {
      const current = requiredPayment(state, input.paymentId);
      if (current.tenantId !== input.tenantId) throw new CommerceError("AUTHORIZATION", "cancel crossed tenant scope");
      if (current.state === "cancelled") return current;
      if (current.state !== "pending" && current.state !== "authorized") {
        throw new CommerceError("CONFLICT", `captured or terminal payment (${current.state}) cannot be cancelled without refund`);
      }
      const occurredAt = input.occurredAt ?? this.now().toISOString();
      const next: PaymentIntent = Object.freeze({ ...current, state: "cancelled" });
      state.payments[current.id] = next;
      synchronizeReversal(state, current.id, 0, occurredAt, "cancelled");
      appendOutbox(state, current.tenantId, current.id, "payment.cancelled", occurredAt, { reason: input.reason });
      return next;
    });
  }

  async refund(input: RefundGovernanceInput): Promise<PaymentIntent> {
    assertPciBoundaryClean(input, "refund request");
    if (input.executionChannel === "manual_database_edit") {
      throw new CommerceError(
        "AUTHORIZATION",
        "MANUAL_DB_REFUND_FORBIDDEN: customer support cannot manufacture refunds via direct database mutations",
      );
    }
    if (input.actorRoles !== undefined) {
      const hasAuthorizedRefundRole = input.actorRoles.some((role) =>
        ["platform_admin", "finance_approver", "commerce_refund_operator", "service_account"].includes(role),
      );
      if (!hasAuthorizedRefundRole) {
        throw new CommerceError(
          "AUTHORIZATION",
          "SUPPORT_UNCONTROLLED_REFUND_FORBIDDEN: support agents cannot execute refunds without authorized refund role",
        );
      }
      if (input.ticketId === undefined || input.ticketId.trim() === "") {
        throw new CommerceError("VALIDATION", "governed actor refunds require an auditable ticketId");
      }
      if (
        input.amountMinor >= 10_000 &&
        (input.stepUp !== true ||
          input.secondApproverId === undefined ||
          input.secondApproverId.trim() === "" ||
          input.secondApproverId === input.actorId)
      ) {
        throw new CommerceError(
          "AUTHORIZATION",
          "HIGH_VALUE_REFUND_APPROVAL_REQUIRED: high-value refunds require step-up and an independent secondApproverId",
        );
      }
    }

    assertMoney(input.amountMinor);
    if (input.amountMinor < 1 || input.reason.trim() === "" || input.idempotencyKey.length < 8) {
      throw new CommerceError("VALIDATION", "refund amount, reason, or idempotency key is invalid");
    }
    const requestSha256 = sha256(stableJson(input));

    const reserved = await this.repository.transaction(input.tenantId, (state) => {
      const prior = state.refundKeys[input.idempotencyKey];
      if (prior !== undefined) {
        validateRefundReuse(prior, input.paymentId, requestSha256);
        return { complete: prior.result } as const;
      }
      const existing = state.refundReservations[input.idempotencyKey];
      if (existing !== undefined) {
        if (existing.requestSha256 !== requestSha256 || existing.paymentId !== input.paymentId) {
          throw new CommerceError("CONFLICT", "refund idempotency key was reused");
        }
      } else {
        const current = requiredPayment(state, input.paymentId);
        if (current.tenantId !== input.tenantId) {
          throw new CommerceError("AUTHORIZATION", "refund crossed tenant scope");
        }
        if (!["paid", "partially_refunded", "disputed"].includes(current.state)) {
          throw new CommerceError("CONFLICT", `payment in state '${current.state}' cannot be refunded`);
        }

        // Negative Case: 退款后作品已下载 — detect downloaded delivery assets on any order linked to this payment
        const linkedOrderIds = new Set(
          Object.values(state.orders)
            .filter((ord) => ord.tenantId === input.tenantId && ord.paymentId === input.paymentId)
            .map((ord) => ord.id),
        );
        const downloadedAssetExists =
          input.artworkDownloaded === true ||
          Object.values(state.deliveryAssets).some(
            (asset) => linkedOrderIds.has(asset.orderId) && asset.downloadCount > 0,
          );
        if (downloadedAssetExists) {
          if (
            input.ticketId === undefined ||
            input.ticketId.trim() === "" ||
            input.postDownloadOverrideApprovedBy === undefined ||
            input.postDownloadOverrideApprovedBy.trim() === "" ||
            input.postDownloadOverrideApprovedBy === input.actorId
          ) {
            throw new CommerceError(
              "CONFLICT",
              "POST_DOWNLOAD_REFUND_RESTRICTED: deliverables were already downloaded; ticketId and independent postDownloadOverrideApprovedBy are required",
            );
          }
        }

        const pendingMinor = Object.values(state.refundReservations)
          .filter((item) => item.paymentId === input.paymentId)
          .reduce((sum, item) => sum + item.amountMinor, 0);
        if (current.refundedMinor + pendingMinor + input.amountMinor > current.amountMinor) {
          throw new CommerceError("VALIDATION", "refund exceeds the authoritative payment amount");
        }
        state.refundReservations[input.idempotencyKey] = Object.freeze({
          requestSha256,
          paymentId: input.paymentId,
          amountMinor: input.amountMinor,
        });
      }
      return { providerIntentId: requiredPayment(state, input.paymentId).providerIntentId } as const;
    });

    if ("complete" in reserved) return reserved.complete;

    const provider = await this.adapter.refund({
      providerIntentId: reserved.providerIntentId,
      amountMinor: input.amountMinor,
      idempotencyKey: input.idempotencyKey,
    });
    if (provider.providerRefundId.trim() === "" || !/^[a-f0-9]{64}$/u.test(provider.receiptSha256)) {
      throw new CommerceError("DEPENDENCY", "refund lacks provider identity or receipt");
    }

    return this.repository.transaction(input.tenantId, (state) => {
      const prior = state.refundKeys[input.idempotencyKey];
      if (prior !== undefined) {
        validateRefundReuse(prior, input.paymentId, requestSha256);
        return prior.result;
      }
      const reservation = state.refundReservations[input.idempotencyKey];
      if (reservation === undefined || reservation.requestSha256 !== requestSha256) {
        throw new CommerceError("CONFLICT", "refund reservation was lost");
      }
      const current = requiredPayment(state, input.paymentId);
      const refundedMinor = current.refundedMinor + input.amountMinor;
      if (refundedMinor > current.amountMinor) {
        throw new CommerceError("CONFLICT", "refund completion exceeds payment amount");
      }
      const isFullRefund = refundedMinor === current.amountMinor;
      const next: PaymentIntent = Object.freeze({
        ...current,
        refundedMinor,
        state: isFullRefund ? "refunded" : "partially_refunded",
      });
      const occurredAt = this.now().toISOString();
      appendJournal(state, {
        tenantId: current.tenantId,
        sourceType: "refund",
        sourceId: provider.providerRefundId,
        currency: current.currency,
        occurredAt,
        lines: [
          line("refund_expense", input.amountMinor, 0),
          line("cash", 0, input.amountMinor),
        ],
      });
      state.payments[current.id] = next;
      synchronizeReversal(
        state,
        current.id,
        input.amountMinor,
        occurredAt,
        isFullRefund ? "refunded" : undefined,
      );
      delete state.refundReservations[input.idempotencyKey];
      state.refundKeys[input.idempotencyKey] = Object.freeze({ requestSha256, paymentId: input.paymentId, result: next });
      appendOutbox(state, current.tenantId, current.id, "payment.refunded", occurredAt, {
        providerRefundId: provider.providerRefundId,
        amountMinor: input.amountMinor,
        refundedMinor,
      });
      return next;
    });
  }

  async recoverPaidOrder(input: {
    readonly tenantId: string;
    readonly paymentId: string;
    readonly orderState: "missing" | "failed";
    readonly recovery: "rebuild" | "refund" | "manual";
    readonly reason: string;
  }): Promise<PaymentIntent> {
    if (input.recovery === "refund") {
      const current = await this.payment(input.tenantId, input.paymentId);
      if (current.state !== "paid") {
        throw new CommerceError("CONFLICT", "only authoritative paid payments can enter order recovery");
      }
      return this.refund({
        tenantId: input.tenantId,
        paymentId: current.id,
        amountMinor: current.amountMinor,
        reason: input.reason,
        idempotencyKey: `recovery:${current.id}`,
      });
    }
    return this.repository.transaction(input.tenantId, (state) => {
      const current = requiredPayment(state, input.paymentId);
      if (current.state !== "paid") {
        throw new CommerceError("CONFLICT", "only authoritative paid payments can enter order recovery");
      }
      const effect: PaymentEffect = Object.freeze({
        type: input.recovery === "rebuild" ? "rebuild_order" : "manual_case",
        sourceId: current.id,
      });
      state.effects.push(effect);
      appendOutbox(state, input.tenantId, current.id, `payment.order_recovery_${input.recovery}`, this.now().toISOString(), {
        orderState: input.orderState,
        reason: input.reason,
      });
      return current;
    });
  }

  browserReturn(): never {
    throw new CommerceError("AUTHORIZATION", "browser redirects are not authoritative payment state");
  }

  async payment(tenantId: string, paymentId: string): Promise<PaymentIntent> {
    return this.repository.read(tenantId, (state) => requiredPayment(state, paymentId));
  }
  async journals(tenantId: string): Promise<readonly JournalEntry[]> {
    return this.repository.read(tenantId, (state) => Object.freeze(structuredClone(state.journals)));
  }
  async effects(tenantId: string): Promise<readonly PaymentEffect[]> {
    return this.repository.read(tenantId, (state) => Object.freeze(structuredClone(state.effects)));
  }
  async outbox(tenantId: string): Promise<readonly PaymentOutboxEvent[]> {
    return this.repository.read(tenantId, (state) => Object.freeze(structuredClone(state.outbox)));
  }
}

function priorIntent(
  state: Readonly<CommerceFinanceState>,
  key: string,
  requestSha256: string,
): PaymentIntent | undefined {
  const id = state.paymentRequestKeys[key];
  if (id === undefined) return undefined;
  const prior = state.payments[id];
  if (prior === undefined) throw new CommerceError("DEPENDENCY", "payment idempotency index is corrupt");
  if (prior.requestSha256 !== requestSha256) {
    throw new CommerceError("CONFLICT", "payment idempotency key was reused");
  }
  return structuredClone(prior);
}

function requiredPayment(state: Readonly<CommerceFinanceState>, id: string): PaymentIntent {
  const value = state.payments[id];
  if (value === undefined) throw new CommerceError("NOT_FOUND", "payment does not exist");
  return value;
}

function requiredByProvider(state: Readonly<CommerceFinanceState>, providerIntentId: string): PaymentIntent {
  const id = state.paymentByProvider[providerIntentId];
  if (id === undefined) throw new CommerceError("NOT_FOUND", "provider payment intent is unknown");
  return requiredPayment(state, id);
}

function validateRefundReuse(
  prior: Readonly<{ requestSha256: string; paymentId: string }>,
  paymentId: string,
  requestSha256: string,
): void {
  if (prior.requestSha256 !== requestSha256 || prior.paymentId !== paymentId) {
    throw new CommerceError("CONFLICT", "refund idempotency key was reused");
  }
}

function line(account: LedgerLine["account"], debitMinor: number, creditMinor: number): LedgerLine {
  return Object.freeze({ account, debitMinor, creditMinor });
}

function appendJournal(state: CommerceFinanceState, input: Omit<JournalEntry, "id" | "artifactSha256">): void {
  const debit = input.lines.reduce((sum, item) => sum + item.debitMinor, 0);
  const credit = input.lines.reduce((sum, item) => sum + item.creditMinor, 0);
  if (debit !== credit || debit === 0) throw new CommerceError("VALIDATION", "journal entry is not balanced");
  const unsigned = { ...input, lines: Object.freeze(structuredClone(input.lines)) };
  const entry = Object.freeze({
    id: sha256(`${input.tenantId}:${input.sourceType}:${input.sourceId}`),
    ...unsigned,
    artifactSha256: sha256(stableJson(unsigned)),
  });
  if (state.journals.some((item) => item.id === entry.id)) {
    throw new CommerceError("CONFLICT", "journal source was already posted");
  }
  state.journals.push(entry);
}

function appendOutbox(
  state: CommerceFinanceState,
  tenantId: string,
  aggregateId: string,
  type: string,
  occurredAt: string,
  payload: Readonly<Record<string, unknown>>,
): void {
  const id = sha256(`${tenantId}:${type}:${aggregateId}:${stableJson(payload)}`);
  if (!state.outbox.some((item) => item.id === id)) {
    state.outbox.push(
      Object.freeze({
        id,
        aggregateType: "payment",
        aggregateId,
        type,
        occurredAt,
        payload: Object.freeze(structuredClone(payload)),
      }),
    );
  }
}

function synchronizeReversal(
  state: CommerceFinanceState,
  sourceId: string,
  amountMinor: number,
  occurredAt: string,
  targetOrderState?: "refunded" | "disputed" | "cancelled",
): void {
  const payment = requiredPayment(state, sourceId);
  for (const type of ["revoke_entitlement", "adjust_partner_settlement", "notify_customer"] as const) {
    state.effects.push(Object.freeze({ type, sourceId, amountMinor }));
    appendOutbox(state, payment.tenantId, sourceId, `payment.${type}`, occurredAt, { amountMinor });
  }
  if (targetOrderState !== undefined) {
    for (const [orderId, order] of Object.entries(state.orders)) {
      if (order.tenantId === payment.tenantId && order.paymentId === sourceId) {
        state.orders[orderId] = Object.freeze({ ...order, state: targetOrderState, updatedAt: occurredAt });
        // Immediately revoke remaining download capacity on linked delivery assets (B26-R05 / 退款后作品已下载)
        for (const [assetId, asset] of Object.entries(state.deliveryAssets)) {
          if (asset.orderId === orderId) {
            state.deliveryAssets[assetId] = Object.freeze({
              ...asset,
              expiresAt: occurredAt,
              maximumDownloads: asset.downloadCount,
            });
          }
        }
      }
    }
  }
}

function reducePayment(current: PaymentIntent["state"], event: PaymentWebhook["type"]): PaymentIntent["state"] {
  const allowed: Record<PaymentWebhook["type"], readonly PaymentIntent["state"][]> = {
    authorized: ["pending", "authorized"],
    paid: ["pending", "authorized", "paid"],
    failed: ["pending", "authorized", "failed"],
    disputed: ["paid", "partially_refunded", "disputed"],
    chargeback: ["paid", "partially_refunded", "disputed", "chargeback"],
  };
  if (!allowed[event].includes(current)) {
    throw new CommerceError("CONFLICT", `illegal payment transition ${current} -> ${event}`);
  }
  return event === "authorized"
    ? "authorized"
    : event === "paid"
      ? "paid"
      : event === "failed"
        ? "failed"
        : event;
}
