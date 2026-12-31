import { createHmac, timingSafeEqual } from "node:crypto";

export type B89DocumentType = "consumer_receipt" | "enterprise_invoice" | "cn_fapiao" | "credit_note";
export type B89InvoiceStatus = "requested" | "eligible" | "rejected" | "issued" | "reissued" | "red_reversed";

export class B89DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B89DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface B89TaxProfileInput {
  tenantId: string;
  legalEntityId: string;
  sellerName: string;
  sellerTaxId: string;
  sellerAddress: string;
  sellerBankAccount: string;
  taxRateBps: number;
  productTaxClass: string;
  currency: string;
  locale: string;
  sequencePrefix: string;
  effectiveFromIso: string;
  personalIdDocument?: string | null;
}

export function validateB89TaxProfile(input: B89TaxProfileInput): { valid: true; sequenceNamespace: string } {
  if (input.personalIdDocument) {
    throw new B89DomainError("B89_PERSONAL_ID_FORBIDDEN", "Storing unnecessary personal ID documents is forbidden.", 400);
  }
  if (!input.tenantId || !input.legalEntityId || !input.sellerName || !input.sellerTaxId || !input.sequencePrefix) {
    throw new B89DomainError("B89_TAX_PROFILE_INCOMPLETE", "Seller legal entity, tax ID, and sequencePrefix are required.", 400);
  }
  if (!Number.isInteger(input.taxRateBps) || input.taxRateBps < 0 || input.taxRateBps > 5000) {
    throw new B89DomainError("B89_INVALID_TAX_RATE", "taxRateBps must be between 0 and 5000.", 400);
  }
  if (!input.currency || input.currency.length !== 3) {
    throw new B89DomainError("B89_INVALID_CURRENCY", "currency must be a 3-letter ISO code.", 400);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(input.effectiveFromIso)) {
    throw new B89DomainError("B89_INVALID_EFFECTIVE_DATE", "effectiveFromIso must be YYYY-MM-DD.", 400);
  }
  return { valid: true, sequenceNamespace: `${input.tenantId}:${input.legalEntityId}:${input.sequencePrefix}` };
}

export function allocateB89InvoiceNumber(params: {
  legalEntityId: string;
  expectedLegalEntityId: string;
  sequencePrefix: string;
  lastSeq: number;
}): { invoiceNumber: string; nextSeq: number } {
  if (params.legalEntityId !== params.expectedLegalEntityId) {
    throw new B89DomainError(
      "B89_SHARED_SEQUENCE_FORBIDDEN",
      "Two legal entities may never share an invoice number sequence.",
      409,
    );
  }
  const nextSeq = params.lastSeq + 1;
  return {
    invoiceNumber: `${params.sequencePrefix}-${params.legalEntityId.toUpperCase()}-${String(nextSeq).padStart(8, "0")}`,
    nextSeq,
  };
}

export function buildB89CreditNoteAdjustment(params: {
  originalDocId: string;
  originalAmountMinor: number;
  originalTaxMinor: number;
  refundMinor: number;
  reason: string;
}): {
  documentType: "credit_note";
  originalDocId: string;
  adjustmentAmountMinor: number;
  adjustmentTaxMinor: number;
  nextOriginalStatus: "red_reversed";
  reason: string;
} {
  if (!params.originalDocId || !params.reason.trim()) {
    throw new B89DomainError("B89_CREDIT_NOTE_INVALID", "originalDocId and reason are required.", 400);
  }
  if (!Number.isInteger(params.refundMinor) || params.refundMinor <= 0 || params.refundMinor > params.originalAmountMinor) {
    throw new B89DomainError("B89_INVALID_REFUND_AMOUNT", "refundMinor must be within (0, originalAmountMinor].", 400);
  }
  const adjustmentTaxMinor = Math.round((params.originalTaxMinor * params.refundMinor) / params.originalAmountMinor);
  return {
    documentType: "credit_note",
    originalDocId: params.originalDocId,
    adjustmentAmountMinor: -params.refundMinor,
    adjustmentTaxMinor: -adjustmentTaxMinor,
    nextOriginalStatus: "red_reversed",
    reason: params.reason.trim(),
  };
}

export function assertB89RefundHasCreditNote(params: {
  hasRefund: boolean;
  creditNoteDocId?: string | null;
}): void {
  if (params.hasRefund && !params.creditNoteDocId) {
    throw new B89DomainError("B89_REFUND_CREDIT_NOTE_REQUIRED", "Refunded invoice requires a credit note / red reversal.", 409);
  }
}

export function signB89Payload(payload: string, secret: string): string {
  return createHmac("sha256", secret).update(payload, "utf8").digest("hex");
}

export function verifyB89Signature(payload: string, signatureHex: string, secret: string): boolean {
  if (!signatureHex || !secret) return false;
  const expected = signB89Payload(payload, secret);
  if (expected.length !== signatureHex.length) return false;
  try {
    return timingSafeEqual(Buffer.from(expected, "hex"), Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

export function issueB89DownloadGrant(params: {
  docId: string;
  tenantId: string;
  actorId: string;
  ttlSeconds: number;
  nowMs: number;
  secret: string;
}): { tokenHex: string; expiresAtMs: number; watermark: string } {
  const ttl = Math.min(Math.max(params.ttlSeconds, 30), 900);
  const expiresAtMs = params.nowMs + ttl * 1000;
  const body = `${params.tenantId}|${params.docId}|${params.actorId}|${expiresAtMs}`;
  return {
    tokenHex: signB89Payload(body, params.secret),
    expiresAtMs,
    watermark: `${params.tenantId}:${params.docId}:${params.actorId}`,
  };
}
