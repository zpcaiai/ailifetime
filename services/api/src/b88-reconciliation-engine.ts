import { createHash } from "node:crypto";

export type B88StatementSource = "stripe" | "alipay" | "wechat" | "app_store" | "bank" | "other";

export type B88VarianceType =
  | "missing_in_ledger"
  | "missing_in_statement"
  | "duplicate"
  | "amount_mismatch"
  | "fee_mismatch"
  | "fx_mismatch"
  | "timing_mismatch"
  | "partial_refund_mismatch"
  | "unknown";

export class B88DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B88DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface B88StatementRow {
  rowId: string;
  txId: string;
  orderId: string;
  currency: string;
  amountMinor: number;
  feeMinor: number;
  refundMinor: number;
  timestampMs: number;
  fxRate?: number | null;
}

export interface B88LedgerRow {
  ledgerId: string;
  txId: string;
  orderId: string;
  currency: string;
  amountMinor: number;
  feeMinor: number;
  refundMinor: number;
  timestampMs: number;
  fxRate?: number | null;
}

export interface B88StatementImportInput {
  statementId: string;
  tenantId: string;
  source: B88StatementSource;
  rawPayload: string;
  declaredSha256: string;
  rows: B88StatementRow[];
  existingFileHashes?: string[];
  existingStatementIds?: string[];
}

export interface B88ReconciliationCase {
  caseId: string;
  varianceType: B88VarianceType;
  statementRowId: string | null;
  ledgerId: string | null;
  currency: string;
  deltaMinor: number;
  requiresManualReview: boolean;
  resolved: boolean;
  resolutionNote?: string | null;
}

export function computeB88Sha256(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export function validateB88StatementImport(input: B88StatementImportInput): {
  fileHash: string;
  rowCount: number;
} {
  if (!input.statementId || !input.tenantId) {
    throw new B88DomainError("B88_IMPORT_INVALID", "statementId and tenantId are required.", 400);
  }
  const actualHash = computeB88Sha256(input.rawPayload);
  if (actualHash !== input.declaredSha256.toLowerCase()) {
    throw new B88DomainError("B88_CHECKSUM_MISMATCH", "Statement SHA-256 checksum mismatch.", 400);
  }
  if (input.existingStatementIds?.includes(input.statementId)) {
    throw new B88DomainError("B88_DUPLICATE_STATEMENT", "Statement ID already imported.", 409);
  }
  if (input.existingFileHashes?.includes(actualHash)) {
    throw new B88DomainError("B88_DUPLICATE_FILE_HASH", "Statement file hash already imported.", 409);
  }
  if (!Array.isArray(input.rows) || input.rows.length === 0) {
    throw new B88DomainError("B88_EMPTY_STATEMENT", "Statement must contain at least one row.", 400);
  }
  for (const row of input.rows) {
    if (!row.currency || row.currency.length !== 3) {
      throw new B88DomainError("B88_INVALID_CURRENCY", `Invalid currency for row ${row.rowId}.`, 400);
    }
    if (!Number.isInteger(row.amountMinor) || !Number.isInteger(row.feeMinor) || !Number.isInteger(row.refundMinor)) {
      throw new B88DomainError("B88_INVALID_AMOUNT", `Non-integer minor amount for row ${row.rowId}.`, 400);
    }
  }
  return { fileHash: actualHash, rowCount: input.rows.length };
}

export function matchB88Transactions(
  statementRows: B88StatementRow[],
  ledgerRows: B88LedgerRow[],
  options: { maxTimingDriftMs?: number } = {},
): {
  matched: Array<{ statementRowId: string; ledgerId: string; txId: string; confidence: "exact" }>;
  cases: B88ReconciliationCase[];
} {
  const maxTimingDriftMs = options.maxTimingDriftMs ?? 24 * 3600_000;
  const matched: Array<{ statementRowId: string; ledgerId: string; txId: string; confidence: "exact" }> = [];
  const cases: B88ReconciliationCase[] = [];
  const usedLedgerIds = new Set<string>();
  const seenStatementTxIds = new Set<string>();

  for (const sr of statementRows) {
    if (seenStatementTxIds.has(sr.txId)) {
      cases.push({
        caseId: `dup-${sr.rowId}`,
        varianceType: "duplicate",
        statementRowId: sr.rowId,
        ledgerId: null,
        currency: sr.currency,
        deltaMinor: sr.amountMinor,
        requiresManualReview: true,
        resolved: false,
      });
      continue;
    }
    seenStatementTxIds.add(sr.txId);

    const candidate = ledgerRows.find((lr) => lr.txId === sr.txId && !usedLedgerIds.has(lr.ledgerId));
    if (!candidate) {
      const fuzzyOrder = ledgerRows.find((lr) => lr.orderId === sr.orderId && !usedLedgerIds.has(lr.ledgerId));
      if (fuzzyOrder) {
        if (fuzzyOrder.currency !== sr.currency) {
          cases.push({
            caseId: `fx-${sr.rowId}`,
            varianceType: "fx_mismatch",
            statementRowId: sr.rowId,
            ledgerId: fuzzyOrder.ledgerId,
            currency: sr.currency,
            deltaMinor: sr.amountMinor - fuzzyOrder.amountMinor,
            requiresManualReview: true,
            resolved: false,
          });
        } else {
          cases.push({
            caseId: `fuzzy-${sr.rowId}`,
            varianceType: "unknown",
            statementRowId: sr.rowId,
            ledgerId: fuzzyOrder.ledgerId,
            currency: sr.currency,
            deltaMinor: sr.amountMinor - fuzzyOrder.amountMinor,
            requiresManualReview: true,
            resolved: false,
          });
        }
        continue;
      }
      cases.push({
        caseId: `missing-ledger-${sr.rowId}`,
        varianceType: "missing_in_ledger",
        statementRowId: sr.rowId,
        ledgerId: null,
        currency: sr.currency,
        deltaMinor: sr.amountMinor,
        requiresManualReview: true,
        resolved: false,
      });
      continue;
    }

    if (candidate.currency !== sr.currency) {
      cases.push({
        caseId: `ccy-${sr.rowId}`,
        varianceType: "fx_mismatch",
        statementRowId: sr.rowId,
        ledgerId: candidate.ledgerId,
        currency: sr.currency,
        deltaMinor: sr.amountMinor - candidate.amountMinor,
        requiresManualReview: true,
        resolved: false,
      });
      continue;
    }

    if (sr.refundMinor !== candidate.refundMinor) {
      cases.push({
        caseId: `refund-${sr.rowId}`,
        varianceType: "partial_refund_mismatch",
        statementRowId: sr.rowId,
        ledgerId: candidate.ledgerId,
        currency: sr.currency,
        deltaMinor: sr.refundMinor - candidate.refundMinor,
        requiresManualReview: true,
        resolved: false,
      });
      continue;
    }

    if (sr.amountMinor !== candidate.amountMinor) {
      cases.push({
        caseId: `amt-${sr.rowId}`,
        varianceType: "amount_mismatch",
        statementRowId: sr.rowId,
        ledgerId: candidate.ledgerId,
        currency: sr.currency,
        deltaMinor: sr.amountMinor - candidate.amountMinor,
        requiresManualReview: true,
        resolved: false,
      });
      continue;
    }

    if (sr.feeMinor !== candidate.feeMinor) {
      cases.push({
        caseId: `fee-${sr.rowId}`,
        varianceType: "fee_mismatch",
        statementRowId: sr.rowId,
        ledgerId: candidate.ledgerId,
        currency: sr.currency,
        deltaMinor: sr.feeMinor - candidate.feeMinor,
        requiresManualReview: true,
        resolved: false,
      });
      continue;
    }

    if (Math.abs(sr.timestampMs - candidate.timestampMs) > maxTimingDriftMs) {
      cases.push({
        caseId: `time-${sr.rowId}`,
        varianceType: "timing_mismatch",
        statementRowId: sr.rowId,
        ledgerId: candidate.ledgerId,
        currency: sr.currency,
        deltaMinor: 0,
        requiresManualReview: true,
        resolved: false,
      });
      continue;
    }

    usedLedgerIds.add(candidate.ledgerId);
    matched.push({ statementRowId: sr.rowId, ledgerId: candidate.ledgerId, txId: sr.txId, confidence: "exact" });
  }

  for (const lr of ledgerRows) {
    if (!usedLedgerIds.has(lr.ledgerId) && !cases.some((c) => c.ledgerId === lr.ledgerId)) {
      cases.push({
        caseId: `missing-stmt-${lr.ledgerId}`,
        varianceType: "missing_in_statement",
        statementRowId: null,
        ledgerId: lr.ledgerId,
        currency: lr.currency,
        deltaMinor: -lr.amountMinor,
        requiresManualReview: true,
        resolved: false,
      });
    }
  }

  return { matched, cases };
}

export function reconcileB88PartnerSettlement(input: {
  currency: string;
  partnerReportedMinor: number;
  platformLedgerMinor: number;
  actualCashMinor: number;
}): {
  balanced: boolean;
  ledgerVsCashDelta: number;
  partnerVsLedgerDelta: number;
  soleSourceViolation: boolean;
} {
  const ledgerVsCashDelta = input.platformLedgerMinor - input.actualCashMinor;
  const partnerVsLedgerDelta = input.partnerReportedMinor - input.platformLedgerMinor;
  return {
    balanced: ledgerVsCashDelta === 0 && partnerVsLedgerDelta === 0,
    ledgerVsCashDelta,
    partnerVsLedgerDelta,
    soleSourceViolation: input.partnerReportedMinor === input.actualCashMinor && input.platformLedgerMinor !== input.actualCashMinor,
  };
}

export function assertB88NoSilentWriteOff(cases: B88ReconciliationCase[]): void {
  for (const c of cases) {
    if (c.varianceType === "unknown" && c.resolved && !c.resolutionNote) {
      throw new B88DomainError(
        "B88_SILENT_WRITE_OFF_FORBIDDEN",
        `Unknown variance ${c.caseId} cannot be resolved silently without a resolution note.`,
        409,
      );
    }
  }
}

export function buildB88PeriodCloseSummary(
  cases: B88ReconciliationCase[],
  materialityThresholdMinor: number,
): {
  canClose: boolean;
  openCount: number;
  materialAlerts: string[];
  unknownOpenCount: number;
} {
  assertB88NoSilentWriteOff(cases);
  const openCases = cases.filter((c) => !c.resolved);
  const materialAlerts = openCases
    .filter((c) => Math.abs(c.deltaMinor) >= materialityThresholdMinor)
    .map((c) => c.caseId);
  const unknownOpenCount = openCases.filter((c) => c.varianceType === "unknown").length;
  return {
    canClose: openCases.length === 0,
    openCount: openCases.length,
    materialAlerts,
    unknownOpenCount,
  };
}
