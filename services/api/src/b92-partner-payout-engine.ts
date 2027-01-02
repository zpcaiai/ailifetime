export type B92PayoutState = "draft" | "partner_confirmed" | "disputed" | "approved" | "paid" | "failed" | "returned" | "repaid";

export class B92DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B92DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export function computeB92PayoutStatement(params: {
  contractVersion: string;
  grossOrderRevenueMinor: number;
  consumerRefundsInWindowMinor: number;
  latePostWindowRefundsClawbackMinor: number;
  authoritativeCommissionRateBps: number;
  clientSuppliedRateBps?: number;
  platformFeeMinor: number;
  withholdingTaxBps: number;
  reserveHoldbackBps: number;
}) {
  if (params.clientSuppliedRateBps !== undefined && params.clientSuppliedRateBps !== params.authoritativeCommissionRateBps) {
    throw new B92DomainError(
      "B92_CLIENT_RATE_OVERRIDE_FORBIDDEN",
      "Partner payout commission must be derived strictly from server contract version, never mutable client parameters.",
      403,
    );
  }
  // Consumer refunds always take priority over partner share (including post-window clawback)
  const netCommissionableMinor = Math.max(
    0,
    params.grossOrderRevenueMinor - params.consumerRefundsInWindowMinor - params.latePostWindowRefundsClawbackMinor,
  );
  const grossCommissionMinor = Math.round((netCommissionableMinor * params.authoritativeCommissionRateBps) / 10_000);
  const withholdingTaxMinor = Math.round((grossCommissionMinor * params.withholdingTaxBps) / 10_000);
  const reserveMinor = Math.round((grossCommissionMinor * params.reserveHoldbackBps) / 10_000);
  const netPayableMinor = Math.max(0, grossCommissionMinor - params.platformFeeMinor - withholdingTaxMinor - reserveMinor);
  return {
    contractVersion: params.contractVersion,
    netCommissionableMinor,
    grossCommissionMinor,
    withholdingTaxMinor,
    reserveMinor,
    netPayableMinor,
  };
}

export function transitionB92PayoutState(params: {
  currentState: B92PayoutState;
  targetState: B92PayoutState;
  actorRole: "partner" | "finance_operator";
  proposerActorId: string;
  secondApproverActorId?: string | null;
  alreadyPaidExecutionExists?: boolean;
}): { nextState: B92PayoutState } {
  if (params.actorRole === "partner" && (params.currentState === "approved" || params.currentState === "paid")) {
    throw new B92DomainError(
      "B92_APPROVED_STATEMENT_IMMUTABLE",
      "Partners cannot modify an already approved or paid payout statement.",
      403,
    );
  }
  if ((params.targetState === "paid" || params.targetState === "repaid") && params.alreadyPaidExecutionExists && params.currentState === "paid") {
    throw new B92DomainError("B92_DUPLICATE_PAYOUT_FORBIDDEN", "Duplicate payment on an already paid statement is forbidden.", 409);
  }
  if (params.targetState === "approved" || params.targetState === "paid" || params.targetState === "repaid") {
    if (params.actorRole !== "finance_operator" || !params.secondApproverActorId || params.secondApproverActorId === params.proposerActorId) {
      throw new B92DomainError("B92_TWO_PERSON_CONTROL_REQUIRED", "Approving or paying partner statements requires two-person finance control.", 403);
    }
  }
  return { nextState: params.targetState };
}

export function verifyB92PayoutBankAccount(params: {
  accountVerified: boolean;
  expectedAccountDigestSha256: string;
  actualAccountDigestSha256: string;
  changedAtMs: number;
  coolingOffDurationMs: number;
  nowMs: number;
}): { verified: true } {
  if (!params.accountVerified || params.expectedAccountDigestSha256 !== params.actualAccountDigestSha256) {
    throw new B92DomainError(
      "B92_PAYOUT_ACCOUNT_TAMPERED_OR_UNVERIFIED",
      "Payout blocked: receiving bank account is unverified or digest-tampered.",
      403,
    );
  }
  if (params.nowMs < params.changedAtMs + params.coolingOffDurationMs) {
    throw new B92DomainError(
      "B92_ACCOUNT_COOLING_OFF_ACTIVE",
      "Payout blocked: bank account change is still within mandatory cooling-off period.",
      409,
    );
  }
  return { verified: true };
}

export function buildB92WithholdingDocument(params: {
  statementId: string;
  partnerId: string;
  grossCommissionMinor: number;
  withholdingTaxMinor: number;
  netPaidMinor: number;
  contractTerminated: boolean;
  releasedReserveMinor: number;
}) {
  return {
    documentType: params.contractTerminated ? "termination_final_settlement" : "periodic_withholding_statement",
    statementId: params.statementId,
    partnerId: params.partnerId,
    grossCommissionMinor: params.grossCommissionMinor,
    withholdingTaxMinor: params.withholdingTaxMinor,
    finalNetDisbursementMinor: params.netPaidMinor + (params.contractTerminated ? params.releasedReserveMinor : 0),
  };
}
