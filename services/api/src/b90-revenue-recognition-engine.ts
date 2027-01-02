export class B90DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B90DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface B90ScheduleEntry {
  version: number;
  eventKind: "initial_deferral" | "milestone_recognized" | "refund_reversal" | "contract_modification" | "expiry_breakage";
  deferredDeltaMinor: number;
  recognizedDeltaMinor: number;
  note: string;
}

export function recognizeB90MilestoneRevenue(params: {
  cashCollectedOnlyWithoutMilestone: boolean;
  verifiedMilestoneReached: boolean;
  deferredBalanceMinor: number;
  recognizeAmountMinor: number;
  currentVersion: number;
}): B90ScheduleEntry {
  if (params.cashCollectedOnlyWithoutMilestone || !params.verifiedMilestoneReached) {
    throw new B90DomainError(
      "B90_CASH_ONLY_RECOGNITION_FORBIDDEN",
      "Revenue cannot be recognized solely upon cash receipt without a verified delivery, consumption, or period milestone.",
      409,
    );
  }
  if (params.recognizeAmountMinor <= 0 || params.recognizeAmountMinor > params.deferredBalanceMinor) {
    throw new B90DomainError("B90_INVALID_RECOGNITION_AMOUNT", "Recognition amount exceeds remaining deferred balance.", 422);
  }
  return {
    version: params.currentVersion + 1,
    eventKind: "milestone_recognized",
    deferredDeltaMinor: -params.recognizeAmountMinor,
    recognizedDeltaMinor: params.recognizeAmountMinor,
    note: "Verified performance obligation milestone satisfied",
  };
}

export function recognizeB90BreakageOnExpiry(params: {
  expiresAtMs: number;
  nowMs: number;
  legalPolicyReviewed: boolean;
  remainingLiabilityMinor: number;
  currentVersion: number;
}): B90ScheduleEntry {
  if (!params.legalPolicyReviewed) {
    throw new B90DomainError("B90_POLICY_REVIEW_REQUIRED", "Breakage and accounting policy require finance/legal review.", 403);
  }
  if (params.nowMs < params.expiresAtMs) {
    throw new B90DomainError(
      "B90_PREMATURE_BREAKAGE_FORBIDDEN",
      "Unused credit or gift breakage income must never be recognized before contractual expiry.",
      409,
    );
  }
  return {
    version: params.currentVersion + 1,
    eventKind: "expiry_breakage",
    deferredDeltaMinor: -params.remainingLiabilityMinor,
    recognizedDeltaMinor: params.remainingLiabilityMinor,
    note: "Post-expiry breakage recognized under reviewed policy",
  };
}

export function applyB90RefundOrModification(params: {
  priorEntries: B90ScheduleEntry[];
  action: "refund" | "upgrade" | "downgrade";
  amountMinor: number;
  reverseRecognizedMinor: number;
  overwriteHistoryRequested?: boolean;
}): B90ScheduleEntry[] {
  if (params.overwriteHistoryRequested) {
    throw new B90DomainError(
      "B90_HISTORY_OVERWRITE_FORBIDDEN",
      "Contract modifications and refunds must append adjustment entries rather than overwriting historical schedules.",
      409,
    );
  }
  const recognizedSoFar = params.priorEntries.reduce((s, e) => s + e.recognizedDeltaMinor, 0);
  if (params.action === "refund" && recognizedSoFar > 0 && params.reverseRecognizedMinor <= 0) {
    throw new B90DomainError(
      "B90_REFUND_REVENUE_REVERSAL_REQUIRED",
      "Refund on recognized obligation must reverse recognized revenue.",
      409,
    );
  }
  const nextVer = (params.priorEntries.at(-1)?.version ?? 0) + 1;
  if (params.action === "refund") {
    const deferredReversal = params.amountMinor - params.reverseRecognizedMinor;
    return [
      ...params.priorEntries,
      {
        version: nextVer,
        eventKind: "refund_reversal",
        deferredDeltaMinor: -deferredReversal,
        recognizedDeltaMinor: -params.reverseRecognizedMinor,
        note: "Append-only refund reversal",
      },
    ];
  }
  const delta = params.action === "upgrade" ? params.amountMinor : -params.amountMinor;
  return [
    ...params.priorEntries,
    {
      version: nextVer,
      eventKind: "contract_modification",
      deferredDeltaMinor: delta,
      recognizedDeltaMinor: 0,
      note: `Append-only ${params.action}`,
    },
  ];
}

export function buildB90RevenueReport(params: {
  activeMonthlySubscriptionsMinor: number;
  entries: B90ScheduleEntry[];
}) {
  const deferredBalanceMinor = params.entries.reduce((s, e) => s + e.deferredDeltaMinor, 0);
  const statutoryRecognizedMinor = params.entries.reduce((s, e) => s + e.recognizedDeltaMinor, 0);
  return {
    reportingBasisSeparated: true,
    statutory: {
      deferredLiabilityMinor: deferredBalanceMinor,
      recognizedRevenueMinor: statutoryRecognizedMinor,
    },
    management: {
      mrrMinor: params.activeMonthlySubscriptionsMinor,
      arrMinor: params.activeMonthlySubscriptionsMinor * 12,
    },
  };
}
