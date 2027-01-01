export class B41DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B41DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export const B41_CANONICAL_METRICS = [
  "visitor",
  "uploader",
  "consent_completed",
  "job_succeeded",
  "paying_user",
  "share_created",
  "referral_converted",
  "retained_user",
  "order_count",
  "gmv_minor",
  "net_revenue_minor",
  "gross_margin_minor",
] as const;

const FORBIDDEN_ANALYTICS_KEYS = ["rawImage", "facialEmbedding", "chatTranscript", "personalIdNumber"];

export interface B41AnalyticsEvent {
  eventId: string;
  schemaVersion: string;
  occurredAtIso: string;
  receivedAtIso: string;
  tenantId: string;
  channel: string;
  actorPseudonym: string;
  linkedGuestPseudonym?: string | null;
  source: string;
  eventType: "visit" | "upload" | "consent" | "job_success" | "order_paid";
  revenueMinor?: number;
  isBotTraffic?: boolean;
  partnerUtcOffsetMinutes?: number;
  extraPayload?: Record<string, unknown>;
}

export function ingestB41AnalyticsEvents(events: B41AnalyticsEvent[]) {
  const seenEventIds = new Set<string>();
  const duplicateEventIds: string[] = [];
  const outOfOrderEventIds: string[] = [];
  const botFilteredCount = { count: 0 };
  const unifiedActors = new Set<string>();
  const guestToUserAlias = new Map<string, string>();
  let totalRevenueMinor = 0;
  const revenueByPartnerMonth: Record<string, number> = {};

  for (const ev of events) {
    if (ev.linkedGuestPseudonym) {
      guestToUserAlias.set(ev.linkedGuestPseudonym, ev.actorPseudonym);
    }
  }

  let lastOccurredMs = -1;
  for (const ev of events) {
    if (!ev.eventId || !ev.schemaVersion || !ev.tenantId || !ev.actorPseudonym) {
      throw new B41DomainError("B41_EVENT_ENVELOPE_INVALID", "Missing mandatory event envelope fields.", 400);
    }
    if (ev.extraPayload) {
      for (const k of FORBIDDEN_ANALYTICS_KEYS) {
        if (k in ev.extraPayload) {
          throw new B41DomainError("B41_SENSITIVE_FIELD_INGESTION_FORBIDDEN", `Analytics cannot ingest '${k}'.`, 403);
        }
      }
    }
    if (seenEventIds.has(ev.eventId)) {
      duplicateEventIds.push(ev.eventId);
      continue;
    }
    seenEventIds.add(ev.eventId);

    if (ev.isBotTraffic) {
      botFilteredCount.count += 1;
      continue;
    }

    const occMs = Date.parse(ev.occurredAtIso);
    if (lastOccurredMs > occMs) {
      outOfOrderEventIds.push(ev.eventId);
    }
    lastOccurredMs = Math.max(lastOccurredMs, occMs);

    const canonicalActor = guestToUserAlias.get(ev.actorPseudonym) ?? ev.actorPseudonym;
    unifiedActors.add(canonicalActor);

    if (ev.eventType === "order_paid" && ev.revenueMinor) {
      totalRevenueMinor += ev.revenueMinor;
      const offsetMs = (ev.partnerUtcOffsetMinutes ?? 0) * 60_000;
      const localDate = new Date(occMs + offsetMs);
      const ym = `${localDate.getUTCFullYear()}-${String(localDate.getUTCMonth() + 1).padStart(2, "0")}`;
      revenueByPartnerMonth[ym] = (revenueByPartnerMonth[ym] ?? 0) + ev.revenueMinor;
    }
  }

  return {
    uniqueActorCount: unifiedActors.size,
    totalRevenueMinor,
    revenueByPartnerMonth,
    duplicateEventIds,
    outOfOrderEventIds,
    botFiltered: botFilteredCount.count,
  };
}

export function suppressB41SmallSampleCohorts<T extends { groupKey: string; subjectCount: number }>(
  cohorts: T[],
  minK = 5,
): T[] {
  return cohorts.filter((c) => c.subjectCount >= minK);
}

export function computeB41UnitEconomics(params: {
  grossRevenueMinor: number;
  refundsMinor: number;
  generationCostMinor: number;
  humanReviewCostMinor: number;
  logisticsCostMinor: number;
  partnerCommissionMinor: number;
  marketingSpendMinor: number;
  newPayingUsers: number;
  asOfIso: string;
  settlementCoveragePercent: number;
  lagMinutes: number;
}) {
  if (!params.asOfIso) {
    throw new B41DomainError("B41_AS_OF_REQUIRED", "Unsettled or in-sync analytics must declare asOfIso and coverage.", 400);
  }
  const netRevenueMinor = params.grossRevenueMinor - params.refundsMinor;
  const directCosts =
    params.generationCostMinor + params.humanReviewCostMinor + params.logisticsCostMinor + params.partnerCommissionMinor;
  const contributionMarginMinor = netRevenueMinor - directCosts;
  const cacMinor = params.newPayingUsers > 0 ? Math.round(params.marketingSpendMinor / params.newPayingUsers) : 0;
  return {
    netRevenueMinor,
    contributionMarginMinor,
    cacMinor,
    asOfIso: params.asOfIso,
    settlementCoveragePercent: params.settlementCoveragePercent,
    lagMinutes: params.lagMinutes,
  };
}

export function validateB41KpiDefinitionChange(params: {
  metricName: string;
  version: string;
  owner: string;
  backfillPlan: string;
}) {
  if (!params.metricName.trim() || !params.version.trim() || !params.owner.trim() || !params.backfillPlan.trim()) {
    throw new B41DomainError(
      "B41_KPI_GOVERNANCE_INCOMPLETE",
      "KPI definition changes require explicit version, owner, and backfill plan.",
      400,
    );
  }
  return { approved: true, version: params.version.trim() };
}
