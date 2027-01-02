import assert from "node:assert/strict";
import test from "node:test";

import {
  B41_CANONICAL_METRICS,
  B41DomainError,
  computeB41UnitEconomics,
  ingestB41AnalyticsEvents,
  suppressB41SmallSampleCohorts,
  validateB41KpiDefinitionChange,
} from "../dist/b41-analytics-unit-economics-engine.js";

test("B41 deduplicates repeated revenue events, unifies guest upgrade identity, and aligns partner timezone month", () => {
  assert.equal(B41_CANONICAL_METRICS.length, 12);
  const res = ingestB41AnalyticsEvents([
    {
      eventId: "ev-guest-1",
      schemaVersion: "1.0",
      occurredAtIso: "2027-01-31T23:30:00.000Z",
      receivedAtIso: "2027-01-31T23:30:01.000Z",
      tenantId: "t1",
      channel: "web",
      actorPseudonym: "guest-abc",
      source: "landing",
      eventType: "visit",
    },
    {
      eventId: "ev-paid-1",
      schemaVersion: "1.0",
      occurredAtIso: "2027-01-31T23:35:00.000Z",
      receivedAtIso: "2027-01-31T23:35:01.000Z",
      tenantId: "t1",
      channel: "web",
      actorPseudonym: "user-123",
      linkedGuestPseudonym: "guest-abc",
      source: "checkout",
      eventType: "order_paid",
      revenueMinor: 5000,
      partnerUtcOffsetMinutes: 540, // JST (+09:00) -> 2027-02-01 08:35
    },
    {
      eventId: "ev-paid-1",
      schemaVersion: "1.0",
      occurredAtIso: "2027-01-31T23:35:00.000Z",
      receivedAtIso: "2027-01-31T23:35:05.000Z",
      tenantId: "t1",
      channel: "web",
      actorPseudonym: "user-123",
      source: "checkout",
      eventType: "order_paid",
      revenueMinor: 5000,
      partnerUtcOffsetMinutes: 540,
    },
  ]);

  assert.equal(res.uniqueActorCount, 1);
  assert.equal(res.totalRevenueMinor, 5000);
  assert.deepEqual(res.duplicateEventIds, ["ev-paid-1"]);
  assert.equal(res.revenueByPartnerMonth["2027-02"], 5000);
});

test("B41 blocks sensitive facial embeddings, enforces k-anonymity suppression, and computes unit economics", () => {
  assert.throws(
    () =>
      ingestB41AnalyticsEvents([
        {
          eventId: "ev-bad",
          schemaVersion: "1.0",
          occurredAtIso: "2027-01-01T00:00:00.000Z",
          receivedAtIso: "2027-01-01T00:00:01.000Z",
          tenantId: "t1",
          channel: "web",
          actorPseudonym: "u1",
          source: "api",
          eventType: "upload",
          extraPayload: { facialEmbedding: [0.1, 0.2] },
        },
      ]),
    (err) => err instanceof B41DomainError && err.code === "B41_SENSITIVE_FIELD_INGESTION_FORBIDDEN",
  );

  const safeCohorts = suppressB41SmallSampleCohorts([
    { groupKey: "tiny-family", subjectCount: 2 },
    { groupKey: "studio-tokyo", subjectCount: 12 },
  ]);
  assert.deepEqual(safeCohorts.map((c) => c.groupKey), ["studio-tokyo"]);

  const ue = computeB41UnitEconomics({
    grossRevenueMinor: 100_000,
    refundsMinor: 10_000,
    generationCostMinor: 5_000,
    humanReviewCostMinor: 2_000,
    logisticsCostMinor: 8_000,
    partnerCommissionMinor: 10_000,
    marketingSpendMinor: 15_000,
    newPayingUsers: 5,
    asOfIso: "2027-01-01T09:00:00.000Z",
    settlementCoveragePercent: 98.5,
    lagMinutes: 15,
  });
  assert.equal(ue.netRevenueMinor, 90_000);
  assert.equal(ue.contributionMarginMinor, 65_000);
  assert.equal(ue.cacMinor, 3_000);

  assert.equal(
    validateB41KpiDefinitionChange({
      metricName: "net_revenue_minor",
      version: "v2.1",
      owner: "finance-analytics",
      backfillPlan: "30-day rolling replay",
    }).approved,
    true,
  );
});
